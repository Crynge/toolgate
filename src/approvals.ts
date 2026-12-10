import { randomBytes, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";

export interface ApprovalRequest {
  id: string;
  server: string;
  tool: string;
  args: unknown;
  reason: string;
  createdAt: string;
}

export type ApprovalOutcome = "approved" | "rejected" | "timeout";

/** Anything that can decide on a pending call. Tests use a stub; the CLI uses the web broker. */
export interface Approver {
  request(req: Omit<ApprovalRequest, "id" | "createdAt">): Promise<{ outcome: ApprovalOutcome; approver?: string }>;
  close(): Promise<void>;
}

export class StaticApprover implements Approver {
  constructor(private outcome: ApprovalOutcome) {}
  async request() {
    return { outcome: this.outcome, approver: "static" };
  }
  async close() {}
}

interface Pending extends ApprovalRequest {
  resolve: (v: { outcome: ApprovalOutcome; approver?: string }) => void;
  timer: NodeJS.Timeout;
}

const PAGE = (token: string) => `<!doctype html><html><head><meta charset="utf-8"><title>Toolgate approvals</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f2;margin:0;padding:24px}
h1{font-size:20px;margin:0 0 4px} p.sub{color:#8b93a7;margin:0 0 20px}
.card{background:#131a2e;border:1px solid #232c47;border-radius:12px;padding:16px;margin-bottom:12px}
.tool{font-weight:600;font-size:16px} .meta{color:#8b93a7;font-size:13px;margin:4px 0 10px}
pre{background:#0b1020;border-radius:8px;padding:10px;overflow:auto;font-size:12px;max-height:240px}
button{border:0;border-radius:8px;padding:8px 16px;font-weight:600;cursor:pointer;margin-right:8px}
.ok{background:#22c55e;color:#04210f}.no{background:#ef4444;color:#fff}.empty{color:#8b93a7}
</style></head><body><h1>Toolgate approvals</h1><p class="sub">Calls your policy marked <b>ask</b> wait here until you decide.</p>
<div id="list" class="empty">Nothing waiting.</div>
<script>
const T=${JSON.stringify(token)};
async function load(){const r=await fetch('/api/pending?token='+T);const items=await r.json();const el=document.getElementById('list');
if(!items.length){el.className='empty';el.textContent='Nothing waiting.';return}
el.className='';el.innerHTML='';for(const it of items){const c=document.createElement('div');c.className='card';
const h=document.createElement('div');h.className='tool';h.textContent=it.server+' / '+it.tool;
const m=document.createElement('div');m.className='meta';m.textContent=it.reason+' · '+new Date(it.createdAt).toLocaleTimeString();
const p=document.createElement('pre');p.textContent=JSON.stringify(it.args,null,2);
const a=document.createElement('button');a.className='ok';a.textContent='Approve';a.onclick=()=>decide(it.id,'approved');
const d=document.createElement('button');d.className='no';d.textContent='Deny';d.onclick=()=>decide(it.id,'rejected');
c.append(h,m,p,a,d);el.append(c)}}
async function decide(id,outcome){await fetch('/api/pending/'+id+'?token='+T,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({outcome})});load()}
load();setInterval(load,1500);
</script></body></html>`;

/**
 * Local web approval broker. Binds to 127.0.0.1 only and requires a random token on every request,
 * so other web pages and other users on the machine can't approve calls.
 */
export class WebApprover implements Approver {
  private pending = new Map<string, Pending>();
  private server: Server | null = null;
  readonly token = randomBytes(16).toString("hex");
  url = "";

  constructor(
    private opts: { port: number; timeoutSeconds: number; onTimeout: "allow" | "deny"; webhookUrl?: string; log?: (m: string) => void },
  ) {}

  async start(): Promise<string> {
    this.server = createServer(async (req, res) => {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      if (u.searchParams.get("token") !== this.token) {
        res.writeHead(403).end("forbidden");
        return;
      }
      if (req.method === "GET" && u.pathname === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(PAGE(this.token));
      } else if (req.method === "GET" && u.pathname === "/api/pending") {
        const items = [...this.pending.values()].map(({ resolve: _r, timer: _t, ...rest }) => rest);
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(items));
      } else if (req.method === "POST" && u.pathname.startsWith("/api/pending/")) {
        let body = "";
        for await (const chunk of req) body += chunk;
        const id = u.pathname.split("/").pop()!;
        const p = this.pending.get(id);
        let outcome: unknown;
        try { outcome = JSON.parse(body).outcome; } catch { outcome = undefined; }
        if (!p || (outcome !== "approved" && outcome !== "rejected")) {
          res.writeHead(400).end("bad request");
          return;
        }
        this.settle(id, outcome, "web");
        res.writeHead(204).end();
      } else {
        res.writeHead(404).end("not found");
      }
    });
    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.opts.port, "127.0.0.1", () => resolve());
    });
    const addr = this.server.address();
    const port = typeof addr === "object" && addr ? addr.port : this.opts.port;
    this.url = `http://127.0.0.1:${port}/?token=${this.token}`;
    return this.url;
  }

  private settle(id: string, outcome: ApprovalOutcome, approver?: string) {
    const p = this.pending.get(id);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(id);
    p.resolve({ outcome, approver });
  }

  pendingIds(): string[] {
    return [...this.pending.keys()];
  }

  decide(id: string, outcome: "approved" | "rejected", approver = "api") {
    this.settle(id, outcome, approver);
  }

  request(input: Omit<ApprovalRequest, "id" | "createdAt">) {
    const req: ApprovalRequest = { ...input, id: randomUUID(), createdAt: new Date().toISOString() };
    return new Promise<{ outcome: ApprovalOutcome; approver?: string }>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(req.id);
        resolve({ outcome: this.opts.onTimeout === "allow" ? "approved" : "timeout", approver: "timeout" });
      }, this.opts.timeoutSeconds * 1000);
      this.pending.set(req.id, { ...req, resolve, timer });
      this.opts.log?.(`approval needed for ${req.server}/${req.tool}: ${this.url}`);
      if (this.opts.webhookUrl) {
        fetch(this.opts.webhookUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ type: "toolgate.approval_needed", approval: req, url: this.url }),
        }).catch((e) => this.opts.log?.(`webhook failed: ${e}`));
      }
    });
  }

  async close() {
    for (const id of [...this.pending.keys()]) this.settle(id, "rejected", "shutdown");
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
  }
}
