#!/usr/bin/env node
import { spawn } from "node:child_process";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { basename } from "node:path";
import { WebApprover } from "./approvals.js";
import { AuditLog, readAudit, summariseAudit } from "./audit.js";
import { readMessages, writeMessage, type JsonRpcMessage } from "./jsonrpc.js";
import { PinStore, type ToolDef } from "./pinning.js";
import { DEFAULT_POLICY, evaluate, loadPolicy, PolicyError, type Policy } from "./policy.js";
import { runStdioProxy } from "./proxy.js";
import { maxSeverity, scanInjection, findHiddenCharacters } from "./scanners/injection.js";
import { findSecrets } from "./scanners/secrets.js";
import { STARTER_POLICY } from "./starter.js";
import { VERSION } from "./index.js";

const HELP = `toolgate ${VERSION}: a security gateway for MCP tool calls

Usage:
  toolgate run [options] -- <server command> [args...]   Proxy an MCP stdio server through your policy
  toolgate inspect [--name n] -- <server command>         List a server's tools and flag poisoned descriptions
  toolgate check --tool <t> [--server s] [--args json]    Show what the policy decides for one call
  toolgate scan [file]                                    Scan text (or stdin) for secrets and prompt injection
  toolgate audit [--file path] [--json]                   Summarise the audit log
  toolgate pins reset <server> [--pins path]              Re-trust a server's tools after reviewing a change
  toolgate init [--force]                                 Write a starter toolgate.yaml

Options:
  --policy <path>   Policy file (default: toolgate.yaml, or built-in defaults if missing)
  --name <name>     Server name used in rules and logs (default: derived from the command)
  --pins <path>     Pin lockfile (default: .toolgate/pins.json)
  --quiet           Don't log to stderr
`;

function parse(argv: string[]) {
  const dash = argv.indexOf("--");
  const own = dash === -1 ? argv : argv.slice(0, dash);
  const rest = dash === -1 ? [] : argv.slice(dash + 1);
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (let i = 0; i < own.length; i++) {
    const a = own[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = own[i + 1];
      if (next !== undefined && !next.startsWith("--") && !["quiet", "json", "force"].includes(key)) {
        flags[key] = next;
        i++;
      } else flags[key] = true;
    } else positional.push(a);
  }
  return { flags, positional, rest };
}

function policyFrom(flags: Record<string, string | boolean>): Policy {
  const path = typeof flags.policy === "string" ? flags.policy : "toolgate.yaml";
  if (typeof flags.policy !== "string" && !existsSync(path)) return structuredClone(DEFAULT_POLICY);
  return loadPolicy(path);
}

function serverName(flags: Record<string, string | boolean>, command: string[]): string {
  if (typeof flags.name === "string") return flags.name;
  const pkg = command.find((c, i) => i > 0 && !c.startsWith("-") && /[a-z]/i.test(c));
  return basename(pkg ?? command[0] ?? "server").replace(/^@[^/]+\//, "").replace(/\.(js|ts|py)$/, "");
}

async function cmdRun(flags: Record<string, string | boolean>, command: string[]): Promise<number> {
  if (!command.length) {
    console.error("toolgate run: give the server command after --, e.g. toolgate run -- npx -y @modelcontextprotocol/server-filesystem /workspace");
    return 2;
  }
  const policy = policyFrom(flags);
  const log = flags.quiet ? () => {} : (m: string) => process.stderr.write(`[toolgate] ${m}\n`);
  const name = serverName(flags, command);
  const approver = new WebApprover({
    port: policy.approvals.port,
    timeoutSeconds: policy.approvals.timeout_seconds,
    onTimeout: policy.approvals.on_timeout,
    webhookUrl: policy.approvals.webhook_url,
    log,
  });
  const needsApprovals = policy.default_action === "ask" || policy.rules.some((r) => r.action === "ask") || policy.scanning.secrets_in_arguments === "ask";
  if (needsApprovals) {
    try {
      log(`approvals: ${await approver.start()}`);
    } catch (e) {
      log(`could not start the approval page on port ${policy.approvals.port} (${(e as Error).message}); calls that need approval will be ${policy.approvals.on_timeout === "allow" ? "allowed" : "denied"} after the timeout`);
    }
  }
  const pins = new PinStore(typeof flags.pins === "string" ? flags.pins : ".toolgate/pins.json");
  const { done } = runStdioProxy({
    serverName: name, policy, approver, pins, log,
    audit: new AuditLog(policy.audit.path),
    command: command[0], args: command.slice(1),
  });
  log(`guarding "${name}" (${policy.rules.length} rules, default ${policy.default_action})`);
  const code = await done;
  await approver.close();
  return code;
}

/** Starts a server, runs the MCP handshake, and returns its tools. */
export async function listTools(command: string[], timeoutMs = 20000): Promise<ToolDef[]> {
  const child = spawn(command[0], command.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
  return new Promise<ToolDef[]>((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error("the server didn't answer in time")); }, timeoutMs);
    child.on("error", (e) => { clearTimeout(timer); reject(e); });
    readMessages(child.stdout!, (m: JsonRpcMessage) => {
      if (m.id === 1) {
        writeMessage(child.stdin!, { jsonrpc: "2.0", method: "notifications/initialized" });
        writeMessage(child.stdin!, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
      } else if (m.id === 2) {
        clearTimeout(timer);
        child.kill();
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result?.tools ?? []);
      }
    });
    writeMessage(child.stdin!, {
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "toolgate-inspect", version: VERSION } },
    });
  });
}

async function cmdInspect(flags: Record<string, string | boolean>, command: string[]): Promise<number> {
  if (!command.length) {
    console.error("toolgate inspect: give the server command after --");
    return 2;
  }
  const policy = policyFrom(flags);
  const name = serverName(flags, command);
  const tools = await listTools(command);
  let worst = 0;
  const rank = { low: 1, medium: 2, high: 3 } as const;
  const rows = tools.map((t) => {
    const text = `${t.description ?? ""}\n${JSON.stringify(t.inputSchema ?? {})}`;
    const findings = scanInjection(text);
    const sev = maxSeverity(findings);
    if (sev) worst = Math.max(worst, rank[sev]);
    const d = evaluate(policy, name, t.name, {});
    return { tool: t.name, policy: d.action, risk: sev ?? "none", flags: findings.map((f) => f.rule), hidden: findHiddenCharacters(text) };
  });
  if (flags.json) console.log(JSON.stringify({ server: name, tools: rows }, null, 2));
  else {
    console.log(`${name}: ${tools.length} tools\n`);
    for (const r of rows) {
      const flag = r.flags.length ? `  ⚠ ${r.flags.join(", ")}` : "";
      console.log(`  ${r.risk === "none" ? "✓" : "✗"} ${r.tool.padEnd(28)} policy=${r.policy.padEnd(5)} risk=${r.risk}${flag}`);
    }
  }
  return worst >= rank.high ? 1 : 0;
}

function cmdCheck(flags: Record<string, string | boolean>): number {
  if (typeof flags.tool !== "string") {
    console.error("toolgate check: --tool is required");
    return 2;
  }
  const policy = policyFrom(flags);
  const args = typeof flags.args === "string" ? JSON.parse(flags.args) : {};
  const d = evaluate(policy, typeof flags.server === "string" ? flags.server : "*", flags.tool, args);
  console.log(JSON.stringify(d, null, 2));
  return d.action === "deny" ? 1 : 0;
}

function cmdScan(positional: string[], flags: Record<string, string | boolean>): number {
  const text = positional[0] && positional[0] !== "-" ? readFileSync(positional[0], "utf8") : readFileSync(0, "utf8");
  const secrets = findSecrets(text).map((s) => ({ type: s.type, preview: s.preview }));
  const injection = scanInjection(text);
  const hidden = findHiddenCharacters(text);
  if (flags.json) console.log(JSON.stringify({ secrets, injection, hidden_characters: hidden }, null, 2));
  else {
    console.log(secrets.length ? `Secrets (${secrets.length}):` : "Secrets: none");
    for (const s of secrets) console.log(`  - ${s.type}: ${s.preview}`);
    console.log(injection.length ? `Prompt injection (${injection.length}):` : "Prompt injection: none");
    for (const f of injection) console.log(`  - [${f.severity}] ${f.rule}: ${JSON.stringify(f.excerpt)}`);
    if (hidden) console.log(`Hidden characters: ${hidden}`);
  }
  return secrets.length || maxSeverity(injection) === "high" ? 1 : 0;
}

function cmdAudit(flags: Record<string, string | boolean>): number {
  const path = typeof flags.file === "string" ? flags.file : (existsSync("toolgate.yaml") ? loadPolicy("toolgate.yaml").audit.path : DEFAULT_POLICY.audit.path);
  const events = readAudit(path);
  const s = summariseAudit(events);
  if (flags.json) {
    console.log(JSON.stringify(s, null, 2));
    return 0;
  }
  console.log(`Audit log: ${path}`);
  console.log(`Tool calls: ${s.calls}  flagged events: ${s.flagged}  pin changes: ${s.pinChanges}${s.avgLatencyMs != null ? `  avg latency: ${s.avgLatencyMs}ms` : ""}`);
  for (const [k, v] of Object.entries(s.byOutcome)) console.log(`  ${k.padEnd(14)} ${v}`);
  if (s.topTools.length) {
    console.log("Top tools:");
    for (const [t, n] of s.topTools) console.log(`  ${t.padEnd(40)} ${n}`);
  }
  return 0;
}

function cmdPins(positional: string[], flags: Record<string, string | boolean>): number {
  const store = new PinStore(typeof flags.pins === "string" ? flags.pins : ".toolgate/pins.json");
  if (positional[0] === "reset" && positional[1]) {
    store.forget(positional[1]);
    console.log(`Forgot pins for ${positional[1]}. Its current tools will be trusted on the next run.`);
    return 0;
  }
  console.error("usage: toolgate pins reset <server>");
  return 2;
}

function cmdInit(flags: Record<string, string | boolean>): number {
  const path = typeof flags.policy === "string" ? flags.policy : "toolgate.yaml";
  if (existsSync(path) && !flags.force) {
    console.error(`${path} already exists (use --force to overwrite)`);
    return 1;
  }
  writeFileSync(path, STARTER_POLICY);
  console.log(`Wrote ${path}. Wrap a server with: toolgate run --policy ${path} -- <server command>`);
  return 0;
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const [cmd, ...more] = argv;
  const { flags, positional, rest } = parse(more);
  try {
    switch (cmd) {
      case "run": return await cmdRun(flags, rest);
      case "inspect": return await cmdInspect(flags, rest);
      case "check": return cmdCheck(flags);
      case "scan": return cmdScan(positional, flags);
      case "audit": return cmdAudit(flags);
      case "pins": return cmdPins(positional, flags);
      case "init": return cmdInit(flags);
      case "--version": case "-v": console.log(VERSION); return 0;
      case undefined: case "help": case "--help": case "-h": console.log(HELP); return 0;
      default: console.error(`unknown command "${cmd}"\n\n${HELP}`); return 2;
    }
  } catch (e) {
    if (e instanceof PolicyError) {
      console.error(`policy error: ${e.message}`);
      return 2;
    }
    console.error(`toolgate: ${(e as Error).message}`);
    return 1;
  }
}

function invokedDirectly(): boolean {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}
const invoked = invokedDirectly();
if (invoked) main().then((code) => process.exit(code));
