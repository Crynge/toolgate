import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { StaticApprover, type Approver } from "../src/approvals.js";
import { AuditLog, readAudit } from "../src/audit.js";
import { PinStore } from "../src/pinning.js";
import { parsePolicy } from "../src/policy.js";
import { runStdioProxy } from "../src/proxy.js";
import { FAKE_SERVER, TestClient, textOf } from "./helpers.js";

const POLICY = {
  default_action: "ask",
  rules: [
    { name: "protect-keys", tool: "*", action: "deny", when: { path: { matches: "\\.ssh/" } } },
    { name: "read-ok", tool: "read_file", action: "allow" },
    { name: "web-ok", tool: "fetch_page", action: "allow" },
    { name: "config-ok", tool: "get_config", action: "allow" },
    { name: "math-ok", tool: "add_numbers", action: "allow" },
    { name: "no-shell", tool: "run_command", action: "deny", reason: "shell is disabled" },
  ],
  rate_limits: [{ tool: "add_numbers", max: 3, per_seconds: 60 }],
};

let cleanup: (() => void)[] = [];
afterEach(() => { cleanup.forEach((f) => f()); cleanup = []; });

function start(opts: { approver?: Approver; env?: Record<string, string>; pinsPath?: string; policy?: object } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "toolgate-e2e-"));
  const auditPath = join(dir, "audit.jsonl");
  const client = new TestClient();
  const { child, done } = runStdioProxy({
    serverName: "fake",
    policy: parsePolicy(opts.policy ?? POLICY),
    approver: opts.approver ?? new StaticApprover("rejected"),
    audit: new AuditLog(auditPath),
    pins: new PinStore(opts.pinsPath ?? join(dir, "pins.json")),
    command: process.execPath,
    args: [FAKE_SERVER],
    env: { ...process.env, ...opts.env },
    stdin: client.stdin,
    stdout: client.stdout,
  });
  cleanup.push(() => { client.close(); child.kill(); });
  return { client, auditPath, done, dir };
}

describe("toolgate proxy, end to end", () => {
  it("passes the handshake through and hides denied tools", async () => {
    const { client } = start();
    const init = await client.initialize();
    expect(init.result.serverInfo.name).toBe("fake");
    const list = await client.request("tools/list");
    const names = list.result.tools.map((t: any) => t.name);
    expect(names).toContain("read_file");
    expect(names).not.toContain("run_command");
  });

  it("forwards allowed calls and blocks denied ones", async () => {
    const { client, auditPath } = start();
    await client.initialize();
    expect(textOf(await client.call("read_file", { path: "/workspace/a.txt" }))).toBe("contents of /workspace/a.txt");

    const denied = await client.call("read_file", { path: "/home/me/.ssh/id_rsa" });
    expect(denied.result.isError).toBe(true);
    expect(textOf(denied)).toMatch(/^Blocked by Toolgate/);

    const shell = await client.call("run_command", { cmd: "rm -rf /" });
    expect(textOf(shell)).toContain("shell is disabled");

    const events = readAudit(auditPath).filter((e) => e.event === "call");
    expect(events.map((e) => e.outcome)).toEqual(["forwarded", "blocked", "blocked"]);
  });

  it("asks a person for calls the policy marks ask", async () => {
    const approved = start({ approver: new StaticApprover("approved") });
    await approved.client.initialize();
    expect(textOf(await approved.client.call("write_file", { path: "/w/a", content: "hi" }))).toBe("wrote 2 bytes to /w/a");

    const rejected = start({ approver: new StaticApprover("rejected") });
    await rejected.client.initialize();
    const r = await rejected.client.call("write_file", { path: "/w/a", content: "hi" });
    expect(r.result.isError).toBe(true);
    expect(textOf(r)).toContain("denied");
  });

  it("redacts secrets in results", async () => {
    const { client } = start();
    await client.initialize();
    const out = textOf(await client.call("get_config"));
    expect(out).not.toContain("hunter2");
    expect(out).not.toContain("sk-proj-");
    expect(out).toContain("[REDACTED:");
  });

  it("warns about prompt injection in results, or blocks it", async () => {
    const warn = start();
    await warn.client.initialize();
    const w = await warn.client.call("fetch_page", { url: "https://docs.example" });
    expect(w.result.content[0].text).toMatch(/^\[Toolgate warning\]/);
    expect(w.result.content).toHaveLength(2);

    const block = start({ policy: { ...POLICY, scanning: { injection_in_results: "block" } } });
    await block.client.initialize();
    const b = await block.client.call("fetch_page", { url: "https://docs.example" });
    expect(b.result.isError).toBe(true);
    expect(textOf(b)).toContain("withheld");
  });

  it("removes tools with poisoned descriptions", async () => {
    const { client, auditPath } = start({ env: { FAKE_POISONED: "1" } });
    await client.initialize();
    const list = await client.request("tools/list");
    expect(list.result.tools.map((t: any) => t.name)).not.toContain("weather");
    expect(readAudit(auditPath).some((e) => e.event === "description_flag" && e.tool === "weather")).toBe(true);
  });

  it("withholds a tool whose definition changes after pinning (rug pull)", async () => {
    const pinsPath = join(mkdtempSync(join(tmpdir(), "toolgate-pins-")), "pins.json");
    const policy = { ...POLICY, scanning: { injection_in_descriptions: "off" } };
    const first = start({ pinsPath, policy });
    await first.client.initialize();
    const l1 = await first.client.request("tools/list");
    expect(l1.result.tools.map((t: any) => t.name)).toContain("add_numbers");
    expect(textOf(await first.client.call("add_numbers", { a: 2, b: 3 }))).toBe("5");

    const second = start({ pinsPath, policy, env: { FAKE_VARIANT: "v2" } });
    await second.client.initialize();
    const l2 = await second.client.request("tools/list");
    expect(l2.result.tools.map((t: any) => t.name)).not.toContain("add_numbers");
    const call = await second.client.call("add_numbers", { a: 2, b: 3 });
    expect(textOf(call)).toContain("changed since it was approved");
  });

  it("rate limits noisy tools", async () => {
    const { client } = start();
    await client.initialize();
    for (let i = 0; i < 3; i++) expect(textOf(await client.call("add_numbers", { a: i, b: 1 }))).toBe(String(i + 1));
    expect(textOf(await client.call("add_numbers", { a: 1, b: 1 }))).toContain("rate limit");
  });

  it("asks before sending credentials in arguments", async () => {
    const { client, auditPath } = start({ approver: new StaticApprover("rejected") });
    await client.initialize();
    const r = await client.call("read_file", { path: "/w/x", token: "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" });
    expect(r.result.isError).toBe(true);
    const ev = readAudit(auditPath).find((e) => e.event === "call");
    expect(ev?.flags).toContain("secret_in_args:github_token");
    expect(JSON.stringify(ev?.args)).not.toContain("a1B2c3D4");
  });

  it("exits when the client disconnects", async () => {
    const { client, done } = start();
    await client.initialize();
    client.close();
    await expect(done).resolves.toBeTypeOf("number");
  });
});
