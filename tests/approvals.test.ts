import { describe, expect, it } from "vitest";
import { WebApprover } from "../src/approvals.js";

describe("web approvals", () => {
  it("requires the token and resolves on a decision", async () => {
    const a = new WebApprover({ port: 0, timeoutSeconds: 5, onTimeout: "deny" });
    const url = new URL(await a.start());
    const base = `http://127.0.0.1:${url.port}`;
    expect((await fetch(`${base}/api/pending`)).status).toBe(403);

    const pending = a.request({ server: "fs", tool: "write_file", args: { path: "/a" }, reason: "writes ask" });
    const items = await (await fetch(`${base}/api/pending?token=${a.token}`)).json();
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ server: "fs", tool: "write_file" });

    const page = await (await fetch(`${base}/?token=${a.token}`)).text();
    expect(page).toContain("Toolgate approvals");

    const res = await fetch(`${base}/api/pending/${items[0].id}?token=${a.token}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ outcome: "approved" }),
    });
    expect(res.status).toBe(204);
    await expect(pending).resolves.toEqual({ outcome: "approved", approver: "web" });
    await a.close();
  });

  it("times out to the configured outcome", async () => {
    const deny = new WebApprover({ port: 0, timeoutSeconds: 0.05, onTimeout: "deny" });
    await expect(deny.request({ server: "s", tool: "t", args: {}, reason: "r" })).resolves.toMatchObject({ outcome: "timeout" });
    const allow = new WebApprover({ port: 0, timeoutSeconds: 0.05, onTimeout: "allow" });
    await expect(allow.request({ server: "s", tool: "t", args: {}, reason: "r" })).resolves.toMatchObject({ outcome: "approved" });
  });

  it("rejects pending calls on shutdown", async () => {
    const a = new WebApprover({ port: 0, timeoutSeconds: 5, onTimeout: "deny" });
    await a.start();
    const p = a.request({ server: "s", tool: "t", args: {}, reason: "r" });
    await a.close();
    await expect(p).resolves.toMatchObject({ outcome: "rejected" });
  });
});
