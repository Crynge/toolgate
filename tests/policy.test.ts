import { describe, expect, it } from "vitest";
import { conditionHolds, evaluate, isHidden, normaliseArgs, parsePolicy, PolicyError, RateLimiter } from "../src/policy.js";
import { globMatch } from "../src/glob.js";

const policy = parsePolicy({
  default_action: "ask",
  rules: [
    { name: "secrets", tool: "*", action: "deny", when: { path: { matches: "(\\.ssh/|\\.env$)" } } },
    { name: "read-workspace", tool: ["read_*", "list_*"], action: "allow", when: { path: { prefix: "/workspace/" } } },
    { name: "no-shell", tool: ["*shell*", "run_command"], action: "deny", reason: "no shell" },
    { name: "github-reads", server: "github", tool: "get_*", action: "allow" },
  ],
});

describe("glob", () => {
  it("matches wildcards case-insensitively", () => {
    expect(globMatch("read_*", "READ_FILE")).toBe(true);
    expect(globMatch(["a", "b?"], "bc")).toBe(true);
    expect(globMatch(undefined, "anything")).toBe(true);
    expect(globMatch("read_*", "write_file")).toBe(false);
  });
});

describe("evaluate", () => {
  it("allows reads inside the workspace", () => {
    expect(evaluate(policy, "fs", "read_file", { path: "/workspace/src/a.ts" })).toMatchObject({ action: "allow", rule: "read-workspace" });
  });
  it("falls through to the default outside the workspace", () => {
    expect(evaluate(policy, "fs", "read_file", { path: "/etc/hosts" })).toMatchObject({ action: "ask", rule: "default" });
  });
  it("denies credential paths before anything else", () => {
    expect(evaluate(policy, "fs", "read_file", { path: "/workspace/.env" }).action).toBe("deny");
    expect(evaluate(policy, "fs", "read_file", { path: "/home/me/.ssh/id_rsa" }).action).toBe("deny");
  });
  it("normalises ../ so prefix rules can't be escaped", () => {
    expect(normaliseArgs({ path: "/workspace/../etc/passwd" })).toEqual({ path: "/etc/passwd" });
    expect(evaluate(policy, "fs", "read_file", { path: "/workspace/../etc/passwd" }).action).toBe("ask");
  });
  it("scopes rules to a server", () => {
    expect(evaluate(policy, "github", "get_issue").action).toBe("allow");
    expect(evaluate(policy, "jira", "get_issue").action).toBe("ask");
  });
  it("returns the rule's reason", () => {
    expect(evaluate(policy, "x", "run_command", { cmd: "ls" })).toMatchObject({ action: "deny", reason: "no shell" });
  });
});

describe("conditions", () => {
  it("supports every operator", () => {
    expect(conditionHolds("abc", { equals: "abc" })).toBe(true);
    expect(conditionHolds(3, { one_of: [1, 2, 3] })).toBe(true);
    expect(conditionHolds("https://x.com", { not_matches: "^http:" })).toBe(true);
    expect(conditionHolds("/tmp/a", { not_prefix: ["/etc", "/root"] })).toBe(true);
    expect(conditionHolds("hello world", { contains: "lo w" })).toBe(true);
    expect(conditionHolds("hello", { not_contains: "x", max_length: 5 })).toBe(true);
    expect(conditionHolds("hello!", { max_length: 5 })).toBe(false);
    expect(conditionHolds(undefined, { exists: false })).toBe(true);
    expect(conditionHolds(undefined, { prefix: "/" })).toBe(false);
  });
});

describe("hidden tools", () => {
  it("hides only unconditionally denied tools", () => {
    expect(isHidden(policy, "fs", "run_command")).toBe(true);
    expect(isHidden(policy, "fs", "read_file")).toBe(false);
  });
});

describe("parsePolicy", () => {
  it("rejects bad actions and regexes", () => {
    expect(() => parsePolicy({ rules: [{ action: "maybe" }] })).toThrow(PolicyError);
    expect(() => parsePolicy({ rules: [{ action: "deny", when: { p: { matches: "(" } } }] })).toThrow(/invalid regex/);
    expect(() => parsePolicy({ default_action: "nope" })).toThrow(PolicyError);
  });
  it("fills defaults", () => {
    const p = parsePolicy({ scanning: { pin_tools: false } });
    expect(p.scanning.pin_tools).toBe(false);
    expect(p.scanning.secrets_in_results).toBe("redact");
    expect(p.default_action).toBe("ask");
  });
});

describe("rate limits", () => {
  it("blocks once the window is full and recovers after it", () => {
    let now = 0;
    const rl = new RateLimiter([{ tool: "search", max: 2, per_seconds: 10 }], () => now);
    expect(rl.check("s", "search")).toBeNull();
    expect(rl.check("s", "search")).toBeNull();
    expect(rl.check("s", "search")).not.toBeNull();
    expect(rl.check("s", "other")).toBeNull();
    now = 11_000;
    expect(rl.check("s", "search")).toBeNull();
  });
});
