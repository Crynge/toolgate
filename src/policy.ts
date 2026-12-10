import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { parse as parseYaml } from "yaml";
import { globMatch } from "./glob.js";

export type Action = "allow" | "deny" | "ask";
export type ScanMode = "off" | "warn" | "redact" | "block";

export interface Condition {
  equals?: unknown;
  one_of?: unknown[];
  matches?: string;
  not_matches?: string;
  prefix?: string | string[];
  not_prefix?: string | string[];
  contains?: string;
  not_contains?: string;
  max_length?: number;
  exists?: boolean;
}

export interface Rule {
  name?: string;
  server?: string | string[];
  tool?: string | string[];
  action: Action;
  reason?: string;
  /** Argument conditions keyed by dotted path, e.g. `path` or `options.recursive`. All must hold. */
  when?: Record<string, Condition>;
}

export interface RateLimit {
  server?: string | string[];
  tool?: string | string[];
  max: number;
  per_seconds: number;
}

export interface Policy {
  version: 1;
  default_action: Action;
  rules: Rule[];
  rate_limits: RateLimit[];
  scanning: {
    secrets_in_arguments: "off" | "warn" | "ask" | "block";
    secrets_in_results: ScanMode;
    injection_in_results: ScanMode;
    injection_in_descriptions: ScanMode;
    pin_tools: boolean;
  };
  approvals: {
    timeout_seconds: number;
    on_timeout: "allow" | "deny";
    port: number;
    webhook_url?: string;
  };
  audit: { path: string; log_arguments: boolean };
}

export const DEFAULT_POLICY: Policy = {
  version: 1,
  default_action: "ask",
  rules: [],
  rate_limits: [],
  scanning: {
    secrets_in_arguments: "ask",
    secrets_in_results: "redact",
    injection_in_results: "warn",
    injection_in_descriptions: "block",
    pin_tools: true,
  },
  approvals: { timeout_seconds: 120, on_timeout: "deny", port: 7311 },
  audit: { path: "toolgate-audit.jsonl", log_arguments: true },
};

export class PolicyError extends Error {}

const ACTIONS = new Set(["allow", "deny", "ask"]);

export function parsePolicy(raw: unknown): Policy {
  if (raw == null) return structuredClone(DEFAULT_POLICY);
  if (typeof raw !== "object") throw new PolicyError("policy must be a YAML or JSON object");
  const r = raw as Record<string, any>;
  const p: Policy = structuredClone(DEFAULT_POLICY);
  if (r.default_action !== undefined) {
    if (!ACTIONS.has(r.default_action)) throw new PolicyError(`default_action must be allow, deny or ask`);
    p.default_action = r.default_action;
  }
  p.rules = (r.rules ?? []).map((rule: any, i: number) => {
    if (!rule || !ACTIONS.has(rule.action)) throw new PolicyError(`rule ${i + 1}: action must be allow, deny or ask`);
    if (rule.when) {
      for (const [path, cond] of Object.entries(rule.when as Record<string, Condition>)) {
        for (const key of ["matches", "not_matches"] as const) {
          if (cond?.[key] !== undefined) {
            try { new RegExp(cond[key]!); } catch { throw new PolicyError(`rule ${i + 1}: invalid regex for ${path}.${key}`); }
          }
        }
      }
    }
    return rule as Rule;
  });
  p.rate_limits = (r.rate_limits ?? []).map((rl: any, i: number) => {
    if (!(rl?.max > 0) || !(rl?.per_seconds > 0)) throw new PolicyError(`rate limit ${i + 1}: max and per_seconds must be positive`);
    return rl as RateLimit;
  });
  Object.assign(p.scanning, r.scanning ?? {});
  Object.assign(p.approvals, r.approvals ?? {});
  Object.assign(p.audit, r.audit ?? {});
  if (p.audit.path.startsWith("~/")) p.audit.path = homedir() + p.audit.path.slice(1);
  return p;
}

export function loadPolicy(path: string): Policy {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new PolicyError(`cannot read policy file ${path}; run \`toolgate init\` to create one`);
  }
  return parsePolicy(path.endsWith(".json") ? JSON.parse(text) : parseYaml(text));
}

export function getPath(obj: unknown, path: string): unknown {
  let cur: any = obj;
  for (const key of path.split(".")) {
    if (cur == null || typeof cur !== "object") return undefined;
    cur = cur[key];
  }
  return cur;
}

const asList = (v: string | string[]) => (Array.isArray(v) ? v : [v]);

export function conditionHolds(value: unknown, c: Condition): boolean {
  if (c.exists !== undefined && (value !== undefined) !== c.exists) return false;
  if (value === undefined) return c.exists === false || Object.keys(c).every((k) => k === "exists");
  const s = typeof value === "string" ? value : JSON.stringify(value);
  if (c.equals !== undefined && JSON.stringify(value) !== JSON.stringify(c.equals)) return false;
  if (c.one_of && !c.one_of.some((o) => JSON.stringify(o) === JSON.stringify(value))) return false;
  if (c.matches !== undefined && !new RegExp(c.matches).test(s)) return false;
  if (c.not_matches !== undefined && new RegExp(c.not_matches).test(s)) return false;
  if (c.prefix !== undefined && !asList(c.prefix).some((p) => s.startsWith(p))) return false;
  if (c.not_prefix !== undefined && asList(c.not_prefix).some((p) => s.startsWith(p))) return false;
  if (c.contains !== undefined && !s.includes(c.contains)) return false;
  if (c.not_contains !== undefined && s.includes(c.not_contains)) return false;
  if (c.max_length !== undefined && s.length > c.max_length) return false;
  return true;
}

export interface Decision {
  action: Action;
  rule: string;
  reason?: string;
}

/** Normalise file-path arguments so `../` tricks can't slip past prefix rules. */
export function normaliseArgs(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args ?? {})) {
    if (typeof v === "string" && /(?:^|\/)\.\.(?:\/|$)/.test(v) && v.startsWith("/")) {
      const parts: string[] = [];
      for (const seg of v.split("/")) {
        if (seg === "..") parts.pop();
        else if (seg && seg !== ".") parts.push(seg);
      }
      out[k] = "/" + parts.join("/");
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function evaluate(policy: Policy, server: string, tool: string, args: Record<string, unknown> = {}): Decision {
  const norm = normaliseArgs(args);
  for (const [i, rule] of policy.rules.entries()) {
    if (!globMatch(rule.server, server) || !globMatch(rule.tool, tool)) continue;
    if (rule.when && !Object.entries(rule.when).every(([path, cond]) => conditionHolds(getPath(norm, path), cond))) continue;
    return { action: rule.action, rule: rule.name ?? `rule ${i + 1}`, reason: rule.reason };
  }
  return { action: policy.default_action, rule: "default" };
}

/**
 * Is this tool hidden from the agent entirely? True when every call to it would be denied:
 * an unconditional deny covers it and no earlier conditional rule could let a call through.
 */
export function isHidden(policy: Policy, server: string, tool: string): boolean {
  for (const rule of policy.rules) {
    if (!globMatch(rule.server, server) || !globMatch(rule.tool, tool)) continue;
    if (rule.when) {
      if (rule.action === "deny") continue;
      return false;
    }
    return rule.action === "deny";
  }
  return policy.default_action === "deny";
}

export class RateLimiter {
  private hits = new Map<number, number[]>();
  constructor(private limits: RateLimit[], private now: () => number = Date.now) {}

  /** Records a call and returns the limit it breaks, if any. */
  check(server: string, tool: string): RateLimit | null {
    const t = this.now();
    for (const [i, rl] of this.limits.entries()) {
      if (!globMatch(rl.server, server) || !globMatch(rl.tool, tool)) continue;
      const window = (this.hits.get(i) ?? []).filter((ts) => t - ts < rl.per_seconds * 1000);
      if (window.length >= rl.max) {
        this.hits.set(i, window);
        return rl;
      }
      window.push(t);
      this.hits.set(i, window);
    }
    return null;
  }
}
