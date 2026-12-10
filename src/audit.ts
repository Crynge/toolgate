import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

export interface AuditEvent {
  ts: string;
  server: string;
  event: "call" | "result" | "tools_list" | "pin_change" | "description_flag" | "result_flag";
  tool?: string;
  decision?: "allow" | "deny" | "ask";
  outcome?: "forwarded" | "blocked" | "approved" | "rejected" | "timeout" | "rate_limited";
  rule?: string;
  reason?: string;
  args?: unknown;
  approver?: string;
  latency_ms?: number;
  result_bytes?: number;
  is_error?: boolean;
  flags?: string[];
  detail?: unknown;
}

export class AuditLog {
  constructor(private path: string | null) {
    if (path && dirname(path) !== ".") mkdirSync(dirname(path), { recursive: true });
  }

  write(event: Omit<AuditEvent, "ts">): AuditEvent {
    const full = { ts: new Date().toISOString(), ...event } as AuditEvent;
    if (this.path) appendFileSync(this.path, JSON.stringify(full) + "\n");
    return full;
  }
}

export function readAudit(path: string): AuditEvent[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter(Boolean)
    .flatMap((line) => {
      try {
        return [JSON.parse(line) as AuditEvent];
      } catch {
        return [];
      }
    });
}

export function summariseAudit(events: AuditEvent[]) {
  const calls = events.filter((e) => e.event === "call");
  const byOutcome: Record<string, number> = {};
  const byTool: Record<string, number> = {};
  for (const e of calls) {
    byOutcome[e.outcome ?? "unknown"] = (byOutcome[e.outcome ?? "unknown"] ?? 0) + 1;
    const key = `${e.server}/${e.tool}`;
    byTool[key] = (byTool[key] ?? 0) + 1;
  }
  return {
    calls: calls.length,
    byOutcome,
    topTools: Object.entries(byTool).sort((a, b) => b[1] - a[1]).slice(0, 10),
    flagged: events.filter((e) => e.flags?.length).length,
    pinChanges: events.filter((e) => e.event === "pin_change").length,
    avgLatencyMs: (() => {
      const r = events.filter((e) => e.event === "result" && typeof e.latency_ms === "number");
      return r.length ? Math.round(r.reduce((s, e) => s + (e.latency_ms ?? 0), 0) / r.length) : null;
    })(),
  };
}
