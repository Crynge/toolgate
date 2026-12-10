import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Tool pinning guards against "rug pulls": an MCP server that changes a tool's description or
 * schema after you approved it. The first time Toolgate sees a tool it records a hash; later
 * changes are reported and, by default, the changed tool is withheld until you re-approve it.
 */
export interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: unknown;
  [key: string]: unknown;
}

export interface PinChange {
  tool: string;
  kind: "added" | "changed" | "removed";
}

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value as object).sort().map((k) => `${JSON.stringify(k)}:${stable((value as any)[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function hashTool(tool: ToolDef): string {
  return createHash("sha256").update(stable({ n: tool.name, d: tool.description ?? "", s: tool.inputSchema ?? null })).digest("hex").slice(0, 16);
}

export class PinStore {
  private data: Record<string, Record<string, string>> = {};

  constructor(private path: string | null) {
    if (path && existsSync(path)) this.data = JSON.parse(readFileSync(path, "utf8"));
  }

  /** Compares tools to their pins. New servers are pinned on first sight (trust on first use). */
  compare(server: string, tools: ToolDef[]): { changes: PinChange[]; firstSeen: boolean } {
    const known = this.data[server];
    const current = Object.fromEntries(tools.map((t) => [t.name, hashTool(t)]));
    if (!known) {
      this.data[server] = current;
      this.save();
      return { changes: [], firstSeen: true };
    }
    const changes: PinChange[] = [];
    for (const [name, h] of Object.entries(current)) {
      if (!(name in known)) changes.push({ tool: name, kind: "added" });
      else if (known[name] !== h) changes.push({ tool: name, kind: "changed" });
    }
    for (const name of Object.keys(known)) if (!(name in current)) changes.push({ tool: name, kind: "removed" });
    return { changes, firstSeen: false };
  }

  /** Accept the current definitions as the new trusted baseline. */
  approve(server: string, tools: ToolDef[]): void {
    this.data[server] = Object.fromEntries(tools.map((t) => [t.name, hashTool(t)]));
    this.save();
  }

  forget(server: string): void {
    delete this.data[server];
    this.save();
  }

  private save(): void {
    if (!this.path) return;
    if (dirname(this.path) !== ".") mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, JSON.stringify(this.data, null, 2) + "\n");
  }
}
