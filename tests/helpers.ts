import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { readMessages, writeMessage, type JsonRpcMessage } from "../src/jsonrpc.js";

export const FAKE_SERVER = fileURLToPath(new URL("./fixtures/fake-server.mjs", import.meta.url));

/** A fake MCP client: write requests into the proxy's stdin and await replies from its stdout. */
export class TestClient {
  readonly stdin = new PassThrough();
  readonly stdout = new PassThrough();
  private nextId = 1;
  private waiters = new Map<number, (m: JsonRpcMessage) => void>();

  constructor() {
    readMessages(this.stdout, (m) => {
      const w = this.waiters.get(m.id as number);
      if (w) {
        this.waiters.delete(m.id as number);
        w(m);
      }
    });
  }

  request(method: string, params: unknown = {}): Promise<JsonRpcMessage> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 8000);
      this.waiters.set(id, (m) => { clearTimeout(timer); resolve(m); });
      writeMessage(this.stdin, { jsonrpc: "2.0", id, method, params });
    });
  }

  async initialize() {
    const r = await this.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });
    writeMessage(this.stdin, { jsonrpc: "2.0", method: "notifications/initialized" });
    return r;
  }

  call(name: string, args: Record<string, unknown> = {}) {
    return this.request("tools/call", { name, arguments: args });
  }

  close() {
    this.stdin.end();
  }
}

export const textOf = (m: JsonRpcMessage) => (m.result?.content ?? []).map((c: any) => c.text).join("\n");
