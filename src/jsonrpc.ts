import type { Readable, Writable } from "node:stream";

/** A JSON-RPC 2.0 message as used by MCP's stdio transport (one JSON object per line). */
export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: any;
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

export const isRequest = (m: JsonRpcMessage) => typeof m.method === "string" && m.id !== undefined && m.id !== null;
export const isResponse = (m: JsonRpcMessage) => m.method === undefined && m.id !== undefined;

/** Reads newline-delimited JSON from a stream. Lines that aren't JSON go to `onInvalid`. */
export function readMessages(
  stream: Readable,
  onMessage: (msg: JsonRpcMessage) => void,
  onInvalid: (line: string) => void = () => {},
): void {
  let buffer = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => {
    buffer += chunk;
    let nl: number;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl).replace(/\r$/, "");
      buffer = buffer.slice(nl + 1);
      if (!line.trim()) continue;
      try {
        onMessage(JSON.parse(line));
      } catch {
        onInvalid(line);
      }
    }
  });
}

export function writeMessage(stream: Writable, msg: JsonRpcMessage): void {
  stream.write(JSON.stringify(msg) + "\n");
}

export function toolError(id: JsonRpcMessage["id"], text: string): JsonRpcMessage {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}
