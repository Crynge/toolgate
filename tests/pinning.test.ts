import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { hashTool, PinStore } from "../src/pinning.js";

const t = (name: string, description = "d", inputSchema: unknown = { type: "object" }) => ({ name, description, inputSchema });

describe("pinning", () => {
  it("hashes independently of key order", () => {
    expect(hashTool({ name: "a", inputSchema: { x: 1, y: 2 } })).toBe(hashTool({ name: "a", inputSchema: { y: 2, x: 1 } }));
    expect(hashTool(t("a", "one"))).not.toBe(hashTool(t("a", "two")));
  });

  it("trusts on first use, then reports changes", () => {
    const path = join(mkdtempSync(join(tmpdir(), "tg-")), "pins.json");
    const store = new PinStore(path);
    expect(store.compare("srv", [t("a"), t("b")])).toEqual({ changes: [], firstSeen: true });
    expect(JSON.parse(readFileSync(path, "utf8")).srv.a).toHaveLength(16);

    const again = new PinStore(path);
    const { changes } = again.compare("srv", [t("a", "changed"), t("c")]);
    expect(changes).toEqual(expect.arrayContaining([
      { tool: "a", kind: "changed" },
      { tool: "c", kind: "added" },
      { tool: "b", kind: "removed" },
    ]));
    again.approve("srv", [t("a", "changed"), t("c")]);
    expect(again.compare("srv", [t("a", "changed"), t("c")]).changes).toEqual([]);
    again.forget("srv");
    expect(again.compare("srv", [t("z")]).firstSeen).toBe(true);
  });
});
