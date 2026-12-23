import { expect, test } from "bun:test";
import { repairGraph } from "../vault/graph.ts";
import { type ItemKind, newId, type VaultItem } from "../vault/model.ts";
import { conflictCopy, draftAfterTombstone } from "./conflicts.ts";

function named(name: string, kind: ItemKind, format?: "md" | "mdx") {
  const item: VaultItem = {
    id: newId(),
    kind,
    name,
    parent: null,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    bytes: new Uint8Array(),
  };
  return format ? { ...item, format } : item;
}

test.each([
  ["pic.png", "asset", undefined, "pic", ".png"],
  ["Scan.PDF", "asset", undefined, "Scan", ".PDF"],
  ["backup.tar.gz", "asset", undefined, "backup.tar", ".gz"],
  ["LICENSE", "asset", undefined, "LICENSE", ""],
  [".gitignore", "asset", undefined, ".gitignore", ""],
  [".env.local", "asset", undefined, ".env", ".local"],
  ["Notes v1. final", "asset", undefined, "Notes v1. final", ""],
  ["note.md", "note", "md", "note", ".md"],
  ["v1.2", "folder", undefined, "v1.2", ""],
] as const)(
  "a copy of %s keeps its extension last",
  (name, kind, format, base, extension) => {
    const item = named(name, kind, format);
    const none = new Set<string>();
    for (const [copy, label] of [
      [conflictCopy(item, none), "conflict"],
      [draftAfterTombstone(item, none), "recovered draft"],
    ] as const) {
      const start = `${base} ${label} `;
      expect(copy.name.startsWith(start)).toBe(true);
      expect(copy.name.slice(start.length)).toMatch(/^[0-9a-f]{8}/u);
      expect(copy.name.slice(start.length + 8)).toBe(extension);
    }
    const { items } = repairGraph([item, { ...item, id: newId() }]);
    expect(items.map((value) => value.name).sort()).toEqual(
      [name, `${base} conflict 2${extension}`].sort(),
    );
  },
);

test("a long attachment name is cut before its extension", () => {
  const copy = conflictCopy(
    named(`${"é".repeat(125)}.png`, "asset"),
    new Set(),
  );
  expect(new TextEncoder().encode(copy.name).length).toBeLessThanOrEqual(255);
  expect(copy.name).toMatch(/ conflict [0-9a-f]{8}\.png$/u);
});
