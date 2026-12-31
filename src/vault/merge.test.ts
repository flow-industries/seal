import { beforeEach, expect, test } from "bun:test";
import Dexie from "dexie";
import { IDBFactory, IDBKeyRange } from "fake-indexeddb";
import { PLOT_APP } from "../app/profile.ts";
import * as kit from "../testing/kit.ts";
import { type AdminBrowser, adminBrowser, fakeNote } from "../testing/kit.ts";
import type { VaultFiles } from "./files.ts";
import type { FileMerge, MergeFile } from "./session.ts";

Dexie.dependencies.IDBKeyRange = IDBKeyRange;
beforeEach(() => {
  Dexie.dependencies.indexedDB = new IDBFactory();
});

const id = "chart";
const path = "charts/system.json";
const text = (value: string) => new TextEncoder().encode(value);
const untext = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
/** Both edits' lines, each once. */
const union: MergeFile = ({ mine, theirs }) =>
  text(
    [...new Set(`${untext(theirs)},${untext(mine)}`.split(","))].sort().join(),
  );

/** A browser of the same passkey with its own local databases. */
async function browser(admin: AdminBrowser, mergeFile?: MergeFile) {
  Dexie.dependencies.indexedDB = new IDBFactory();
  const runtime = await kit.openAdminVault({
    ...admin,
    port: { ...admin.port, services: { mergeFile } },
  });
  await runtime.sync();
  return runtime;
}
async function write(files: VaultFiles, value: string, at = path) {
  const stored = (await files.list()).find((file) => file.id === id);
  await files.save({ ...stored, id, path: at, bytes: text(value) });
}
async function contents(files: VaultFiles) {
  const listed = await files.list();
  return Promise.all(
    listed.map(async (file) => [
      file.path.replace(/ [0-9a-f]{8}\.json$/, ".json"),
      untext(await files.read(file.id)),
    ]),
  );
}
/** Two browsers holding the chart `base`, then `theirs` saved by one and `mine` waiting in the other. */
async function concurrent(
  mergeFile: MergeFile | undefined,
  { mine, theirs }: { mine: string[]; theirs: string[] },
  at = path,
) {
  const admin = await adminBrowser(fakeNote(PLOT_APP));
  const other = await browser(admin);
  await write(other.files, "base");
  await other.sync();
  const own = await browser(admin, mergeFile);
  for (const value of theirs) await write(other.files, value);
  await other.sync();
  for (const value of mine) await write(own.files, value, at);
  return {
    other,
    own,
    async settle() {
      await own.sync();
      await other.sync();
      const result = [await contents(own.files), await contents(other.files)];
      own.lock();
      other.lock();
      return result;
    },
  };
}

for (const [name, mine, theirs] of [
  ["as often", ["a,base"], ["b,base"]],
  ["less often", ["a,base"], ["b", "b,base"]],
  ["more often", ["a", "a,base"], ["b,base"]],
] as const)
  test(`an app merges two edits into one file when this device edited ${name}`, async () => {
    const asked: FileMerge[] = [];
    const { settle } = await concurrent(
      (file) => {
        asked.push(file);
        return union(file);
      },
      { mine: [...mine], theirs: [...theirs] },
    );
    expect(await settle()).toEqual([
      [[path, "a,b,base"]],
      [[path, "a,b,base"]],
    ]);
    expect(asked).toEqual([
      { id, path, mine: text("a,base"), theirs: text("b,base") },
    ]);
  }, 20_000);

const copies = [
  [path, expect.any(String)],
  ["charts/system conflict.json", expect.any(String)],
];
for (const [name, merge] of [
  ["has no merge", undefined],
  ["declines", () => null],
  [
    "fails",
    () => {
      throw new Error("unreadable");
    },
  ],
] as const)
  test(`both edits stay as separate files when the app ${name}`, async () => {
    const { settle } = await concurrent(merge, {
      mine: ["a,base"],
      theirs: ["b,base"],
    });
    for (const files of await settle()) {
      expect(files).toHaveLength(2);
      expect(files).toEqual(expect.arrayContaining(copies));
      expect(files.map(([, value]) => value).sort()).toEqual([
        "a,base",
        "b,base",
      ]);
    }
  }, 20_000);

test("a merge is never asked for without a waiting edit, a shared path or a live file", async () => {
  let asked = 0;
  const merge: MergeFile = (file) => {
    asked++;
    return union(file);
  };
  const idle = await concurrent(merge, { mine: [], theirs: ["b,base"] });
  expect((await idle.settle())[0]).toEqual([[path, "b,base"]]);
  const moved = await concurrent(
    merge,
    { mine: ["a,base"], theirs: ["b,base"] },
    "charts/moved.json",
  );
  expect((await moved.settle())[0]).toHaveLength(2);
  const removed = await concurrent(merge, { mine: ["a,base"], theirs: [] });
  const [file] = await removed.other.files.list();
  if (!file) throw new Error("Missing file");
  await removed.other.files.erase(id, file);
  await removed.other.sync();
  expect((await removed.settle())[0]).toEqual([
    ["charts/system recovered draft.json", "a,base"],
  ]);
  expect(asked).toBe(0);
}, 30_000);

test("an edit made on merged bytes merges again on the next change", async () => {
  const { own, other, settle } = await concurrent(union, {
    mine: ["a,base"],
    theirs: ["b,base"],
  });
  await own.sync();
  await other.sync();
  await write(other.files, "a,b,base,c");
  await other.sync();
  await write(own.files, "a,b,base,d");
  expect(await settle()).toEqual([
    [[path, "a,b,base,c,d"]],
    [[path, "a,b,base,c,d"]],
  ]);
}, 20_000);
