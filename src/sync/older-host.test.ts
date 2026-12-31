import { afterEach, expect, test } from "bun:test";
import Dexie from "dexie";
import { IDBKeyRange, indexedDB } from "fake-indexeddb";
import {
  SYNC_OLDER_COPY,
  SYNC_PENDING,
  SYNC_UNDECIDED,
  SYNCED,
  type SyncStatus,
} from "../app/runtime.ts";
import { synchronizedRuntime } from "../app/synchronized-runtime.ts";
import { createVaultKey } from "../crypto/index.ts";
import {
  createSession,
  type MergeFile,
  type VaultSession,
} from "../vault/session.ts";
import {
  databaseName,
  pendingWrites,
  retireEarlierEpochs,
  revisionDigest,
  strandedEdits,
  VaultDatabase,
} from "../vault/storage.ts";
import { SyncFailure } from "./records.ts";
import { VaultSyncEngine } from "./vault-engine.ts";
import type {
  VaultSnapshot,
  VaultSnapshotTransport,
} from "./vault-snapshot.ts";

Dexie.dependencies.indexedDB = indexedDB;
Dexie.dependencies.IDBKeyRange = IDBKeyRange;

const owner = "did:plc:older-host";
const encoder = new TextEncoder();
const closing: (() => void)[] = [];
afterEach(() => {
  for (const close of closing.splice(0)) close();
});

/** A host that keeps every record it took, so a test can restore one from a backup. */
function host() {
  const records: VaultSnapshot[] = [{ cid: "empty", entries: [] }];
  let current = records[0];
  let frozen = false;
  const transport: VaultSnapshotTransport = {
    version: 2,
    readSnapshot: async () => structuredClone(current),
    async writeSnapshot(entries, expectedCid) {
      if (current.cid !== expectedCid) throw new SyncFailure("conflict", "CAS");
      const record = {
        cid: `record-${records.length}`,
        entries: structuredClone(entries),
      };
      records.push(record);
      if (!frozen) current = record;
      return { cid: record.cid };
    },
  };
  return {
    transport,
    writes: () => records.length - 1,
    backup: () => current,
    restore(record: VaultSnapshot) {
      current = record;
    },
    freeze() {
      frozen = true;
    },
  };
}
async function devices(count: number, mergeFile?: MergeFile) {
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const server = host();
  const opened = Array.from({ length: count }, (_, index) => {
    const session = createSession({ owner, vault, key, mergeFile });
    Object.defineProperty(session, "database", {
      value: new VaultDatabase(owner, `${vault}-${index}`),
    });
    const engine = new VaultSyncEngine(session, server.transport);
    closing.push(() => {
      engine.stop();
      session.lock();
    });
    return { session, engine };
  });
  /** The device after its app restarted: a new session over the same local database. */
  const reopened = (index: number) => {
    opened[index].engine.stop();
    opened[index].session.lock();
    const session = createSession({ owner, vault, key });
    Object.defineProperty(session, "database", {
      value: new VaultDatabase(owner, `${vault}-${index}`),
    });
    const engine = new VaultSyncEngine(session, server.transport);
    closing.push(() => {
      engine.stop();
      session.lock();
    });
    return { session, engine };
  };
  return { server, opened, vault, reopened };
}
async function attached(
  { session, engine }: { session: VaultSession; engine: VaultSyncEngine },
  id: string,
  ...texts: string[]
) {
  for (const text of texts) {
    const row = await session.database.items.get(id);
    const base = row && {
      revision: row.revision,
      digest: await revisionDigest(row),
    };
    await session.saveAsset(id, "file.bin", encoder.encode(text), base);
    await engine.sync();
  }
}
const sources = async (session: VaultSession) =>
  (await session.export())
    .map((file) => new TextDecoder().decode(file.bytes))
    .sort();
async function edited(
  { session, engine }: { session: VaultSession; engine: VaultSyncEngine },
  id: string,
  ...texts: string[]
) {
  for (const text of texts) {
    await session.save(id, text);
    await engine.sync();
  }
}

test("a host restored from a backup gets the newer text back byte for byte, and later edits still leave the device", async () => {
  const { server, opened } = await devices(2);
  const [known, fresh] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second", "third");
  const newest = server.backup().entries;

  server.restore(backup);
  expect(await known.engine.sync(false)).toMatchObject({
    behind: 1,
    restored: false,
  });
  expect(await known.session.open(id)).toBe("third");
  expect(await known.engine.sync()).toMatchObject({
    behind: 0,
    restored: true,
  });
  expect(server.backup().entries).toEqual(newest);

  await edited(known, id, "fourth");
  await fresh.engine.sync();
  expect(await sources(fresh.session)).toEqual(["fourth"]);
  expect(await sources(known.session)).toEqual(["fourth"]);
});

test("an edit waiting when the host goes back is saved over the older text without a copy", async () => {
  const { server, opened } = await devices(1);
  const [known] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second");
  await known.session.save(id, "written meanwhile");
  server.restore(backup);
  expect(await known.engine.sync()).toMatchObject({
    synced: 1,
    restored: true,
  });
  expect(await sources(known.session)).toEqual(["written meanwhile"]);
  expect(await known.session.database.outbox.count()).toBe(0);
});

test("a note the older record lacks counts as waiting until it is put back", async () => {
  const { server, opened } = await devices(2);
  const [known, fresh] = opened;
  const first = await known.session.create("one.md");
  await edited(known, first, "one");
  const backup = server.backup();
  const second = await known.session.create("two.md");
  await edited(known, second, "two");

  server.restore(backup);
  expect((await known.engine.sync(false)).behind).toBe(1);
  expect((await known.engine.sync()).restored).toBe(true);
  await fresh.engine.sync();
  expect(await sources(fresh.session)).toEqual(["one", "two"]);
});

test("each device puts back the part of the newer history it holds", async () => {
  const { server, opened } = await devices(2);
  const [partial, complete] = opened;
  const id = await partial.session.create("note.md");
  await edited(partial, id, "first");
  const backup = server.backup();
  await edited(partial, id, "second");
  await complete.engine.sync();
  await edited(complete, id, "third");

  server.restore(backup);
  expect((await partial.engine.sync()).restored).toBe(true);
  expect((await complete.engine.sync()).restored).toBe(true);
  await partial.engine.sync();
  for (const { session } of opened)
    expect(await sources(session)).toEqual(["third"]);
});

test("another device's edit of the older text is never replaced: the note waits, other notes sync, and the person can keep both", async () => {
  const { server, opened } = await devices(3);
  const [known, other, fresh] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second", "third", "fourth");

  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "from the other device");
  await known.session.save(id, "fifth, unsent");
  const unrelated = await known.session.create("unrelated.md");
  await known.session.save(unrelated, "unrelated");
  await known.engine.sync();
  expect(known.engine.undecided()).toEqual([id]);
  expect(await known.session.open(id)).toBe("fifth, unsent");
  expect(await known.session.database.outbox.count()).toBe(1);

  const writes = server.writes();
  await known.engine.sync();
  expect(server.writes()).toBe(writes);
  await fresh.engine.sync();
  expect(await sources(fresh.session)).toEqual([
    "from the other device",
    "unrelated",
  ]);

  await known.engine.keepBoth();
  await known.engine.sync();
  expect(known.engine.undecided()).toEqual([]);
  expect(await known.session.open(id)).toBe("fifth, unsent");
  for (const { engine, session } of [other, fresh, known]) {
    await engine.sync();
    expect(await sources(session)).toEqual([
      "fifth, unsent",
      "from the other device",
      "unrelated",
    ]);
  }
});

test("keeping both covers only the version the person was asked about", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "2", "3", "4", "5", "6");
  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "asked about");
  await known.engine.sync();
  await known.engine.keepBoth();
  await edited(other, id, "written since");
  await known.engine.sync();
  expect(known.engine.undecided()).toEqual([id]);
  expect(await sources(known.session)).toEqual(["6"]);
});

test("a revision written past this device's own, on a host that went back, keeps this device's text beside it", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  const steady = await known.session.create("steady.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second");
  await edited(known, steady, "steady, newer");
  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "a", "b", "c");
  await known.engine.sync();
  expect(await known.session.open(id)).toBe("c");
  expect(await sources(known.session)).toEqual([
    "c",
    "second",
    "steady, newer",
  ]);
});

for (const [kind, write] of [
  ["note", edited],
  ["attachment", attached],
] as const)
  test.each(["open", "restarted", "read-only"] as const)(
    `an undecided ${kind} the other device then writes past keeps this device's version beside it (%s)`,
    async (how) => {
      const { server, opened, reopened } = await devices(2);
      const [first, other] = opened;
      const id =
        kind === "note"
          ? await first.session.create("note.md")
          : crypto.randomUUID();
      await write(first, id, "first");
      const backup = server.backup();
      await write(first, id, "second", "third");
      server.restore(backup);
      // The read-only sync sees the older record itself; the others see the edit made on it.
      if (how === "read-only")
        expect((await first.engine.sync(false)).behind).toBe(1);
      await other.engine.sync();
      await write(other, id, "other 2");
      if (how !== "read-only") {
        await first.engine.sync();
        expect(first.engine.undecided()).toEqual([id]);
      }
      await write(other, id, "other 3", "other 4");
      const known = how === "restarted" ? reopened(0) : first;
      await known.engine.sync();
      expect(await sources(known.session)).toEqual(["other 4", "third"]);
      expect(await known.session.database.ahead.count()).toBe(0);
      await known.engine.sync();
      await other.engine.sync();
      expect(await sources(other.session)).toEqual(["other 4", "third"]);
    },
  );

test("a file written on a host this device saw go back is kept beside this device's edit, never merged with it", async () => {
  let asked = 0;
  const { server, opened } = await devices(2, ({ mine }) => {
    asked++;
    return mine;
  });
  const [known, other] = opened;
  const id = crypto.randomUUID();
  await attached(known, id, "first");
  const backup = server.backup();
  await attached(known, id, "second", "third");
  server.restore(backup);
  await known.engine.sync(false);
  await other.engine.sync();
  await attached(other, id, "one", "two", "three", "four");
  const [row] = await known.session.listAssets();
  await known.session.saveAsset(id, "file.bin", encoder.encode("unsent"), row);
  await known.engine.sync();
  expect(asked).toBe(0);
  expect(await sources(known.session)).toEqual(["four", "unsent"]);
});

test("while one note is undecided, another device's edits of other notes leave no copies", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  const steady = await known.session.create("steady.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second", "third");
  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "elsewhere");
  await known.session.save(steady, "unsent");
  await known.engine.sync();
  expect(await known.session.database.ahead.toArray()).toEqual([{ id }]);
  await other.engine.sync();
  for (const text of ["steady 1", "steady 2"]) {
    await edited(other, steady, text);
    await known.engine.sync();
    expect(await sources(known.session)).toEqual([text, "third"]);
  }
  expect(known.engine.undecided()).toEqual([id]);
});

test("a deletion the person accepted isn't undone when the host returns the note's old revision", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "2", "3", "4", "5");
  const full = server.backup();
  server.restore(backup);
  await other.engine.sync();
  await other.session.permanentRemove(id);
  await other.engine.sync();
  await known.engine.sync();
  expect(known.engine.undecided()).toEqual([id]);
  await known.engine.keepBoth();
  await known.engine.sync();
  const drafts = await known.session.listNotes();
  expect(drafts).toHaveLength(1);
  expect(drafts[0]?.id).not.toBe(id);

  server.restore(full);
  expect((await known.engine.sync()).restored).toBe(true);
  expect(await known.session.listNotes()).toEqual(drafts);
});

test("a deletion the person accepted settles on every device when the host then returns the text", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "2", "3", "4", "5");
  const full = server.backup();
  server.restore(backup);
  await other.engine.sync();
  await other.session.permanentRemove(id);
  await other.engine.sync();
  await known.engine.sync();
  await known.engine.keepBoth();
  await known.engine.sync();

  server.restore(full);
  await other.engine.sync();
  for (const { engine } of [known, other, known, other]) await engine.sync();
  const writes = server.writes();
  for (const { engine } of [known, other, known, other]) await engine.sync();
  expect(server.writes()).toBe(writes);
  for (const { session } of opened)
    expect((await session.listNotes()).some((note) => note.id === id)).toBe(
      false,
    );
  expect(await sources(known.session)).toEqual(await sources(other.session));
  expect(await sources(known.session)).toContain("5");
});

test("a mark for an item that never arrived doesn't count as unsent", async () => {
  const { opened, vault } = await devices(1);
  const [{ session, engine }] = opened;
  await session.create("note.md");
  await engine.sync();
  await session.database.ahead.put({ id: "never-arrived" });
  expect(await pendingWrites(owner, `${vault}-0`, 1)).toBe(0);
});

test("a revision this device already had is older whatever its counter, and leaves no copy", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "2", "3", "4");
  const full = server.backup();
  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "elsewhere");
  await known.engine.sync();
  await known.engine.keepBoth();
  await known.engine.sync(false);
  await known.session.save(id, "5");
  server.restore(full);
  await known.engine.sync();
  expect(await sources(known.session)).toEqual(["5", "elsewhere"]);
  expect(await known.session.database.outbox.count()).toBe(0);
});

test("a version only this device still has counts as unsent, and outlives a re-key until it is discarded", async () => {
  const { server, opened, vault } = await devices(2);
  const [known, other] = opened;
  const name = `${vault}-0`;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second", "third");
  expect(await pendingWrites(owner, name, 1)).toBe(0);
  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "elsewhere");
  await known.engine.sync();
  expect(known.session.database.name).toBe(databaseName(owner, name, 1));
  expect(await known.session.database.outbox.count()).toBe(0);
  expect(await pendingWrites(owner, name, 1)).toBe(1);
  expect(await retireEarlierEpochs(owner, name, 2)).toEqual({
    epoch: 1,
    count: 1,
  });
  expect(await known.session.open(id)).toBe("third");
  const file = JSON.parse(await (await strandedEdits(owner, name, 1)).text());
  expect(file.edits.map((edit: { id: string }) => edit.id)).toEqual([id]);

  await known.engine.keepBoth();
  await known.engine.sync();
  expect(await pendingWrites(owner, name, 1)).toBe(0);
});

test("a host that keeps returning the older copy gets it back once, then sync stops and says so", async () => {
  const { server, opened } = await devices(1);
  const [{ session }] = opened;
  const id = await session.create("note.md");
  const runtime = synchronizedRuntime(session, async () => server.transport);
  closing.push(() => runtime.lock());
  const statuses: SyncStatus[] = [];
  runtime.subscribe((status) => {
    statuses.push(status);
  });
  await runtime.sync();
  await session.save(id, "first");
  await runtime.sync();
  const backup = server.backup();
  await session.save(id, "second");
  await runtime.sync();
  expect(statuses.at(-1)).toBe(SYNCED);
  expect(runtime.restoredAt()).toBeUndefined();

  server.restore(backup);
  server.freeze();
  await runtime.sync();
  expect(runtime.restoredAt()).toBeNumber();
  const writes = server.writes();
  await session.save(id, "third");
  await runtime.sync();
  await runtime.sync();
  expect(statuses.at(-1)).toBe(SYNC_OLDER_COPY);
  expect(server.writes()).toBe(writes);
  expect(await session.open(id)).toBe("third");
  expect(await session.database.outbox.count()).toBe(1);
});

test("the status never says Synced while the host lacks a published note or holds an undecided one", async () => {
  const { server, opened } = await devices(2);
  const [{ session }, other] = opened;
  const id = await session.create("note.md");
  const refusing: VaultSnapshotTransport = {
    ...server.transport,
    async writeSnapshot(entries, cid) {
      if (refuse) throw new SyncFailure("offline", "Unavailable");
      return server.transport.writeSnapshot(entries, cid);
    },
  };
  let refuse = false;
  const runtime = synchronizedRuntime(session, async () => refusing);
  closing.push(() => runtime.lock());
  let status: SyncStatus | undefined;
  runtime.subscribe((next) => {
    status = next;
  });
  const empty = server.backup();
  await session.save(id, "first");
  await runtime.sync();
  const backup = server.backup();
  await session.save(id, "second");
  await runtime.sync();
  await session.save(id, "third");
  await runtime.sync();
  expect(status).toBe(SYNCED);

  refuse = true;
  server.restore(empty);
  await runtime.sync();
  expect(await session.database.outbox.count()).toBe(0);
  expect(status).not.toBe(SYNCED);
  expect(status).not.toBe(SYNC_PENDING);
  refuse = false;
  await runtime.sync();
  expect(status).toBe(SYNCED);

  server.restore(backup);
  await other.engine.sync();
  await edited(other, id, "elsewhere");
  await runtime.sync();
  expect(status).toBe(SYNC_UNDECIDED);
  expect(runtime.undecided()).toEqual([id]);
  await runtime.keepBoth();
  expect(status).toBe(SYNCED);
  expect(await sources(session)).toEqual(["elsewhere", "third"]);
});

test("a deletion written without this device's version, after the host lost it, leaves that version as a draft", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second");
  server.restore(backup);
  await other.engine.sync();
  await other.session.permanentRemove(id);
  await other.engine.sync();
  await known.engine.sync();
  expect(known.engine.undecided()).toEqual([]);
  await other.engine.sync();
  for (const { session } of opened)
    expect(await sources(session)).toEqual(["second"]);
});

test("a version this device put back is not kept as a draft when it is deleted later", async () => {
  const { server, opened } = await devices(2);
  const [known, other] = opened;
  const id = await known.session.create("note.md");
  await edited(known, id, "first");
  const backup = server.backup();
  await edited(known, id, "second");
  server.restore(backup);
  expect(await known.engine.sync()).toMatchObject({ restored: true });
  await other.engine.sync();
  await other.session.permanentRemove(id);
  await other.engine.sync();
  await known.engine.sync();
  for (const { session } of opened) expect(await sources(session)).toEqual([]);
});
