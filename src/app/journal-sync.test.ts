import { describe, expect, test } from "bun:test";
import Dexie from "dexie";
import { IDBKeyRange, indexedDB } from "fake-indexeddb";
import { passkeyPort } from "../../tests/passkey-port.ts";
import { memoryPds, signedVault } from "../../tests/unlock-fixture.ts";
import { passkeyAdmin } from "../crypto/access.ts";
import { createVaultKey } from "../crypto/index.ts";
import { VaultSyncEngine } from "../sync/vault-engine.ts";
import { VaultTransport } from "../sync/vault-transport.ts";
import { createSession, type VaultSession } from "../vault/session.ts";
import { VaultDatabase } from "../vault/storage.ts";
import { unlockVault } from "./unlock.ts";

Dexie.dependencies.indexedDB = indexedDB;
Dexie.dependencies.IDBKeyRange = IDBKeyRange;

function patterned(length: number) {
  const pattern = crypto.getRandomValues(new Uint8Array(65_536));
  const bytes = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += pattern.length)
    bytes.set(pattern.subarray(0, length - offset), offset);
  return bytes;
}

const CREDENTIAL = "am91cm5hbA";
const PRF = new Uint8Array(32).fill(5);

async function world(owner: string) {
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const pds = memoryPds(owner);
  const admin = await passkeyAdmin(PRF, CREDENTIAL, owner);
  const state = await signedVault(
    key,
    { did: owner, vault, epoch: 1 },
    [admin.recipient],
    admin,
  );
  const options = { key, did: owner, ...state };
  const sessions: VaultSession[] = [];
  const engines: VaultSyncEngine[] = [];
  return {
    key,
    owner,
    vault,
    pds,
    options,
    /** Writes the empty vault an unlock's setup would. */
    async create() {
      const setup = new VaultTransport(pds.rpc, options);
      await setup.writeSnapshot([], null);
      setup.stop();
    },
    /** One browser profile: sessions sharing a `device` share its IndexedDB, as tabs do. */
    session(device?: string) {
      const session = createSession({ owner, vault, key });
      if (device)
        Object.defineProperty(session, "database", {
          value: new VaultDatabase(owner, `${vault}-${device}`),
        });
      sessions.push(session);
      return session;
    },
    engine(session: VaultSession) {
      const engine = new VaultSyncEngine(
        session,
        new VaultTransport(pds.rpc, options),
      );
      engines.push(engine);
      return engine;
    },
    baseLinks() {
      return (pds.stored?.value.blobs ?? [])
        .slice(0, -1)
        .map((blob) => blob.ref.$link);
    },
    finish() {
      for (const engine of engines) engine.stop();
      for (const session of sessions) session.lock();
      key.fill(0);
    },
  };
}

async function readable(session: VaultSession) {
  const notes = await session.listNotes();
  return new Map(
    await Promise.all(
      notes.map(
        async (note) => [note.path, await session.open(note.id)] as const,
      ),
    ),
  );
}

const synced = async (engine: VaultSyncEngine) =>
  expect((await engine.sync()).blocked).toBeUndefined();

describe.each([
  ["two tabs sharing one database", false],
  ["two devices", true],
])("%s", (_, separate) => {
  test("writing at once keep every edit and reuse the base", async () => {
    const w = await world(`did:plc:race-${separate}`);
    const one = w.session("one");
    const two = w.session(separate ? "two" : "one");
    try {
      await w.create();
      await one.import([
        { path: "large.bin", bytes: patterned(5 * 1024 * 1024) },
      ]);
      const a = await one.create("a.md");
      const b = await one.create("b.md");
      const first = w.engine(one);
      const second = w.engine(two);
      await synced(first);
      await synced(second);
      const base = w.baseLinks();
      expect(base).toHaveLength(3);
      for (const round of [1, 2, 3]) {
        const before = w.pds.conflicts;
        await one.save(a, `a ${round}`);
        await two.save(b, `b ${round}`);
        w.pds.holdPuts(2);
        const uploads = w.pds.uploads;
        const puts = w.pds.puts;
        const results = await Promise.all([first.sync(), second.sync()]);
        for (const result of results) expect(result.blocked).toBeUndefined();
        expect(w.pds.conflicts).toBeGreaterThan(before);
        expect(w.pds.uploads - uploads).toBe(w.pds.puts - puts);
        await synced(first);
        await synced(second);
        expect(w.baseLinks()).toEqual(base);
        expect(await one.open(a)).toBe(`a ${round}`);
        expect(await one.open(b)).toBe(`b ${round}`);
        expect(await two.open(a)).toBe(`a ${round}`);
        expect(await two.open(b)).toBe(`b ${round}`);
        expect(await one.database.outbox.count()).toBe(0);
        expect(await two.database.outbox.count()).toBe(0);
      }
      const fresh = w.session("fresh");
      await synced(w.engine(fresh));
      expect(await fresh.open(a)).toBe("a 3");
      expect(await fresh.open(b)).toBe("b 3");
    } finally {
      w.finish();
    }
  }, 120_000);

  test("a compaction racing a journal write loses nothing, whichever wins", async () => {
    const w = await world(`did:plc:compaction-race-${separate}`);
    const one = w.session("one");
    const two = w.session(separate ? "two" : "one");
    try {
      await w.create();
      const kept = patterned(5 * 1024 * 1024);
      await one.import([
        { path: "kept.bin", bytes: kept },
        { path: "gone.bin", bytes: patterned(1024) },
      ]);
      const note = await one.create("note.md");
      const first = w.engine(one);
      const second = w.engine(two);
      await synced(first);
      await synced(second);
      const base = w.baseLinks();
      const rows = await one.database.items.toArray();
      const gone = rows
        .filter((row) => row.encryptedBlobs?.length)
        .sort(
          (x, y) =>
            (x.encryptedBlobs?.[0]?.length ?? 0) -
            (y.encryptedBlobs?.[0]?.length ?? 0),
        )[0];
      if (!gone) throw new Error("Missing attachment");
      await one.permanentRemove(gone.id);
      await two.save(note, "journal edit");
      w.pds.holdPuts(2);
      const results = await Promise.all([first.sync(), second.sync()]);
      for (const result of results) expect(result.blocked).toBeUndefined();
      await synced(first);
      await synced(second);
      await synced(first);
      for (const link of w.baseLinks()) expect(base).not.toContain(link);
      const fresh = w.session("fresh");
      await synced(w.engine(fresh));
      expect(await fresh.open(note)).toBe("journal edit");
      const files = await fresh.export();
      expect(files.find((file) => file.path === "kept.bin")?.bytes).toEqual(
        kept,
      );
      expect(files.find((file) => file.path === "gone.bin")).toBeUndefined();
      expect((await fresh.database.items.get(gone.id))?.recordType).toBe(
        "game.flow.note.tombstone",
      );
    } finally {
      w.finish();
    }
  }, 120_000);
});

test("two devices editing the same note at once keep both edits", async () => {
  const w = await world("did:plc:same-note");
  const one = w.session("one");
  const two = w.session("two");
  try {
    await w.create();
    await one.import([
      { path: "large.bin", bytes: patterned(5 * 1024 * 1024) },
    ]);
    const shared = await one.create("shared.md");
    const first = w.engine(one);
    const second = w.engine(two);
    await synced(first);
    await synced(second);
    await one.save(shared, "from one");
    await two.save(shared, "from two");
    w.pds.holdPuts(2);
    const results = await Promise.all([first.sync(), second.sync()]);
    for (const result of results) expect(result.blocked).toBeUndefined();
    await synced(first);
    await synced(second);
    await synced(first);
    for (const session of [one, two]) {
      const sources = [...(await readable(session)).values()];
      expect(sources).toContain("from one");
      expect(sources).toContain("from two");
    }
  } finally {
    w.finish();
  }
}, 120_000);

test("a vault synced through a passkey port keeps its attachment over journal edits, and another reader sees the same", async () => {
  const w = await world("did:plc:passkey-port");
  try {
    const source = w.session("source");
    const large = patterned(5 * 1024 * 1024);
    await w.create();
    await source.import([
      { path: "large.bin", bytes: large },
      { path: "kept.md", bytes: new TextEncoder().encode("# Kept") },
    ]);
    await synced(w.engine(source));
    const base = w.baseLinks();
    expect(base).toHaveLength(3);
    const { runtime } = await unlockVault(
      passkeyPort({
        did: w.owner,
        credentialId: CREDENTIAL,
        rpc: w.pds.rpc,
        prf: () => PRF.slice(),
      }),
    );
    try {
      for (const edit of ["# Edited", "# Forward"]) {
        await runtime.sync?.();
        const kept = (await runtime.list()).find(
          (note) => note.path === "kept.md",
        );
        if (!kept) throw new Error("Missing kept note");
        const { uploads } = w.pds;
        await runtime.save({ ...kept, source: edit });
        await runtime.sync?.();
        expect(w.pds.uploads - uploads).toBe(1);
        expect(w.baseLinks()).toEqual(base);
      }
    } finally {
      runtime.lock();
    }
    const fresh = w.session("fresh");
    await synced(w.engine(fresh));
    expect((await readable(fresh)).get("kept.md")).toBe("# Forward");
    expect(
      (await fresh.export()).find((file) => file.path === "large.bin")?.bytes,
    ).toEqual(large);
  } finally {
    w.finish();
  }
}, 60_000);
