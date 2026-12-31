import { expect, setSystemTime, spyOn, test } from "bun:test";
import Dexie from "dexie";
import { IDBKeyRange, indexedDB } from "fake-indexeddb";
import { createVaultKey } from "../crypto/index.ts";
import { SyncFailure } from "../sync/records.ts";
import type {
  SnapshotEntry,
  VaultSnapshot,
  VaultSnapshotTransport,
} from "../sync/vault-snapshot.ts";
import { createSession } from "../vault/session.ts";
import {
  type NoteRuntime,
  parseSyncBackoff,
  SYNC_BLOCKED,
  SYNC_BUSY,
  SYNC_CONNECTION_FAILED,
  SYNC_PENDING,
  SYNC_QUOTA_REACHED,
  SYNC_RATE_LIMITED,
  SYNC_RECONNECT_REQUIRED,
  SYNC_TOO_LARGE,
  SYNCED,
  type SyncStatus,
  syncBackoffStatus,
} from "./runtime.ts";
import {
  busyRetryMs,
  SAVE_INTERVAL_MS,
  SYNC_BACKOFF_MS,
  SYNC_INTERVAL_MS,
  synchronizedRuntime,
} from "./synchronized-runtime.ts";

Dexie.dependencies.indexedDB = indexedDB;
Dexie.dependencies.IDBKeyRange = IDBKeyRange;
test("automatic publication uses one cadence and lock keeps encrypted pending edits for reopen", async () => {
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const session = createSession({ owner: "did:plc:batch", vault, key });
  let snapshot: VaultSnapshot | null = null;
  let writes = 0;
  let tick: (() => void) | undefined;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      snapshot = { cid: `cid-${++writes}`, entries: structuredClone(entries) };
      return { cid: snapshot.cid };
    },
  };
  const schedule = spyOn(globalThis, "setInterval");
  const runtime = synchronizedRuntime(session, async () => transport);
  const call = schedule.mock.calls[0];
  expect(call?.[1]).toBe(SYNC_INTERVAL_MS);
  const handler = call?.[0];
  // biome-ignore lint/plugin: TimerHandler is a browser union; the runtime registers a function.
  if (typeof handler === "function") tick = () => handler();
  schedule.mockRestore();
  await runtime.sync?.();
  const id = await session.create("batched.md");
  for (const source of ["one", "two", "three"])
    await runtime.save({ id, path: "batched.md", source, kind: "md" });
  expect(writes).toBe(0);
  tick?.();
  await runtime.sync?.();
  expect(writes).toBe(1);
  await runtime.save({
    id,
    path: "batched.md",
    source: "saved before lock",
    kind: "md",
  });
  runtime.lock();
  expect(writes).toBe(1);
  const reopened = createSession({ owner: "did:plc:batch", vault, key });
  expect(await reopened.open(id)).toBe("saved before lock");
  expect(await reopened.database.outbox.count()).toBe(1);
  const next = synchronizedRuntime(reopened, async () => transport);
  await next.sync?.();
  expect(writes).toBe(2);
  expect(await reopened.database.outbox.count()).toBe(0);
  next.lock();
});

test("fatal remote access failure locks immediately without discarding local pending work", async () => {
  const { VaultAccessError } = await import("../sync/vault-snapshot.ts");
  const { SYNC_LOCKED } = await import("./runtime.ts");
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const session = createSession({ owner: "did:plc:lost", vault, key });
  let lost = false;
  let stopped = false;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      if (lost) throw new VaultAccessError("Missing vault");
      return { cid: "initial", entries: [] };
    },
    async writeSnapshot() {
      throw new Error("Must not publish after access loss");
    },
    stop() {
      stopped = true;
    },
  };
  const runtime = synchronizedRuntime(session, async () => transport);
  await runtime.sync?.();
  const statuses: string[] = [];
  runtime.subscribe?.((status) => {
    statuses.push(status);
  });
  const id = await session.create("local.md");
  await session.save(id, "durable offline");
  lost = true;
  await runtime.sync?.();
  expect(stopped).toBe(true);
  expect(statuses).toContain(SYNC_LOCKED);
  await expect(session.open(id)).rejects.toThrow();
  const reopened = createSession({ owner: "did:plc:lost", vault, key });
  expect(await reopened.open(id)).toBe("durable offline");
  expect(await reopened.database.outbox.count()).toBe(1);
  reopened.lock();
});

test("access loss lets a listener save a draft before it wipes the key", async () => {
  const { VaultAccessError } = await import("../sync/vault-snapshot.ts");
  const { SYNC_LOCKED } = await import("./runtime.ts");
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const owner = "did:plc:flush-on-lock";
  const session = createSession({ owner, vault, key });
  let lost = false;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      if (lost) throw new VaultAccessError("Vault format is newer");
      return { cid: "initial", entries: [] };
    },
    async writeSnapshot() {
      throw new Error("Must not publish after access loss");
    },
  };
  const synchronized = synchronizedRuntime(session, async () => transport);
  try {
    await synchronized.sync?.();
    const id = await session.create("draft.md");
    synchronized.subscribe?.(async (status) => {
      if (status === SYNC_LOCKED)
        await synchronized.save({
          id,
          path: "draft.md",
          kind: "md",
          source: "unsaved draft",
        });
    });
    lost = true;
    await synchronized.sync?.();
    await expect(session.open(id)).rejects.toThrow();
    const reopened = createSession({ owner, vault, key });
    expect(await reopened.open(id)).toBe("unsaved draft");
    expect(await reopened.database.outbox.count()).toBeGreaterThan(0);
    reopened.lock();
  } finally {
    key.fill(0);
  }
});

test("access loss wipes the key after the flush limit even when a listener never settles", async () => {
  const { VaultAccessError } = await import("../sync/vault-snapshot.ts");
  const { SYNC_LOCKED } = await import("./runtime.ts");
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const session = createSession({ owner: "did:plc:hung-flush", vault, key });
  let lost = false;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      if (lost) throw new VaultAccessError("Access removed");
      return { cid: "initial", entries: [] };
    },
    async writeSnapshot() {
      throw new Error("Must not publish after access loss");
    },
  };
  const runtime = synchronizedRuntime(session, async () => transport, 50);
  try {
    await runtime.sync?.();
    const id = await session.create("hung.md");
    await session.save(id, "saved before the loss");
    let notified = false;
    runtime.subscribe?.((status) => {
      if (status !== SYNC_LOCKED) return;
      notified = true;
      return new Promise<void>(() => {});
    });
    lost = true;
    const started = performance.now();
    const locking = runtime.sync?.();
    while (!notified) await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await session.open(id)).toBe("saved before the loss");
    await locking;
    expect(performance.now() - started).toBeGreaterThanOrEqual(45);
    await expect(session.open(id)).rejects.toThrow();
    await expect(session.save(id, "after the limit")).rejects.toThrow();
  } finally {
    runtime.lock();
    key.fill(0);
  }
});

test("remote edits refresh subscribers even when sync status remains Synced", async () => {
  const { captureSnapshot } = await import("../sync/vault-snapshot.ts");
  const { VaultDatabase } = await import("../vault/storage.ts");
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const owner = "did:plc:refresh";
  const local = createSession({ owner, vault, key });
  const remote = createSession({ owner, vault, key });
  Object.defineProperty(remote, "database", {
    value: new VaultDatabase(owner, `${vault}-remote`),
  });
  let snapshot: VaultSnapshot = { cid: "first", entries: [] };
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot() {
      throw new Error("No local edits");
    },
  };
  const runtime = synchronizedRuntime(local, async () => transport);
  await runtime.sync?.();
  const notifications: string[] = [];
  let changes = 0;
  runtime.subscribeChanges(() => changes++);
  runtime.subscribe?.((status) => {
    notifications.push(status);
  });
  expect(notifications).toEqual([SYNCED]);
  await runtime.sync?.();
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(changes).toBe(0);
  const id = await remote.create("incoming.md");
  await remote.save(id, "received while already synced");
  snapshot = {
    cid: "second",
    entries: (await captureSnapshot(remote.database)).entries,
  };
  await runtime.sync?.();
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(notifications).toEqual([SYNCED, SYNCED, SYNCED]);
  expect(changes).toBeGreaterThan(0);
  expect((await runtime.list()).find((note) => note.id === id)?.source).toBe(
    "received while already synced",
  );
  runtime.lock();
  remote.lock();
});

test("malformed authenticated snapshot items are quarantined: never applied, carried untouched, an edit kept beside them, and no lock", async () => {
  const { SYNC_LOCKED } = await import("./runtime.ts");
  const key = await createVaultKey();
  const vault = crypto.randomUUID();
  const session = createSession({ owner: "did:plc:invalid-inner", vault, key });
  let snapshot: VaultSnapshot = { cid: "initial", entries: [] };
  const written: VaultSnapshot["entries"][] = [];
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      written.push(structuredClone(entries));
      snapshot = { cid: `written-${written.length}`, entries };
      return { cid: snapshot.cid };
    },
  };
  const runtime = synchronizedRuntime(session, async () => transport);
  try {
    await runtime.sync?.();
    const id = await session.create("local.md");
    await session.save(id, "retained source");
    const { captureSnapshot } = await import("../sync/vault-snapshot.ts");
    const entries = (await captureSnapshot(session.database)).entries;
    const item = entries[0];
    if (!item) throw new Error("Missing inner item");
    const planted = {
      ...structuredClone(item),
      id: "planted",
      envelope: { ...item.envelope, ciphertext: "bad-ciphertext" },
    };
    item.envelope.ciphertext = "bad-ciphertext";
    snapshot = { cid: "malformed", entries: [item, planted] };
    const statuses: string[] = [];
    runtime.subscribe?.((status) => {
      statuses.push(status);
    });
    await runtime.sync?.();
    expect(statuses).not.toContain(SYNC_LOCKED);
    expect(await session.open(id)).toBe("retained source");
    expect(runtime.unreadable?.()).toBe(2);
    // The remote revision may be a newer client's, so it is carried as it is, and the pending edit becomes a conflict copy.
    const published = written.at(-1) ?? [];
    expect(published.find((entry) => entry.id === id)).toEqual(item);
    expect(published.find((entry) => entry.id === "planted")).toEqual(planted);
    const copies = (await runtime.list()).filter(
      (note) => note.id !== id && note.source === "retained source",
    );
    expect(copies).toHaveLength(1);
    expect(copies[0]?.path).toContain("conflict");
    expect(published.some((entry) => entry.id === copies[0]?.id)).toBe(true);
    expect(await session.database.outbox.count()).toBe(0);
  } finally {
    runtime.lock();
    key.fill(0);
  }
});

test("v2 snapshots retain composition, recoverable source and private writing preferences across devices", async () => {
  const { VaultDatabase } = await import("../vault/storage.ts");
  const { DEFAULT_WRITING_PREFERENCES } = await import(
    "../writing/preferences.ts"
  );
  const options = {
    owner: "did:plc:writing-snapshot",
    vault: crypto.randomUUID(),
    key: await createVaultKey(),
  };
  const first = createSession(options);
  const second = createSession(options);
  Object.defineProperty(second, "database", {
    value: new VaultDatabase(options.owner, `${options.vault}-second-device`),
  });
  let snapshot: VaultSnapshot | null = null;
  let publications = 0;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries, expectedCid) {
      expect(expectedCid).toBe(snapshot?.cid ?? null);
      snapshot = {
        cid: `writing-${++publications}`,
        entries: structuredClone(entries),
      };
      return { cid: snapshot.cid };
    },
  };
  const writer = synchronizedRuntime(first, async () => transport);
  let reader: ReturnType<typeof synchronizedRuntime> | undefined;
  try {
    await writer.sync?.();
    const originId = crypto.randomUUID();
    const targetId = crypto.randomUUID();
    await writer.save({
      id: originId,
      path: "Origin.md",
      kind: "md",
      source: "Source body",
    });
    await writer.save({
      id: targetId,
      path: "Target.md",
      kind: "md",
      source: "Target",
    });
    const preferences = {
      ...DEFAULT_WRITING_PREFERENCES,
      bookmarks: [targetId],
      dailyFolder: "Journal",
    };
    await writer.savePreferences?.(preferences);
    const extracted = await writer.compose?.({
      kind: "extract",
      originId,
      expectedSource: "Source body",
      from: 7,
      to: 11,
      path: "Extract.md",
    });
    if (!extracted) throw new Error("Missing extraction result");
    await writer.compose?.({
      kind: "merge",
      originId: extracted.selectedId,
      targetId,
      expectedSource: "body",
      expectedTargetSource: "Target",
    });
    expect(publications).toBe(0);
    await writer.sync?.();
    expect(publications).toBe(1);
    expect(await first.database.outbox.count()).toBe(0);
    expect(JSON.stringify(snapshot)).not.toContain("Journal");
    expect(JSON.stringify(snapshot)).not.toContain("Source body");
    reader = synchronizedRuntime(second, async () => transport);
    await reader.sync?.();
    const notes = await reader.list();
    expect(notes).toHaveLength(2);
    expect(notes.find((note) => note.id === originId)?.source).toBe(
      "Source [Extract](/Target.md)",
    );
    expect(notes.find((note) => note.id === targetId)?.source).toBe(
      "Target\n\nbody",
    );
    expect(await reader.preferences?.()).toEqual(preferences);
    expect((await reader.trash?.())?.map((note) => note.source)).toEqual([
      "body",
    ]);
    expect(await second.database.outbox.count()).toBe(0);
  } finally {
    writer.lock();
    reader?.lock();
    second.lock();
    options.key.fill(0);
    await first.database.delete();
    await second.database.delete();
  }
});

for (const [reason, blocked] of [
  ["reconnect", SYNC_RECONNECT_REQUIRED],
  ["quota", SYNC_QUOTA_REACHED],
] as const)
  test(`repeated ${reason} results restore sync attention after local edits`, async () => {
    const key = await createVaultKey();
    const session = createSession({
      owner: "did:plc:blocked-status",
      vault: crypto.randomUUID(),
      key,
    });
    const transport: VaultSnapshotTransport = {
      version: 2,
      readSnapshot: async () => null,
      async writeSnapshot() {
        throw new SyncFailure(reason, "Synthetic blocked publication");
      },
    };
    const runtime = synchronizedRuntime(session, async () => transport);
    try {
      await runtime.sync?.();
      let shown: SyncStatus = SYNC_PENDING;
      runtime.subscribe?.((status) => {
        shown = status;
      });
      expect<SyncStatus>(shown).toBe(SYNCED);
      const note = {
        id: crypto.randomUUID(),
        path: "local.md",
        kind: "md" as const,
        source: "first edit",
      };
      await runtime.save(note);
      await runtime.sync?.();
      expect(shown.startsWith(blocked)).toBe(true);
      await runtime.save({ ...note, source: "second edit" });
      shown = SYNC_PENDING;
      await runtime.sync?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(shown.startsWith(blocked)).toBe(true);
    } finally {
      runtime.lock();
      key.fill(0);
      await session.database.delete();
    }
  });

/** Drives the runtime's own interval at chosen clock times and hands back what each tick published. */
function automaticSyncs(create: () => NoteRuntime) {
  const schedule = spyOn(globalThis, "setInterval");
  const runtime = create();
  const handler = schedule.mock.calls[0]?.[0];
  schedule.mockRestore();
  const published: SyncStatus[] = [];
  let wake = () => {};
  const next = async () => {
    while (!published.length)
      await new Promise<void>((resolve) => {
        wake = resolve;
      });
    return published.shift();
  };
  /** One automatic sync tick at `time`, without waiting for a status. */
  const tick = (time: number) => {
    setSystemTime(time);
    // biome-ignore lint/plugin: TimerHandler is a browser union; the runtime registers a function.
    if (typeof handler === "function") handler();
  };
  return {
    runtime,
    next,
    async watch() {
      runtime.subscribe?.((status) => {
        published.push(status);
        wake();
      });
      await next();
    },
    tick,
    async tickAt(time: number) {
      tick(time);
      return next();
    },
  };
}
const localEditsSettle = () => new Promise((resolve) => setTimeout(resolve, 5));

function refusingWrites(reason: SyncFailure["reason"]) {
  let snapshot: VaultSnapshot | null = null;
  let refusing = true;
  let hold: Promise<void> | null = null;
  let onWrite = () => {};
  const written: SnapshotEntry[][] = [];
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      written.push(entries);
      onWrite();
      await hold;
      if (refusing) throw new SyncFailure(reason, "Synthetic refusal");
      snapshot = {
        cid: `cid-${written.length}`,
        entries: structuredClone(entries),
      };
      return { cid: snapshot.cid };
    },
  };
  return {
    transport,
    written,
    accept() {
      refusing = false;
    },
    holdNextWrite() {
      let release = () => {};
      hold = new Promise<void>((resolve) => {
        release = () => {
          hold = null;
          resolve();
        };
      });
      const entered = new Promise<void>((resolve) => {
        onWrite = resolve;
      });
      return { entered, release: () => release() };
    },
  };
}
async function until(condition: () => boolean) {
  while (!condition()) await new Promise((resolve) => setTimeout(resolve, 5));
}
const pendingNote = (path: string) => ({
  id: crypto.randomUUID(),
  path,
  kind: "md" as const,
  source: `source of ${path}`,
});
const tombstoneIn = (entries: SnapshotEntry[] | undefined, id: string) =>
  entries?.find((entry) => entry.id === id)?.recordType ===
  "game.flow.note.tombstone";

test("a delete during a too-large wait tries again at once; an edit doesn't", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:too-large-delete",
    vault: crypto.randomUUID(),
    key,
  });
  const { transport, written, accept } = refusingWrites("too-large");
  const runtime = synchronizedRuntime(session, async () => transport);
  const statuses: SyncStatus[] = [];
  runtime.subscribe((status) => {
    statuses.push(status);
  });
  const [kept, first, second] = ["kept.md", "first.md", "second.md"].map(
    pendingNote,
  );
  if (!kept || !first || !second) throw new Error("Missing notes");
  try {
    await runtime.sync();
    for (const note of [kept, first, second]) await runtime.save(note);
    await runtime.sync();
    expect(written).toHaveLength(1);

    await runtime.save({ ...kept, source: "edited during the wait" });
    await localEditsSettle();
    expect(written).toHaveLength(1);

    await runtime.permanentRemove(first.id);
    await until(() => written.length === 2);
    expect(tombstoneIn(written[1], first.id)).toBe(true);
    await until(
      () => statuses.filter((status) => parseSyncBackoff(status)).length === 2,
    );
    expect(parseSyncBackoff(statuses.at(-1) ?? "")?.refusal).toBe(
      SYNC_TOO_LARGE,
    );

    accept();
    await runtime.permanentRemove(second.id);
    await until(() => statuses.at(-1) === SYNCED);
    expect(written).toHaveLength(3);
    expect(await session.database.outbox.count()).toBe(0);
  } finally {
    runtime.lock();
    key.fill(0);
  }
});

test("a delete landing during a too-large attempt is tried once that attempt ends", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:too-large-racing-delete",
    vault: crypto.randomUUID(),
    key,
  });
  const { transport, written, holdNextWrite } = refusingWrites("too-large");
  const runtime = synchronizedRuntime(session, async () => transport);
  const [first, second] = ["first.md", "second.md"].map(pendingNote);
  if (!first || !second) throw new Error("Missing notes");
  try {
    await runtime.sync();
    for (const note of [first, second]) await runtime.save(note);
    await runtime.sync();
    expect(written).toHaveLength(1);

    const { entered, release } = holdNextWrite();
    const attempt = runtime.sync();
    await entered;
    await runtime.permanentRemove(first.id);
    expect(written).toHaveLength(2);
    release();
    await attempt;
    await until(() => written.length === 3);
    expect(tombstoneIn(written[1], first.id)).toBe(false);
    expect(tombstoneIn(written[2], first.id)).toBe(true);
  } finally {
    runtime.lock();
    key.fill(0);
  }
});

for (const reason of ["quota", "rate-limited"] as const)
  test(`a delete during a ${reason} wait keeps waiting`, async () => {
    const key = await createVaultKey();
    const session = createSession({
      owner: `did:plc:${reason}-delete`,
      vault: crypto.randomUUID(),
      key,
    });
    const { transport, written } = refusingWrites(reason);
    const runtime = synchronizedRuntime(session, async () => transport);
    const note = pendingNote("note.md");
    try {
      await runtime.sync();
      await runtime.save(note);
      await runtime.sync();
      expect(written).toHaveLength(1);
      await runtime.permanentRemove(note.id);
      await localEditsSettle();
      expect(written).toHaveLength(1);
    } finally {
      runtime.lock();
      key.fill(0);
    }
  });

for (const [reason, refusal] of [
  ["quota", SYNC_QUOTA_REACHED],
  ["rate-limited", SYNC_RATE_LIMITED],
  ["too-large", SYNC_TOO_LARGE],
] as const)
  test(`a ${reason} refusal stops automatic uploads until its backoff ends or the person syncs`, async () => {
    const key = await createVaultKey();
    const session = createSession({
      owner: `did:plc:${reason}-backoff`,
      vault: crypto.randomUUID(),
      key,
    });
    let snapshot: VaultSnapshot | null = null;
    let refusing = true;
    let uploads = 0;
    const transport: VaultSnapshotTransport = {
      version: 2,
      async readSnapshot() {
        return structuredClone(snapshot);
      },
      async writeSnapshot(entries) {
        uploads++;
        if (refusing) throw new SyncFailure(reason, "Synthetic refusal");
        snapshot = { cid: `cid-${uploads}`, entries: structuredClone(entries) };
        return { cid: snapshot.cid };
      },
    };
    const start = Date.now();
    const { runtime, next, watch, tickAt } = automaticSyncs(() =>
      synchronizedRuntime(session, async () => transport),
    );
    const note = {
      id: crypto.randomUUID(),
      path: "blocked.md",
      kind: "md" as const,
      source: "first edit",
    };
    try {
      await runtime.sync?.();
      await watch();
      await runtime.save(note);
      let now = start;
      let retryAt = start;
      for (const wait of [...SYNC_BACKOFF_MS, 1_800_000]) {
        retryAt = now + wait;
        expect(await tickAt(now)).toBe(syncBackoffStatus(refusal, retryAt));
        const attempts = uploads;
        await runtime.save({ ...note, source: `edited at ${now}` });
        await localEditsSettle();
        for (const time of [now + SYNC_INTERVAL_MS, retryAt - 1])
          expect(await tickAt(time)).toBe(syncBackoffStatus(refusal, retryAt));
        expect(uploads).toBe(attempts);
        now = retryAt;
      }
      expect(uploads).toBe(SYNC_BACKOFF_MS.length + 1);

      // A local edit after the wait restarts the ladder at its first step.
      setSystemTime(now);
      await runtime.save({ ...note, source: "edited after the wait" });
      await localEditsSettle();
      expect(await tickAt(now)).toBe(
        syncBackoffStatus(refusal, now + SYNC_BACKOFF_MS[0]),
      );

      // Sync now uploads during the wait, and its refusal starts over too.
      now += 1_000;
      setSystemTime(now);
      const before = uploads;
      await runtime.sync?.();
      expect(uploads).toBe(before + 1);
      const restarted = syncBackoffStatus(refusal, now + SYNC_BACKOFF_MS[0]);
      expect(await next()).toBe(restarted);
      expect(await tickAt(now + SYNC_INTERVAL_MS)).toBe(restarted);
      expect(uploads).toBe(before + 1);

      refusing = false;
      await runtime.sync?.();
      expect(await next()).toBe(SYNCED);
      expect(await session.database.outbox.count()).toBe(0);
      await runtime.save({ ...note, source: "after the refusal cleared" });
      expect(await tickAt(now + SYNC_INTERVAL_MS + SAVE_INTERVAL_MS)).toBe(
        SYNCED,
      );
      expect(uploads).toBe(before + 3);
    } finally {
      setSystemTime();
      runtime.lock();
      key.fill(0);
      await session.database.delete();
    }
  });

for (const [reason, status] of [
  ["offline", SYNC_BLOCKED],
  ["connection", SYNC_CONNECTION_FAILED],
  ["reconnect", SYNC_RECONNECT_REQUIRED],
] as const)
  test(`${reason} failures retry when the next save is due, and the reads between keep saying so`, async () => {
    const key = await createVaultKey();
    const session = createSession({
      owner: `did:plc:${reason}-cadence`,
      vault: crypto.randomUUID(),
      key,
    });
    let uploads = 0;
    const transport: VaultSnapshotTransport = {
      version: 2,
      readSnapshot: async () => null,
      async writeSnapshot() {
        uploads++;
        throw new SyncFailure(reason, "Synthetic outage");
      },
    };
    const start = Date.now();
    const { runtime, watch, tickAt } = automaticSyncs(() =>
      synchronizedRuntime(session, async () => transport),
    );
    try {
      await runtime.sync?.();
      await watch();
      await runtime.save({
        id: crypto.randomUUID(),
        path: "offline.md",
        kind: "md",
        source: "waiting for the network",
      });
      const readsPerSave = SAVE_INTERVAL_MS / SYNC_INTERVAL_MS;
      for (let tick = 0; tick < 7; tick++) {
        expect(await tickAt(start + tick * SYNC_INTERVAL_MS)).toBe(status);
        expect(uploads).toBe(Math.floor(tick / readsPerSave) + 1);
      }
    } finally {
      setSystemTime();
      runtime.lock();
      key.fill(0);
      await session.database.delete();
    }
  });

test("once NOTE may not save, the status and the host's words stay until a save reaches it again", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:reconnect-lasting",
    vault: crypto.randomUUID(),
    key,
  });
  let read: SyncFailure | null = null;
  let write: SyncFailure | null = new SyncFailure("reconnect", "Refused", {
    detail: "Sign in again",
  });
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      if (read) throw read;
      return null;
    },
    async writeSnapshot() {
      if (write) throw write;
      return { cid: "cid-1" };
    },
  };
  const start = Date.now();
  const { runtime, watch, tickAt } = automaticSyncs(() =>
    synchronizedRuntime(session, async () => transport),
  );
  try {
    await runtime.sync?.();
    await watch();
    await runtime.save({
      id: crypto.randomUUID(),
      path: "waiting.md",
      kind: "md",
      source: "waiting for a sign-in",
    });
    const asks = async (at: number) => {
      expect(await tickAt(start + at)).toBe(SYNC_RECONNECT_REQUIRED);
      expect(runtime.refusalDetail?.()).toBe("Sign in again");
    };
    await asks(0);
    await asks(SYNC_INTERVAL_MS);
    read = new SyncFailure("connection", "Dropped");
    await asks(2 * SYNC_INTERVAL_MS);
    read = null;
    write = new SyncFailure("connection", "Dropped");
    await asks(4 * SYNC_INTERVAL_MS);
    await asks(5 * SYNC_INTERVAL_MS);
    write = null;
    expect(await tickAt(start + 8 * SYNC_INTERVAL_MS)).toBe(SYNCED);
    expect(runtime.refusalDetail?.()).toBeUndefined();
  } finally {
    setSystemTime();
    runtime.lock();
    key.fill(0);
    await session.database.delete();
  }
});

test.each([
  [undefined, 5_000],
  [Number.NaN, 5_000],
  [Number.POSITIVE_INFINITY, 5_000],
  [0, 1_000],
  [7, 7_000],
  [60, 60_000],
  [3600, 60_000],
])("a busy refusal with Retry-After %p waits %p ms", (retryAfter, wait) => {
  expect(busyRetryMs(retryAfter)).toBe(wait);
});

test("a busy refusal retries once after NOTE's wait, which automatic syncs wait for and a manual sync or lock drops", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:busy",
    vault: crypto.randomUUID(),
    key,
  });
  let snapshot: VaultSnapshot | null = null;
  let busy = true;
  let uploads = 0;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      uploads++;
      if (busy)
        throw new SyncFailure("busy", "Synthetic busy", { retryAfter: 7 });
      snapshot = { cid: `cid-${uploads}`, entries: structuredClone(entries) };
      return { cid: snapshot.cid };
    },
  };
  const start = Date.now();
  const { runtime, next, watch, tick, tickAt } = automaticSyncs(() =>
    synchronizedRuntime(session, async () => transport),
  );
  const timers = spyOn(globalThis, "setTimeout");
  const clears = spyOn(globalThis, "clearTimeout");
  const retries = () =>
    timers.mock.calls.flatMap(([retry, delay], call) =>
      delay === 7_000 ? [{ retry, call }] : [],
    );
  /** Whether the timer `setTimeout` call number `call` made was cleared. */
  const cleared = (call: number | undefined) =>
    call !== undefined &&
    clears.mock.calls.some(
      ([handle]) => handle === timers.mock.results[call]?.value,
    );
  try {
    await runtime.sync?.();
    await watch();
    await runtime.save(pendingNote("busy.md"));
    expect(await tickAt(start)).toBe(SYNC_BUSY);
    expect(uploads).toBe(1);
    expect(retries()).toHaveLength(1);

    // Automatic syncs wait for the retry rather than adding uploads to a busy NOTE.
    tick(start + SYNC_INTERVAL_MS);
    await localEditsSettle();
    expect(uploads).toBe(1);

    // A manual sync goes now, and drops the retry it overtook.
    await runtime.sync?.();
    expect(await next()).toBe(SYNC_BUSY);
    expect(uploads).toBe(2);
    expect(cleared(retries()[0]?.call)).toBe(true);
    expect(retries()).toHaveLength(2);

    // A manual sync that overtakes the retry and goes through hands automatic syncs back their cadence.
    busy = false;
    await runtime.sync?.();
    expect(await next()).toBe(SYNCED);
    expect(uploads).toBe(3);
    expect(cleared(retries()[1]?.call)).toBe(true);
    await runtime.save(pendingNote("after.md"));
    expect(await tickAt(start + 2 * SAVE_INTERVAL_MS)).toBe(SYNCED);
    expect(uploads).toBe(4);

    // The retry itself syncs once NOTE is free, and the cadence is back after it too.
    busy = true;
    await runtime.save(pendingNote("busy again.md"));
    expect(await tickAt(start + 3 * SAVE_INTERVAL_MS)).toBe(SYNC_BUSY);
    expect(uploads).toBe(5);
    busy = false;
    const { retry } = retries()[2] ?? {};
    // biome-ignore lint/plugin: TimerHandler is a browser union; the runtime registers a function.
    if (typeof retry === "function") retry();
    expect(await next()).toBe(SYNCED);
    expect(uploads).toBe(6);
    expect(await session.database.outbox.count()).toBe(0);
    await runtime.save(pendingNote("after the retry.md"));
    expect(await tickAt(start + 4 * SAVE_INTERVAL_MS)).toBe(SYNCED);
    expect(uploads).toBe(7);

    // A lock drops a retry still waiting.
    busy = true;
    await runtime.save(pendingNote("again.md"));
    expect(await tickAt(start + 5 * SAVE_INTERVAL_MS)).toBe(SYNC_BUSY);
    expect(uploads).toBe(8);
    const waiting = retries()[3]?.call;
    expect(waiting).toBeDefined();
    runtime.lock();
    expect(cleared(waiting)).toBe(true);
  } finally {
    timers.mockRestore();
    clears.mockRestore();
    setSystemTime();
    runtime.lock();
    key.fill(0);
    await session.database.delete();
  }
});

test("an outage that names a wait is retried once it ends, while reads go on", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:hung-host",
    vault: crypto.randomUUID(),
    key,
  });
  let uploads = 0;
  let reads = 0;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      reads++;
      return null;
    },
    async writeSnapshot() {
      uploads++;
      throw new SyncFailure("offline", "Synthetic outage", { retryAfter: 900 });
    },
  };
  const start = Date.now();
  const { runtime, watch, tickAt } = automaticSyncs(() =>
    synchronizedRuntime(session, async () => transport),
  );
  try {
    await runtime.sync?.();
    await watch();
    await runtime.save(pendingNote("hung.md"));
    expect(await tickAt(start)).toBe(SYNC_BLOCKED);
    reads = 0;
    expect(await tickAt(start + SAVE_INTERVAL_MS)).toBe(SYNC_BLOCKED);
    expect(await tickAt(start + 899_000)).toBe(SYNC_BLOCKED);
    expect({ uploads, reads }).toEqual({ uploads: 1, reads: 2 });
    expect(await tickAt(start + 901_000)).toBe(SYNC_BLOCKED);
    expect(uploads).toBe(2);
  } finally {
    setSystemTime();
    runtime.lock();
    key.fill(0);
    await session.database.delete();
  }
});

test("hiding the page saves at once, and hiding it during a sync saves once more after it", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:hiding",
    vault: crypto.randomUUID(),
    key,
  });
  let snapshot: VaultSnapshot | null = null;
  let uploads = 0;
  let hold: Promise<void> | null = null;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      snapshot = { cid: `cid-${++uploads}`, entries: structuredClone(entries) };
      const { cid } = snapshot;
      await hold;
      return { cid };
    },
  };
  const page = Object.assign(new EventTarget(), { visibilityState: "visible" });
  const hide = () => {
    page.visibilityState = "hidden";
    page.dispatchEvent(new Event("visibilitychange"));
    page.visibilityState = "visible";
  };
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    value: page,
  });
  const runtime = synchronizedRuntime(session, async () => transport);
  const until = async (count: number) => {
    while (uploads < count) await localEditsSettle();
    await runtime.settled();
  };
  try {
    await runtime.sync();
    await runtime.save(pendingNote("first.md"));
    hide();
    await until(1);
    await runtime.save(pendingNote("second.md"));
    hide();
    await until(2);

    const release = Promise.withResolvers<void>();
    hold = release.promise;
    await runtime.save(pendingNote("third.md"));
    hide();
    while (uploads < 3) await localEditsSettle();
    await runtime.save(pendingNote("fourth.md"));
    hide();
    hide();
    hold = null;
    release.resolve();
    await until(4);
    expect(await session.database.outbox.count()).toBe(0);
    expect(uploads).toBe(4);
  } finally {
    runtime.lock();
    Reflect.deleteProperty(globalThis, "document");
    key.fill(0);
    await session.database.delete();
  }
});

test("a sync reports what it read and how many items it couldn't", async () => {
  const key = await createVaultKey();
  const session = createSession({
    owner: "did:plc:report",
    vault: crypto.randomUUID(),
    key,
  });
  let reachable = true;
  const transport: VaultSnapshotTransport = {
    version: 2,
    async readSnapshot() {
      if (!reachable) throw new SyncFailure("connection", "Synthetic outage");
      return {
        cid: "cid",
        entries: [
          {
            id: "from-a-newer-client",
            revision: "1",
            recordType: "game.flow.note.item",
            envelope: { version: 1, nonce: "nonce", ciphertext: "ciphertext" },
            chunkHashes: [],
            encryptedBlobs: [],
          },
        ],
      };
    },
    async writeSnapshot() {
      throw new Error("Nothing to publish");
    },
  };
  const runtime = synchronizedRuntime(session, async () => transport);
  try {
    expect(await runtime.sync()).toEqual({ read: true, unreadable: 1 });
    reachable = false;
    expect(await runtime.sync()).toEqual({ read: false, unreadable: 1 });
  } finally {
    runtime.lock();
    key.fill(0);
    await session.database.delete();
  }
  expect(await runtime.sync()).toEqual({ read: false, unreadable: 1 });
});

test("syncWhenDue reads at once, saves only when a save is due, and follows a running sync once", async () => {
  const session = createSession({
    owner: "did:plc:due",
    vault: crypto.randomUUID(),
    key: await createVaultKey(),
  });
  let snapshot: VaultSnapshot | null = null;
  let reads = 0;
  let writes = 0;
  let reading: ReturnType<typeof Promise.withResolvers<void>> | undefined;
  let refuse = false;
  const runtime = synchronizedRuntime(session, async () => ({
    version: 2,
    async readSnapshot() {
      reads++;
      await reading?.promise;
      return structuredClone(snapshot);
    },
    async writeSnapshot(entries) {
      if (refuse) throw new SyncFailure("quota", "refused");
      snapshot = { cid: `cid-${++writes}`, entries: structuredClone(entries) };
      return { cid: snapshot.cid };
    },
  }));
  const idle = async () => {
    for (let quiet = 0; quiet < 3; quiet++) {
      await runtime.settled();
      await Bun.sleep(5);
    }
  };
  const start = Date.now();
  try {
    await runtime.sync();
    const id = await session.create("due.md");
    runtime.syncWhenDue();
    await idle();
    expect(writes).toBe(1);

    await session.save(id, "too soon to save");
    let before = reads;
    runtime.syncWhenDue();
    await idle();
    expect([reads - before, writes]).toEqual([1, 1]);

    before = reads;
    reading = Promise.withResolvers();
    runtime.syncWhenDue();
    for (let call = 0; call < 3; call++) runtime.syncWhenDue();
    reading.resolve();
    await idle();
    expect([reads - before, writes]).toEqual([2, 1]);

    before = reads;
    reading = Promise.withResolvers();
    runtime.syncWhenDue();
    runtime.syncWhenDue();
    const saved = runtime.sync();
    reading.resolve();
    await saved;
    expect(writes).toBe(2);
    await idle();
    expect(reads - before).toBe(2);

    await session.save(id, "due by now");
    setSystemTime(new Date(start + SAVE_INTERVAL_MS + 60_000));
    runtime.syncWhenDue();
    await idle();
    expect(writes).toBe(3);

    refuse = true;
    await session.save(id, "refused");
    await runtime.sync();
    before = reads;
    runtime.syncWhenDue();
    await idle();
    expect([reads - before, writes]).toEqual([0, 3]);
  } finally {
    setSystemTime();
    runtime.lock();
  }
});
