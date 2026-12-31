import Dexie, { type ObservabilitySet, type Table } from "dexie";
import { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import type { EntryAuthor } from "../crypto/authorship.ts";
import type { Envelope } from "../crypto/index.ts";
import { encodeBlob } from "../sync/vault-snapshot.ts";
export interface StoredRevision {
  id: string;
  envelope: Envelope;
  sequence: number;
  baseCid: string | null;
  revision: string;
  recordType?: "game.flow.note.item" | "game.flow.note.tombstone";
  encryptedBlobs?: Uint8Array[];
  chunkHashes?: string[];
  blobs?: import("../sync/records.ts").BlobRef[];
  localVersion?: string;
  author?: EntryAuthor;
}
export type ItemVersion = Pick<
  StoredRevision,
  "id" | "sequence" | "revision"
> & {
  localVersion: string;
};
const ITEM_VERSION_INDEX = "[id+sequence+revision+localVersion]";
const itemVersionKey = z.tuple([
  z.string(),
  z.number(),
  z.string(),
  z.string(),
]);
export interface PendingWrite extends StoredRevision {
  queuedAt: number;
  baseRevision?: RevisionProof & { cid: string };
  /**
   * The revisions of this item handed to the host since `baseRevision`, oldest
   * first, whose saves this device never saw confirmed. Only a session that
   * merges keeps them.
   */
  offered?: OfferedRevision[];
}
export interface OfferedRevision {
  id: string;
  revision: string;
  digest: string;
  /**
   * The host answered that it didn't take it; without an answer it may have.
   * Kept even so, because a connection that resends a save turns one that
   * landed into a conflict.
   */
  refused?: boolean;
}
/** Each sync reads before it writes, so only the newest few could still turn up on the host. */
const MAX_OFFERED = 32;
type RevisionProof = Pick<
  StoredRevision,
  "revision" | "envelope" | "chunkHashes" | "encryptedBlobs"
>;
interface HistoryRevision extends StoredRevision {
  historyId: string;
  order: number;
  retainedBytes: number;
}
interface HistoryState {
  id: "budget";
  bytes: number;
  order: number;
}
const HISTORY_BYTES = 20_000_000;
function encryptedBytes(entry: StoredRevision) {
  return (
    entry.envelope.ciphertext.length +
    (entry.encryptedBlobs ?? []).reduce((sum, blob) => sum + blob.byteLength, 0)
  );
}

/** Where a holder's local databases live, when not under the defaults. */
export interface VaultStorage {
  /** Whose vaults they are; NOTE's unless set. */
  app?: VaultApp;
  /**
   * Keeps holders that share an origin, such as two plugin vaults in one
   * app, from sharing one outbox: a linked device's recipient id. Passkey
   * and recovery sessions never set it, so their databases keep the names
   * browsers already hold.
   */
  namespace?: string;
  /** The IndexedDB to keep them in, instead of Dexie's default. */
  indexedDB?: { factory: IDBFactory; keyRange: typeof IDBKeyRange };
}
/** A write that would land on another row than the one it was planned on: read again, then retry. */
export class StaleWriteError extends Error {}
/**
 * Each epoch's ciphertext lives in its own database, so a session never reads
 * or publishes an envelope sealed under another epoch's key. Epoch 1 keeps the
 * name every vault had before rotation existed, and a `namespace` is appended
 * only for the holders that set one (`VaultStorage`). No part may hold `#`,
 * which sets the namespace apart for `deleteDeviceStorage` to match on.
 */
export function databaseName(
  owner: string,
  vault: string,
  epoch: number,
  namespace?: string,
  { databasePrefix }: VaultApp = NOTE_APP,
): string {
  if ([owner, vault, namespace ?? ""].some((part) => part.includes("#")))
    throw new Error("Invalid vault database name");
  const name =
    epoch > 1
      ? `${databasePrefix}:${owner}:${vault}:${epoch}`
      : `${databasePrefix}:${owner}:${vault}`;
  return namespace ? `${name}#${namespace}` : name;
}
const nameIn = (
  storage: VaultStorage | undefined,
  owner: string,
  vault: string,
  epoch: number,
) => databaseName(owner, vault, epoch, storage?.namespace, storage?.app);
const dexieDependencies = (storage?: VaultStorage) =>
  storage?.indexedDB && {
    indexedDB: storage.indexedDB.factory,
    IDBKeyRange: storage.indexedDB.keyRange,
  };
/** The epochs of `vault` with a database in `storage`, newest first. */
async function storedEpochs(
  owner: string,
  vault: string,
  storage?: VaultStorage,
): Promise<number[]> {
  const first = databaseName(owner, vault, 1, undefined, storage?.app);
  return (await vaultDatabaseNames(storage))
    .flatMap((name) => {
      const epoch = name.startsWith(`${first}:`)
        ? Number.parseInt(name.slice(first.length + 1), 10)
        : 1;
      return name === nameIn(storage, owner, vault, epoch) ? [epoch] : [];
    })
    .sort((a, b) => b - a);
}
async function databaseExists(
  owner: string,
  vault: string,
  epoch: number,
  storage?: VaultStorage,
): Promise<boolean> {
  const name = nameIn(storage, owner, vault, epoch);
  const factory = storage?.indexedDB?.factory;
  if (!factory) return Dexie.exists(name);
  return (await factory.databases()).some((info) => info.name === name);
}
/** Names of one app's vault databases in `storage`'s IndexedDB, or Dexie's default one. */
export async function vaultDatabaseNames(
  storage?: VaultStorage,
): Promise<string[]> {
  const factory = storage?.indexedDB?.factory;
  const names = factory
    ? (await factory.databases()).flatMap((info) =>
        info.name ? [info.name] : [],
      )
    : await Dexie.getDatabaseNames();
  const { databasePrefix } = storage?.app ?? NOTE_APP;
  return names.filter((name) => name.startsWith(`${databasePrefix}:`));
}
/** Deletes one vault database by name from `storage`'s IndexedDB, or Dexie's default one. */
export async function deleteVaultDatabase(
  name: string,
  storage?: VaultStorage,
): Promise<void> {
  const dependencies = dexieDependencies(storage);
  if (dependencies) await new Dexie(name, dependencies).delete();
  else await Dexie.delete(name);
}
/**
 * Clears an earlier epoch's database once nothing in it waits to sync, and
 * returns how many edits still do. The check and the clear share one
 * transaction, so an edit another tab queues meanwhile is never cleared. One
 * with pending edits is kept whole: they are sealed under a key this session
 * no longer holds, and clearing them would lose them.
 */
async function retireVaultDatabase(
  owner: string,
  vault: string,
  epoch: number,
  storage?: VaultStorage,
): Promise<number> {
  const database = new VaultDatabase(owner, vault, epoch, storage);
  try {
    return await database.transaction(
      "rw",
      [
        database.items,
        database.outbox,
        database.history,
        database.historyState,
        database.published,
        database.ahead,
      ],
      async () => {
        const pending = (await database.unsent()).length;
        if (pending) return pending;
        await Promise.all([
          database.items.clear(),
          database.history.clear(),
          database.historyState.clear(),
          database.published.clear(),
        ]);
        return 0;
      },
    );
  } finally {
    database.close();
  }
}
/** Edits still waiting in an earlier epoch's database; `count` is null when they couldn't be counted. */
export interface EpochEdits {
  epoch: number;
  count: number | null;
}
/**
 * Retires every database of an epoch before `current`, and returns the newest
 * one that still holds unsynced edits. It asks the databases themselves, not
 * the last saved epoch, so an open that was interrupted after a re-key can't
 * lose track of them; and one it can't read may hold edits, so it counts as
 * holding some.
 */
export async function retireEarlierEpochs(
  owner: string,
  vault: string,
  current: number,
  storage?: VaultStorage,
): Promise<EpochEdits | null> {
  let left: EpochEdits | null = null;
  for (const epoch of await storedEpochs(owner, vault, storage)) {
    if (epoch >= current) continue;
    const count = await retireVaultDatabase(owner, vault, epoch, storage).catch(
      () => null,
    );
    if (count !== 0) left ??= { epoch, count };
  }
  return left;
}
/**
 * Deletes every epoch's database of `vault`, unsynced edits included, once a
 * start-over replaced it and no key that opens them exists any more.
 */
export async function deleteVaultDatabases(
  owner: string,
  vault: string,
  storage?: VaultStorage,
): Promise<void> {
  await Promise.all(
    (await storedEpochs(owner, vault, storage)).map((epoch) =>
      deleteVaultDatabase(nameIn(storage, owner, vault, epoch), storage),
    ),
  );
}
/** Items in one epoch's database with a version the PDS lacks: edits not sent yet, and versions it lost. */
export async function pendingWrites(
  owner: string,
  vault: string,
  epoch: number,
  storage?: VaultStorage,
): Promise<number> {
  if (!(await databaseExists(owner, vault, epoch, storage))) return 0;
  const database = new VaultDatabase(owner, vault, epoch, storage);
  try {
    return (await database.unsent()).length;
  } finally {
    database.close();
  }
}
/** An earlier epoch's unsynced edits, still encrypted, as a JSON file to keep until they can be opened again. */
export async function strandedEdits(
  owner: string,
  vault: string,
  epoch: number,
  storage?: VaultStorage,
): Promise<Blob> {
  const database = new VaultDatabase(owner, vault, epoch, storage);
  try {
    const pending = await database.outbox.toArray();
    const sent = new Set(pending.map(({ id }) => id));
    const lost = (await database.unsent()).filter((id) => !sent.has(id));
    const rows = [
      ...pending,
      ...(await database.items.where("id").anyOf(lost).toArray()),
    ];
    return new Blob(
      [
        JSON.stringify({
          format: `${(storage?.app ?? NOTE_APP).databasePrefix}-unsynced`,
          did: owner,
          vault,
          epoch,
          edits: rows.map((row) => ({
            id: row.id,
            revision: row.revision,
            recordType: row.recordType ?? "game.flow.note.item",
            envelope: row.envelope,
            chunkHashes: row.chunkHashes ?? [],
            encryptedBlobs: (row.encryptedBlobs ?? []).map(encodeBlob),
          })),
        }),
      ],
      { type: "application/json" },
    );
  } finally {
    database.close();
  }
}
/** One revision's exact ciphertext: its id, revision, item envelope and chunk hashes. */
export async function revisionDigest(entry: {
  id: string;
  revision: string;
  envelope: Envelope;
  chunkHashes?: readonly string[];
}): Promise<string> {
  const bytes = new TextEncoder().encode(
    JSON.stringify([
      entry.id,
      entry.revision,
      entry.envelope.version,
      entry.envelope.nonce,
      entry.envelope.ciphertext,
      entry.chunkHashes ?? [],
    ]),
  );
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (value) => value.toString(16).padStart(2, "0"),
  ).join("");
}

export class VaultDatabase extends Dexie {
  items!: Table<StoredRevision, string>;
  outbox!: Table<PendingWrite, string>;
  history!: Table<HistoryRevision, string>;
  historyState!: Table<HistoryState, string>;
  /**
   * The `revisionDigest` of every revision this device published, or took
   * from the host. The items here come after each of them, so a host that
   * returns one of them again went back, and holds nothing new.
   */
  published!: Table<{ digest: string }, string>;
  /**
   * Items whose version here the host held and then lost. An edit another
   * device made meanwhile was made without that version, so the mark stays,
   * across restarts, until the host has it again or the two were reconciled.
   */
  ahead!: Table<{ id: string }, string>;
  /** A waiting edit also keeps what only a merge needs: the chunks of the revision it was made on, and what was `offered`. */
  readonly merges: boolean;
  constructor(
    owner: string,
    vault: string,
    epoch = 1,
    storage?: VaultStorage,
    merges = false,
  ) {
    super(nameIn(storage, owner, vault, epoch), dexieDependencies(storage));
    this.merges = merges;
    this.version(1).stores({
      items: "id",
      outbox: "id",
      history: "historyId,id,sequence",
    });
    this.version(2)
      .stores({
        items: "id",
        outbox: "id",
        history: "historyId,id,sequence,order,[id+sequence]",
        historyState: "id",
      })
      .upgrade(async (transaction) => {
        const history = transaction.table<HistoryRevision>("history");
        const entries = await history.toArray();
        // Old rows have no global timestamp; numeric sequence is a deterministic best-effort order.
        entries.sort(
          (a, b) =>
            a.sequence - b.sequence || a.historyId.localeCompare(b.historyId),
        );
        let bytes = 0;
        for (const [index, entry] of entries.entries()) {
          entry.order = index + 1;
          entry.retainedBytes = encryptedBytes(entry);
          bytes += entry.retainedBytes;
        }
        await history.bulkPut(entries);
        await transaction
          .table<HistoryState>("historyState")
          .put({ id: "budget", bytes, order: entries.length });
      });
    this.version(3)
      .stores({ items: `id,${ITEM_VERSION_INDEX}` })
      .upgrade((transaction) =>
        transaction
          .table<StoredRevision>("items")
          .toCollection()
          .modify((item) => {
            item.localVersion = crypto.randomUUID();
          }),
      );
    this.version(4).stores({ published: "digest", ahead: "id" });
    // Ciphertext can change without a new revision (repair), as can baseCid (acknowledgement).
    this.items.hook("creating", (_key, item) => {
      item.localVersion = crypto.randomUUID();
    });
    this.items.hook("updating", () => ({ localVersion: crypto.randomUUID() }));
  }
  async itemVersions(): Promise<ItemVersion[]> {
    const keys = await this.items.orderBy(ITEM_VERSION_INDEX).keys();
    if (keys.length !== (await this.items.count()))
      throw new Error("Incomplete item version index");
    return keys.map((key): ItemVersion => {
      const parsed = itemVersionKey.safeParse(key);
      if (!parsed.success) throw new Error("Invalid item version index");
      const [id, sequence, revision, localVersion] = parsed.data;
      return { id, sequence, revision, localVersion };
    });
  }
  /** A consistent encrypted snapshot that transfers payloads only for rows changed since the caller's last read. */
  async readItems(
    cached: ReadonlyMap<string, StoredRevision>,
  ): Promise<StoredRevision[]> {
    return this.transaction("r", this.items, async () => {
      const versions = await this.itemVersions();
      const changed = versions.filter(
        (item) => cached.get(item.id)?.localVersion !== item.localVersion,
      );
      const loaded = new Map(
        (await this.items.bulkGet(changed.map((item) => item.id))).flatMap(
          (item) => (item ? [[item.id, item] as const] : []),
        ),
      );
      return versions.map((version) => {
        const item = loaded.get(version.id) ?? cached.get(version.id);
        if (!item || item.localVersion !== version.localVersion)
          throw new Error("Inconsistent item snapshot");
        return item;
      });
    });
  }
  /** The items with a version here that the host lacks: edits not sent yet, and `ahead`. A sync that stopped early can leave a mark for an item that never arrived. */
  async unsent(): Promise<string[]> {
    const marked = await this.ahead.toCollection().primaryKeys();
    return [
      ...new Set([
        ...(await this.outbox.toCollection().primaryKeys()),
        ...(await this.items.where("id").anyOf(marked).primaryKeys()),
      ]),
    ];
  }
  subscribe(table: "items" | "outbox", listener: () => void): () => void {
    const changed = (parts: ObservabilitySet) => {
      if (
        "all" in parts ||
        Object.keys(parts).some((part) =>
          part.startsWith(`idb://${this.name}/${table}/`),
        )
      )
        listener();
    };
    Dexie.on("storagemutated", changed);
    return () => Dexie.on("storagemutated").unsubscribe(changed);
  }
  private encryptedBase(
    value: RevisionProof,
    cid: string,
  ): PendingWrite["baseRevision"] {
    const base = {
      cid,
      revision: value.revision,
      envelope: { ...value.envelope },
      chunkHashes: value.chunkHashes?.slice(),
    };
    if (!this.merges) return base;
    return { ...base, encryptedBlobs: value.encryptedBlobs?.slice() };
  }
  async save(
    value: Omit<StoredRevision, "sequence">,
    expectedSequence: number | null,
    retainHistory = true,
    rebase?: { fromCid: string | null; revision: RevisionProof },
  ): Promise<StoredRevision> {
    return this.transaction(
      "rw",
      this.items,
      this.outbox,
      this.history,
      this.historyState,
      async () => {
        const previous = await this.items.get(value.id);
        if ((previous?.sequence ?? null) !== expectedSequence)
          throw new StaleWriteError("Concurrent local edit");
        const pending = await this.outbox.get(value.id);
        const expectedCid = rebase ? rebase.fromCid : value.baseCid;
        if (previous && previous.baseCid !== expectedCid)
          throw new StaleWriteError("Concurrent local edit during sync");
        let base: PendingWrite["baseRevision"];
        if (value.baseCid !== null) {
          if (rebase) base = this.encryptedBase(rebase.revision, value.baseCid);
          else if (pending?.baseCid === value.baseCid)
            base = pending.baseRevision;
          else if (!pending && previous?.baseCid === value.baseCid)
            base = this.encryptedBase(previous, value.baseCid);
        }
        const next = { ...value, sequence: (previous?.sequence ?? 0) + 1 };
        await this.items.put({ ...next });
        await this.outbox.put({
          ...next,
          queuedAt: Date.now(),
          baseRevision: base,
          // A rebase replaces a revision read since, and no save made before it can land any more.
          ...(pending?.offered && !rebase && { offered: pending.offered }),
        });
        if (previous && retainHistory) await this.retainHistory(previous);
        return next;
      },
    );
  }
  /** Keeps `previous` in the note's history, within the history budget. Call inside a transaction over items, history and historyState. */
  async retainHistory(previous: StoredRevision) {
    const state = (await this.historyState.get("budget")) ?? {
      id: "budget" as const,
      bytes: 0,
      order: 0,
    };
    const entry: HistoryRevision = {
      ...previous,
      historyId: `${previous.id}:${previous.sequence}`,
      order: ++state.order,
      retainedBytes: encryptedBytes(previous),
    };
    const replaced = await this.history.get(entry.historyId);
    state.bytes += entry.retainedBytes - (replaced?.retainedBytes ?? 0);
    await this.history.put(entry);
    const excess = await this.history
      .where("[id+sequence]")
      .between([previous.id, Dexie.minKey], [previous.id, Dexie.maxKey])
      .reverse()
      .offset(30)
      .toArray();
    for (const revision of excess) state.bytes -= revision.retainedBytes;
    await this.history.bulkDelete(excess.map((revision) => revision.historyId));
    while (state.bytes > HISTORY_BYTES) {
      const oldest = await this.history.orderBy("order").limit(32).toArray();
      if (!oldest.length) throw new Error("History accounting mismatch");
      const remove: string[] = [];
      for (const revision of oldest) {
        if (state.bytes <= HISTORY_BYTES) break;
        state.bytes -= revision.retainedBytes;
        remove.push(revision.historyId);
      }
      await this.history.bulkDelete(remove);
    }
    await this.historyState.put(state);
  }
  /** Notes, before a save, what it hands to the host, so a save whose answer is lost is known when the host shows it. Resolves with those no earlier save may have landed. */
  async offer(revisions: OfferedRevision[]): Promise<OfferedRevision[]> {
    if (!this.merges) return [];
    return this.transaction("rw", this.outbox, async () => {
      const added: OfferedRevision[] = [];
      for (const revision of revisions) {
        const offered = (await this.outbox.get(revision.id))?.offered ?? [];
        const again = offered.find(({ digest }) => digest === revision.digest);
        if (again && !again.refused) continue;
        added.push(revision);
        const next = [...offered.filter((entry) => entry !== again), revision];
        if (next.length > MAX_OFFERED)
          next.splice(
            Math.max(
              0,
              next.findIndex((entry) => entry.refused),
            ),
            1,
          );
        await this.outbox.update(revision.id, { offered: next });
      }
      return added;
    });
  }
  /** The host answered that it took none of `revisions`. */
  async refuse(revisions: OfferedRevision[]): Promise<void> {
    if (!revisions.length) return;
    const refused = new Set(revisions.map(({ digest }) => digest));
    await this.transaction("rw", this.outbox, async () => {
      for (const { id } of revisions) {
        const offered = (await this.outbox.get(id))?.offered;
        if (offered)
          await this.outbox.update(id, {
            offered: offered.map((entry) =>
              refused.has(entry.digest) ? { ...entry, refused: true } : entry,
            ),
          });
      }
    });
  }
  /** Puts the waiting edit on top of `held`, which the host shows and this device offered it: the answer to that save was lost. False when it wasn't offered. */
  async takeOffered(held: StoredRevision, digest: string): Promise<boolean> {
    return this.transaction(
      "rw",
      [this.items, this.outbox, this.published, this.ahead],
      async () => {
        const pending = await this.outbox.get(held.id);
        if (!pending?.offered?.some((offer) => offer.digest === digest))
          return false;
        await this.acknowledge(
          held.id,
          held.revision,
          held.baseCid ?? held.revision,
          held,
        );
        await this.published.put({ digest });
        await this.ahead.delete(held.id);
        return true;
      },
    );
  }
  async acknowledge(
    id: string,
    revision: string,
    cid: string,
    published?: RevisionProof,
  ): Promise<void> {
    await this.transaction("rw", this.items, this.outbox, async () => {
      const pending = await this.outbox.get(id);
      const item = await this.items.get(id);
      if (!pending || !item) return;
      if (pending.revision === revision) {
        await this.outbox.delete(id);
      } else {
        if (!published || published.revision !== revision)
          throw new Error(
            "Published revision proof required for pending edits",
          );
        const taken =
          pending.offered?.findIndex((offer) => offer.revision === revision) ??
          -1;
        await this.outbox.update(id, {
          baseCid: cid,
          baseRevision: this.encryptedBase(published, cid),
          ...(pending.offered && { offered: pending.offered.slice(taken + 1) }),
        });
      }
      await this.items.update(id, { baseCid: cid });
    });
  }
}
