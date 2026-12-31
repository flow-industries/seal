import type { VaultSession } from "../vault/session.ts";
import { revisionDigest } from "../vault/storage.ts";
import { SyncFailure } from "./records.ts";
import {
  captureSnapshot,
  decodeBlob,
  type SnapshotEntry,
  snapshotRemote,
  type VaultSnapshotTransport,
} from "./vault-snapshot.ts";

export interface SyncResult {
  synced: number;
  /** `older-copy`: the host took this device's newer items and then returned the same older record again. */
  blocked?: SyncFailure["reason"] | "older-copy";
  retryAfter?: number;
  /** The host's own words for a refusal. */
  detail?: string;
  /** This sync tried to save, so it spent some of the account's upload allowance. */
  uploaded: boolean;
  /** This sync read the vault from the PDS and applied it, so the session now reflects it. */
  read: boolean;
  /** Items this device knows the host held, and which it lacks or holds an older revision of now. */
  behind: number;
  /** This sync put those items back. */
  restored: boolean;
}
/** Failures that leave open whether the host took the save. */
const UNANSWERED: ReadonlySet<SyncFailure["reason"]> = new Set([
  "connection",
  "offline",
]);
export class VaultSyncEngine {
  private stopped = false;
  private running: Promise<SyncResult> | null = null;
  private session: VaultSession;
  private transport: VaultSnapshotTransport;
  /**
   * Entries the last sync couldn't validate. They are never applied, and every
   * write carries them through untouched in place of this device's copy, so
   * one invalid entry can't lock every reader out of the notepad and the
   * Access flow, and a revision from a newer client is never replaced by an
   * older one. A re-key names them (`RekeyBlockedError`) and lets an admin
   * drop them.
   */
  private quarantine: SnapshotEntry[] = [];
  /**
   * Entries that may be older than this device's copy or another device's
   * edit on top of an older one (`VaultSession.placeRemote`). Neither is
   * given up: the entry is never applied and every write carries it through,
   * and this device's copy and its edits stay here, until the host moves on
   * or the person keeps both.
   */
  private held: SnapshotEntry[] = [];
  /** The revisions the person chose to keep beside this device's own, by `revisionDigest`. */
  private keep = new Set<string>();
  /** Records this device already put its newer items back over. A host that returns one again isn't keeping writes, so they stop. */
  private restoredOver = new Set<string>();
  constructor(session: VaultSession, transport: VaultSnapshotTransport) {
    this.session = session;
    this.transport = transport;
  }
  /** How many entries the last sync couldn't read. */
  unreadable(): number {
    return this.quarantine.length;
  }
  /** The items whose newer version this device can't tell, as of the last sync. */
  undecided(): string[] {
    return this.held.map((entry) => entry.id);
  }
  /** The next sync keeps the host's version of each `undecided` item, exactly as last read, as a copy beside this device's. */
  async keepBoth(): Promise<void> {
    for (const entry of this.held) this.keep.add(await revisionDigest(entry));
  }
  stop(): void {
    this.stopped = true;
    this.transport.stop?.();
  }
  /** Reads the vault and, unless `save` is false, publishes what this device changed. */
  sync(save = true): Promise<SyncResult> {
    if (this.running) return this.running;
    this.running = this.run(save).finally(() => {
      this.running = null;
    });
    return this.running;
  }
  private async run(save: boolean): Promise<SyncResult> {
    let read = false;
    let uploaded = false;
    let behind = 0;
    const halted = () => ({
      synced: 0,
      read,
      uploaded,
      behind,
      restored: false,
    });
    for (let attempt = 0; attempt < 4 && !this.stopped; attempt++) {
      try {
        const snapshot = await this.transport.readSnapshot();
        if (this.stopped) return halted();
        if (snapshot?.access) this.session.authorize(snapshot.access);
        const incoming: (ReturnType<typeof snapshotRemote> & {
          entry: SnapshotEntry;
        })[] = [];
        const quarantined: SnapshotEntry[] = [];
        for (const entry of snapshot?.entries ?? []) {
          try {
            const parsed = snapshotRemote(entry);
            await this.session.validateRemote(parsed.remote, parsed.blobs);
            incoming.push({ ...parsed, entry });
          } catch {
            quarantined.push(entry);
          }
          if (this.stopped) return halted();
        }
        this.quarantine = quarantined;
        const held: SnapshotEntry[] = [];
        const apply: { id: string; run: () => Promise<void> }[] = [];
        const older = snapshot ? await this.missing(snapshot.entries) : [];
        const settled: string[] = [];
        const { database } = this.session;
        const marked = new Set(
          await database.ahead.toCollection().primaryKeys(),
        );
        let wentBack = false;
        for (const { remote, blobs, entry } of incoming) {
          if (this.stopped) return halted();
          const local = await this.session.database.items.get(remote.record.id);
          // Kept as it is remotely, never applied: other content under a revision id this device already holds.
          if (await this.session.reusesRevision(remote.record, local)) {
            quarantined.push(entry);
            continue;
          }
          if (local?.revision === remote.record.revision) {
            if (!local.author && remote.record.author)
              await this.session.adoptAuthor(remote.record);
            settled.push(entry.id);
            continue;
          }
          const place = await this.session.placeRemote(remote);
          if (place === "older") older.push(entry.id);
          else if (
            place === "undecided" &&
            !this.keep.has(await revisionDigest(entry))
          )
            held.push(entry);
          else
            apply.push({
              id: entry.id,
              run: () =>
                this.session.applyRemote(remote, blobs, {
                  wentBack: wentBack || marked.has(entry.id),
                  keepBoth: place === "undecided",
                }),
            });
        }
        this.held = held;
        behind = older.length;
        const ahead = [...older, ...held.map((entry) => entry.id)];
        // Only the sync that first sees the host go back doubts every other change it brings; later ones follow what that sync put back.
        wentBack = ahead.some((id) => !marked.has(id));
        if (wentBack) ahead.push(...apply.map(({ id }) => id));
        await database.transaction("rw", database.ahead, async () => {
          await database.ahead.bulkDelete(
            settled.filter((id) => marked.has(id)),
          );
          await database.ahead.bulkPut(ahead.map((id) => ({ id })));
        });
        for (const { run } of apply) {
          if (this.stopped) return halted();
          await run();
        }
        if (this.stopped) return halted();
        await this.session.repairGraph();
        const unreadable = new Set(quarantined.map((entry) => entry.id));
        for (const id of unreadable) {
          await this.session.keepEditBeside(id);
          if (this.stopped) return halted();
        }
        read = true;
        if (behind && snapshot && this.restoredOver.has(snapshot.cid))
          return { ...halted(), blocked: "older-copy" };
        if (!save) return halted();
        const captured = await captureSnapshot(database);
        const carried = [...quarantined, ...held];
        const untouched = new Set(carried.map((entry) => entry.id));
        // An edit that lands on an unreadable item after it was set aside waits for the next sync to set it aside too.
        const pending = captured.pending.filter(({ id }) => !untouched.has(id));
        if ((!pending.length && !behind) || this.stopped) return halted();
        const entries = captured.entries.filter(
          (entry) => !untouched.has(entry.id),
        );
        const sent = new Set(pending.map(({ id }) => id));
        const offered = await Promise.all(
          entries
            .filter(({ id }) => sent.has(id))
            .map(async (entry) => ({
              id: entry.id,
              revision: entry.revision,
              digest: await revisionDigest(entry),
            })),
        );
        const added = await database.offer(offered);
        if (this.stopped) return halted();
        uploaded = true;
        try {
          await this.transport.writeSnapshot(
            [...entries, ...carried],
            snapshot?.cid ?? null,
          );
        } catch (error) {
          if (error instanceof SyncFailure && !UNANSWERED.has(error.reason))
            await database.refuse(added);
          throw error;
        }
        if (behind && snapshot) this.restoredOver.add(snapshot.cid);
        if (this.stopped) return halted();
        await database.transaction(
          "rw",
          [database.items, database.outbox, database.published, database.ahead],
          async () => {
            await database.published.bulkPut(
              offered.map(({ digest }) => ({ digest })),
            );
            await database.ahead.bulkDelete(older);
            const published = new Map(
              entries.map((entry) => [entry.id, entry]),
            );
            for (const { id, revision } of pending) {
              const entry = published.get(id);
              await database.acknowledge(
                id,
                revision,
                revision,
                entry && {
                  ...entry,
                  encryptedBlobs: database.merges
                    ? entry.encryptedBlobs.map(decodeBlob)
                    : undefined,
                },
              );
            }
          },
        );
        const restored = behind > 0;
        behind = 0;
        return { synced: pending.length, read, uploaded, behind, restored };
      } catch (error) {
        if (this.stopped) return halted();
        if (!(error instanceof SyncFailure)) throw error;
        if (error.reason !== "conflict" || attempt === 3)
          return {
            ...halted(),
            blocked: error.reason,
            retryAfter: error.retryAfter,
            detail: error.detail,
          };
        await new Promise((resolve) => setTimeout(resolve, 25 * 2 ** attempt));
      }
    }
    return halted();
  }
  /** The items the host held, by this device's own account, that `entries` no longer has. */
  private async missing(entries: readonly SnapshotEntry[]): Promise<string[]> {
    const { items, outbox } = this.session.database;
    const present = new Set(entries.map((entry) => entry.id));
    const lacking = (await items.toCollection().primaryKeys()).filter(
      (id) => !present.has(id),
    );
    const waiting = await outbox.bulkGet(lacking);
    return lacking.filter((_, index) => waiting[index]?.baseCid !== null);
  }
}
