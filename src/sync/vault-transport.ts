import { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import { VaultOutdatedError } from "../app/runtime.ts";
import {
  type AccessMetadata,
  acceptAccess,
  accessMetadataSchema,
  accessSaltFor,
  listsRecipient,
  type PinnedAccess,
  type RecipientRef,
  type VaultAccess,
} from "../crypto/access.ts";
import {
  baseChunkCount,
  CHUNK_BYTES,
  type ContainerBase,
  type ContainerManifest,
  containerBlobCount,
  decryptContainerChunks,
  decryptContainerJournal,
  decryptContainerRoot,
  encryptContainerBase,
  encryptContainerJournal,
  JOURNAL_PLAINTEXT_BYTES,
  MAX_CHUNKS,
  ROOT_BYTES,
  resealContainerRoot,
  type SealedChunk,
} from "../crypto/container.ts";
import { accessHeaderCommitment, accessSlotsSchema } from "../crypto/slots.ts";
import { NoteError, type ProviderLimit, vaultUri } from "../note/types.ts";
import { SyncFailure } from "./records.ts";
import {
  applyJournal,
  decodeJournal,
  decodeSnapshot,
  type EntryStamp,
  encodeJournal,
  encodeSnapshot,
  entryStamps,
  type JournalFootprint,
  journalFootprint,
  journalSince,
  MAX_SNAPSHOT_BYTES,
  type SnapshotEntry,
  VaultAccessError,
  type VaultSnapshotTransport,
} from "./vault-snapshot.ts";

const MIN_SUPERSEDED_BYTES = 1024 * 1024;
/** How often one chunk is sealed before a host that keeps taking it for another file type stops the sync. */
const SEAL_ATTEMPTS = 5;
const TOO_LARGE = "Notepad too large to sync";

const opaque = z.string().min(1).max(512);
export const vaultBlobSchema = z
  .object({
    $type: z.literal("blob"),
    ref: z.object({ $link: opaque }).strict(),
    mimeType: z.literal("application/octet-stream"),
    size: z.literal(CHUNK_BYTES),
  })
  .strict();
const recordCid = z.object({ uri: opaque, cid: opaque });
/** What one app's vault looks like on the person's server; a record of any other type is refused. */
export function vaultSchemas<Collection extends string>({
  collection,
}: {
  readonly collection: Collection;
}) {
  const record = z
    .object({
      $type: z.literal(collection),
      version: z.literal(3),
      accessSalt: z.string().length(43),
      access: accessSlotsSchema,
      root: z
        .object({
          version: z.literal(2),
          nonce: z.string().length(16),
          ciphertext: z.string().length(Math.ceil(((ROOT_BYTES - 12) * 4) / 3)),
        })
        .strict(),
      blobs: z.array(vaultBlobSchema).min(1).max(MAX_CHUNKS),
    })
    .strict()
    .refine(({ blobs }) => (blobs.length & (blobs.length - 1)) === 0);
  return {
    record,
    stored: recordCid.extend({ value: record }),
    /** A record from before slots were sealed with X-Wing. Nothing reads it any more; its CID still names what a new vault replaces. */
    outdated: recordCid.extend({
      value: z.object({
        $type: z.literal(collection),
        version: z.literal(2),
      }),
    }),
  };
}
export const {
  record: vaultRecordSchema,
  stored: storedVaultSchema,
  outdated: outdatedVaultSchema,
} = vaultSchemas(NOTE_APP);
type VaultSchemas = ReturnType<typeof vaultSchemas<string>>;
export type VaultRecord = z.infer<VaultSchemas["record"]>;
/** The vault record as the person's server holds it. */
export type StoredVault = z.infer<VaultSchemas["stored"]>;
export const vaultUploadSchema = z.object({ blob: vaultBlobSchema });
export const vaultWriteSchema = recordCid;
export interface VaultReader {
  /** The stored record, or null only when the account has none. Throws `VaultOutdatedError` for one in a format nothing reads any more. */
  read(signal?: AbortSignal): Promise<StoredVault | null>;
  download(cid: string, signal?: AbortSignal): Promise<Uint8Array>;
}
export interface VaultWriter {
  upload(
    bytes: Uint8Array<ArrayBuffer>,
  ): Promise<z.infer<typeof vaultUploadSchema>>;
  /** One compare-and-swap write; null `swapRecord` only creates. */
  put(
    record: VaultRecord,
    swapRecord: string | null,
  ): Promise<z.infer<typeof vaultWriteSchema>>;
}
export type VaultTransportRpc = VaultReader & VaultWriter;
/** The verified root of `record`: its container manifest, and the signed access whose salt its header carries. */
export async function readVerifiedVaultRoot(
  key: Uint8Array,
  did: string,
  record: VaultRecord,
) {
  const manifest = await decryptContainerRoot(key, { did }, record.root);
  const metadata = accessMetadataSchema.parse(manifest.metadata);
  if (
    metadata.accessCommitment !==
      (await accessHeaderCommitment({
        accessSalt: record.accessSalt,
        access: record.access,
      })) ||
    containerBlobCount(manifest) !== record.blobs.length ||
    metadata.recipients.length > record.access.length ||
    metadata.epoch !== manifest.epoch ||
    (await accessSaltFor(metadata, {
      did,
      vault: manifest.vault,
      epoch: manifest.epoch,
    })) !== record.accessSalt
  )
    throw new Error("Vault header authentication failed");
  return { manifest, metadata };
}
/** The verified base a journal write may reuse. */
export interface JournalBase {
  base: ContainerBase;
  blobs: VaultRecord["blobs"];
  stamps: ReadonlyMap<string, EntryStamp>;
  compactAt: number;
}
/** A verified record's base, for a writer publishing over that record under the same key. */
export interface VerifiedBase {
  cid: string;
  base: JournalBase;
}
/**
 * The last record this transport verified or wrote, keyed by its CID so a
 * write never pairs one read's access header or base with another read's
 * record. A fresh writer holds an access change that no record carries yet:
 * `cid` is null until its first read or write, unless a reader handed it the
 * record that change replaces.
 */
interface VerifiedRecord {
  cid: string | null;
  access: VaultAccess;
  /** The statement this device accepted; it moves only after `onPinned` persists it. */
  pinned: PinnedAccess | null;
  base: JournalBase | null;
}
/**
 * What the last read opened, named by the hashes its authenticated root gave
 * them, never by a name the server chose. A later read of the same chunks
 * takes them from here instead of downloading them again.
 */
interface HeldSnapshot {
  base: string;
  baseEntries: SnapshotEntry[];
  journal: string;
  entries: SnapshotEntry[];
}
const baseName = ({ generation, chunkHashes }: ContainerBase) =>
  JSON.stringify([generation, chunkHashes]);
/** Uniform in the journal chunk's upper half. It varies when one compaction lands; over many compactions the average change rate still shows. */
function compactionPoint(): number {
  const [sample = 0] = crypto.getRandomValues(new Uint32Array(1));
  const half = JOURNAL_PLAINTEXT_BYTES / 2;
  return half + Math.floor((sample / 2 ** 32) * half);
}
/**
 * Whether a write over `base` may stay journal-only. It compacts once the
 * journal outgrows `compactAt`, once it deletes an entry holding blobs, once
 * the base holds more than a quarter of dead bytes, or whenever compacting
 * would drop to a smaller blob count, so deleted blobs and their quota never
 * wait on journal growth alone; a deleted note short enough to inline does wait.
 * While the change fits, a vault keeps journaling if compacting would leave it
 * too large to decode: one delete must not stop sync there.
 */
export function staysJournal(
  base: Pick<JournalBase, "base" | "compactAt">,
  journalBytes: number,
  footprint: JournalFootprint,
  limit = MAX_SNAPSHOT_BYTES,
): boolean {
  if (journalBytes > JOURNAL_PLAINTEXT_BYTES) return false;
  if (footprint.snapshotBytes > limit) return true;
  return !(
    footprint.erasesBlobs ||
    journalBytes > base.compactAt ||
    footprint.superseded >
      Math.max(base.base.byteLength / 4, MIN_SUPERSEDED_BYTES) ||
    footprint.snapshotBytes <= JOURNAL_PLAINTEXT_BYTES ||
    baseChunkCount(footprint.snapshotBytes) < base.base.chunkCount
  );
}
function encodeWritableSnapshot(entries: SnapshotEntry[]): Uint8Array {
  const plaintext = encodeSnapshot(entries);
  if (plaintext.length <= MAX_SNAPSHOT_BYTES) return plaintext;
  plaintext.fill(0);
  throw new SyncFailure("too-large", TOO_LARGE);
}
export interface VaultTransportOptions {
  /** Whose vault this is; NOTE's unless set. */
  app?: VaultApp;
  key: Uint8Array;
  did: string;
  vault: string;
  epoch: number;
  /** Written verbatim by every content write; only an unlock-time access change replaces it. */
  access: VaultAccess;
  /** Null for a reader that judges nothing: whoever opened it already verified the statement. */
  pinned: PinnedAccess | null;
  ownRecipient?: RecipientRef;
  /** What a reader verified at the record this writer's access change replaces. */
  over?: VerifiedBase | null;
  onCommitted?: (value: {
    record: VaultRecord;
    cid: string;
  }) => Promise<void> | void;
  /** Persists a newly accepted statement before the transport adopts it; the read fails if this throws. */
  onPinned?: (value: {
    pinned: PinnedAccess;
    record: VaultRecord;
    cid: string;
  }) => Promise<void> | void;
}
const failureReasons = new Map<string, SyncFailure["reason"]>([
  ["CONFLICT", "conflict"],
  ["RATE_LIMITED", "rate-limited"],
  ["SIGN_IN_REQUIRED", "reconnect"],
  ["RECONNECT_REQUIRED", "reconnect"],
  ["ACCOUNT_CHANGED", "reconnect"],
  ["CONNECTION_LOST", "connection"],
  ["UPLOAD_INCOMPLETE", "connection"],
  ["UPLOAD_BUSY", "busy"],
]);
const limitReasons = {
  size: "host-size",
  quota: "quota",
  rate: "rate-limited",
} as const satisfies Record<ProviderLimit, SyncFailure["reason"]>;
/** A failure that trying again later may pass: the connection failed, or NOTE was busy. */
export type TransientFailure = "connection" | "busy";
/**
 * `connection` or `busy` when `error`, a `NoteError` or a `SyncFailure`,
 * says the connection failed or NOTE was busy.
 * Neither is a refusal, so the same request may pass later.
 */
export function transientFailure(
  // biome-ignore lint/plugin: Caught failures are classified here by code or reason.
  error: unknown,
): TransientFailure | undefined {
  const reason =
    error instanceof SyncFailure
      ? error.reason
      : error instanceof NoteError
        ? failureReasons.get(error.code)
        : undefined;
  return reason === "connection" || reason === "busy" ? reason : undefined;
}
export class VaultTransport implements VaultSnapshotTransport {
  readonly version = 2;
  private key: Uint8Array;
  private verified: VerifiedRecord;
  private held: HeldSnapshot | null = null;
  private stopped = false;
  private rpc: VaultTransportRpc;
  private options: VaultTransportOptions;
  private readonly app: VaultApp;
  private readonly uri: string;
  constructor(rpc: VaultTransportRpc, options: VaultTransportOptions) {
    this.rpc = rpc;
    this.options = { ...options, key: new Uint8Array(), over: null };
    this.app = options.app ?? NOTE_APP;
    this.uri = vaultUri(options.did, this.app);
    this.key = options.key.slice();
    this.verified = {
      cid: options.over?.cid ?? null,
      access: structuredClone(options.access),
      pinned: structuredClone(options.pinned),
      base: options.over?.base ?? null,
    };
  }
  stop(): void {
    this.stopped = true;
    this.key.fill(0);
    this.verified = { ...this.verified, base: null };
    this.held = null;
  }
  private active(): void {
    if (this.stopped) throw new Error("Vault locked");
  }
  /** The access this transport last verified or wrote. */
  currentAccess(): VaultAccess {
    return structuredClone(this.verified.access);
  }
  /** What a writer may reuse over the record last verified here, when one has a base and the writer holds the same key. */
  verifiedBase(): VerifiedBase | null {
    const { cid, base } = this.verified;
    return cid !== null && base ? { cid, base } : null;
  }
  private async verifyRemote<T>(verify: () => T | Promise<T>): Promise<T> {
    try {
      const result = await verify();
      this.active();
      return result;
    } catch {
      this.stop();
      throw new VaultAccessError("Couldn’t verify your notepad. Unlock again.");
    }
  }
  /** Runs one request; its refusal becomes the `SyncFailure` sync understands, or locks the vault when nothing can pass. */
  private async request<T>(run: () => Promise<T>): Promise<T> {
    this.active();
    try {
      const value = await run();
      this.active();
      return value;
    } catch (error) {
      const refusal = error instanceof NoteError ? error : null;
      // This transport's key opened a newer format, so an outdated record is a rollback. NOTE refuses an unlinked device's refresh with INVALID_GRANT. Retrying helps neither.
      if (
        error instanceof VaultOutdatedError ||
        refusal?.code === "INVALID_RESPONSE" ||
        refusal?.code === "INVALID_GRANT"
      ) {
        this.stop();
        throw new VaultAccessError(
          "Couldn’t verify your notepad. Unlock again.",
        );
      }
      if (!refusal) throw error;
      throw new SyncFailure(
        (refusal.reason && limitReasons[refusal.reason]) ??
          failureReasons.get(refusal.code) ??
          "offline",
        "Encrypted sync unavailable",
        {
          retryAfter: refusal.retryAfter,
          detail: refusal.detail,
          cause: refusal,
        },
      );
    }
  }
  /** The current record and its verified root, for this vault at this epoch. */
  private async readRoot() {
    const stored = await this.request(() => this.rpc.read());
    if (stored === null) {
      this.stop();
      throw new VaultAccessError(
        "Your notepad is no longer available. Unlock again.",
      );
    }
    const { manifest, metadata } = await this.verifyRemote(async () => {
      if (stored.uri !== this.uri || stored.value.$type !== this.app.collection)
        throw new Error("Vault identity mismatch");
      return readVerifiedVaultRoot(this.key, this.options.did, stored.value);
    });
    if (
      manifest.vault !== this.options.vault ||
      manifest.epoch !== this.options.epoch
    ) {
      this.stop();
      throw new VaultAccessError("Your notepad changed. Unlock again.");
    }
    return { stored, manifest, metadata };
  }
  /** The entries `manifest` authenticates, downloading only the chunks no earlier read holds. */
  private async snapshotAt(
    manifest: ContainerManifest,
    blobs: VaultRecord["blobs"],
  ): Promise<HeldSnapshot> {
    const { did } = this.options;
    const base = baseName(manifest);
    const journal = manifest.journal.hash;
    const held = this.held?.base === base ? this.held : null;
    if (held?.journal === journal) return held;
    const download = (blob: VaultRecord["blobs"][number]) =>
      this.request(() => this.rpc.download(blob.ref.$link));
    let baseEntries = held?.baseEntries;
    if (!baseEntries) {
      const chunks: Uint8Array[] = [];
      for (const blob of blobs.slice(0, manifest.chunkCount))
        chunks.push(await download(blob));
      baseEntries = await this.verifyRemote(async () => {
        const plaintext = await decryptContainerChunks(
          this.key,
          { did },
          manifest,
          chunks,
        );
        try {
          return manifest.byteLength === 0 ? [] : decodeSnapshot(plaintext);
        } finally {
          plaintext.fill(0);
        }
      });
    }
    const chunk = await download(blobs[manifest.chunkCount]);
    const entries = await this.verifyRemote(async () => {
      const plaintext = await decryptContainerJournal(
        this.key,
        { did },
        manifest,
        chunk,
      );
      try {
        const changes = decodeJournal(plaintext);
        if (
          changes.entries.length + changes.removed.length !==
          manifest.journal.entries
        )
          throw new Error("Vault journal count mismatch");
        return applyJournal(baseEntries, changes);
      } finally {
        plaintext.fill(0);
      }
    });
    return { base, baseEntries, journal, entries };
  }
  async readSnapshot() {
    const { stored, manifest, metadata } = await this.readRoot();
    const pinned = await this.verifyRemote(() =>
      acceptAccess(
        metadata,
        { did: this.options.did, vault: manifest.vault, epoch: manifest.epoch },
        this.verified.pinned,
      ),
    );
    const own = this.options.ownRecipient;
    if (own && !listsRecipient(metadata, own)) {
      this.stop();
      throw new VaultAccessError("Your notepad access changed. Unlock again.");
    }
    const held = await this.snapshotAt(manifest, stored.value.blobs);
    this.active();
    if (pinned.statement !== this.verified.pinned?.statement) {
      await this.options.onPinned?.({
        pinned,
        record: stored.value,
        cid: stored.cid,
      });
      this.active();
    }
    this.verified = {
      cid: stored.cid,
      access: {
        header: {
          accessSalt: stored.value.accessSalt,
          access: stored.value.access,
        },
        metadata,
      },
      pinned,
      base: {
        base: {
          generation: manifest.generation,
          byteLength: manifest.byteLength,
          chunkCount: manifest.chunkCount,
          chunkHashes: manifest.chunkHashes,
        },
        blobs: stored.value.blobs.slice(0, manifest.chunkCount),
        stamps: entryStamps(held.baseEntries),
        compactAt: manifest.journal.compactAt,
      },
    };
    this.held = held;
    await this.options.onCommitted?.({
      record: stored.value,
      cid: stored.cid,
    });
    this.active();
    return { cid: stored.cid, entries: held.entries, access: metadata };
  }
  /**
   * Seals a chunk and uploads it. Some hosts guess a file's type from its
   * first bytes and then refuse the record that names it as plain bytes, so a
   * chunk whose ciphertext happens to look like another type is sealed again,
   * under a fresh nonce, rather than sent again as it was.
   */
  private async uploadSealed<Sealed extends SealedChunk>(
    seal: () => Promise<Sealed>,
  ): Promise<{ sealed: Sealed; blob: VaultRecord["blobs"][number] }> {
    for (let attempt = 1; ; attempt++) {
      const sealed = await seal();
      try {
        const { blob } = await this.request(() =>
          this.rpc.upload(new Uint8Array(sealed.bytes)),
        );
        return { sealed, blob };
      } catch (error) {
        const retyped =
          error instanceof SyncFailure &&
          error.cause instanceof NoteError &&
          error.cause.code === "BLOB_RETYPED";
        if (!retyped || attempt === SEAL_ATTEMPTS) throw error;
      }
    }
  }
  private async publishJournal(
    target: JournalBase,
    journal: { plaintext: Uint8Array; entries: number },
    metadata: AccessMetadata,
  ) {
    const { sealed, blob } = await this.uploadSealed(async () => {
      const { root, chunk, manifest } = await encryptContainerJournal(
        this.key,
        this.options,
        target.base,
        { ...journal, compactAt: target.compactAt },
        metadata,
      );
      return { bytes: chunk, hash: manifest.journal.hash, root };
    });
    return {
      root: sealed.root,
      blobs: [...target.blobs, blob],
      base: target,
      journal: sealed.hash,
    };
  }
  /**
   * Uploads only a journal chunk over the base last verified at
   * `expectedCid`, unless `staysJournal` says to compact: everything then
   * moves into a fresh base, or into the journal alone when it fits one chunk.
   */
  private async publishSnapshot(
    entries: SnapshotEntry[],
    expectedCid: string | null,
    metadata: AccessMetadata,
  ): Promise<{
    root: VaultRecord["root"];
    blobs: VaultRecord["blobs"];
    base: JournalBase;
    held: HeldSnapshot | null;
  }> {
    const previous =
      this.verified.cid === expectedCid ? this.verified.base : null;
    if (previous?.base.chunkCount) {
      const changes = journalSince(previous.stamps, entries);
      const plaintext = encodeJournal(changes);
      try {
        if (
          staysJournal(
            previous,
            plaintext.length,
            journalFootprint(previous.stamps, changes),
          )
        ) {
          const written = await this.publishJournal(
            previous,
            {
              plaintext,
              entries: changes.entries.length + changes.removed.length,
            },
            metadata,
          );
          const base = baseName(previous.base);
          return {
            ...written,
            held:
              this.held?.base === base
                ? { ...this.held, journal: written.journal, entries }
                : null,
          };
        }
      } finally {
        plaintext.fill(0);
      }
    }
    const whole = encodeWritableSnapshot(entries);
    try {
      const inline = whole.length <= JOURNAL_PLAINTEXT_BYTES;
      const blobs: VaultRecord["blobs"] = [];
      const base = await encryptContainerBase(
        this.key,
        this.options,
        inline ? new Uint8Array() : whole,
        async (seal) => {
          const { sealed, blob } = await this.uploadSealed(seal);
          blobs.push(blob);
          return sealed;
        },
      );
      const baseEntries = inline ? [] : entries;
      const written = await this.publishJournal(
        {
          base,
          blobs,
          stamps: entryStamps(baseEntries),
          compactAt: compactionPoint(),
        },
        inline
          ? { plaintext: whole, entries: entries.length }
          : { plaintext: encodeSnapshot([]), entries: 0 },
        metadata,
      );
      return {
        ...written,
        held: {
          base: baseName(base),
          baseEntries,
          journal: written.journal,
          entries,
        },
      };
    } finally {
      whole.fill(0);
    }
  }
  async writeSnapshot(
    entries: SnapshotEntry[],
    expectedCid: string | null,
  ): Promise<{ cid: string }> {
    this.active();
    if (this.verified.cid !== null && this.verified.cid !== expectedCid)
      throw new SyncFailure("conflict", "Encrypted sync unavailable");
    const { header, metadata } = this.verified.access;
    const published = await this.publishSnapshot(
      entries,
      expectedCid,
      metadata,
    );
    return this.putRecord(
      {
        $type: this.app.collection,
        version: 3,
        ...header,
        root: published.root,
        blobs: published.blobs,
      },
      expectedCid,
      published.base,
      published.held,
    );
  }
  /**
   * Publishes this transport's access over the record at `expectedCid`, keeping
   * its chunks and so everything in them. Nothing is read but the record and
   * nothing uploaded, so a vault too large to rewrite beside itself can still
   * change access, a chunk the PDS can't serve doesn't stand in the way, and a
   * failure leaves no blob behind. The caller must not be changing the key.
   */
  async resealRoot(expectedCid: string): Promise<{ cid: string }> {
    this.active();
    if (this.verified.cid !== null && this.verified.cid !== expectedCid)
      throw new SyncFailure("conflict", "Encrypted sync unavailable");
    const { stored, manifest } = await this.readRoot();
    if (stored.cid !== expectedCid)
      throw new SyncFailure("conflict", "Encrypted sync unavailable");
    const { header, metadata } = this.verified.access;
    return this.putRecord(
      {
        ...stored.value,
        ...header,
        root: await resealContainerRoot(
          this.key,
          this.options.did,
          manifest,
          metadata,
        ),
      },
      expectedCid,
      null,
      this.held,
    );
  }
  private async putRecord(
    next: VaultRecord,
    expectedCid: string | null,
    base: JournalBase | null,
    held: HeldSnapshot | null,
  ): Promise<{ cid: string }> {
    const record = vaultSchemas(this.app).record.parse(next);
    this.active();
    const result = await this.request(() => this.rpc.put(record, expectedCid));
    await this.verifyRemote(() => {
      if (result.uri !== this.uri)
        throw new Error("Vault write identity mismatch");
    });
    this.active();
    this.verified = {
      ...this.verified,
      cid: result.cid,
      base,
    };
    this.held = held;
    await this.options.onCommitted?.({ record, cid: result.cid });
    this.active();
    return { cid: result.cid };
  }
}
