import sodium from "libsodium-wrappers-sumo";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import {
  type NoteView,
  type StrandedEdits,
  type SyncListener,
  type SyncReport,
  VaultMissingError,
} from "../app/runtime.ts";
import { synchronizedRuntime } from "../app/synchronized-runtime.ts";
import {
  type Checkpoint,
  type SeedUnlockPort,
  unlockVaultWithSeed,
} from "../app/unlock.ts";
import {
  acceptAccess,
  createSeedRecipient,
  listsRecipient,
  openWithSeed,
  pinnedAccessSchema,
  seedSigningKey,
} from "../crypto/access.ts";
import type { EntryRunner } from "../crypto/authorship.ts";
import {
  createLinkSecret,
  deviceAuthorizeMessage,
  formatPairingCode,
  type LinkedCheckpoint,
  linkCommitment,
  normalizeUserCode,
  verifyLinkHandoff,
} from "../crypto/link.ts";
import {
  authorizeDevice,
  type DeviceClientOptions,
  deviceVaultRpc,
  interrupted,
  pollDeviceTokens,
  revokeOwnDevice,
  wait,
} from "../note/device.ts";
import { bareOrigin, type PdsOptions } from "../note/pds.ts";
import {
  type DeviceAuthorization,
  type DeviceCredentialStore,
  type DeviceKind,
  type DeviceRequest,
  NoteError,
} from "../note/types.ts";
import {
  readVerifiedVaultRoot,
  type VaultReader,
  type VaultRecord,
  VaultTransport,
} from "../sync/vault-transport.ts";
import { NoteChangedError, swapped } from "../vault/files.ts";
import type {
  AssetSummary,
  MergeFile,
  MoveOptions,
  RevisionBase,
  TrustLoss,
  VaultSession,
} from "../vault/session.ts";
import {
  deleteVaultDatabase,
  type VaultStorage,
  vaultDatabaseNames,
} from "../vault/storage.ts";
import type { ComposeRequest } from "../writing/composer.ts";
import { isInternalWritingPath } from "../writing/preferences.ts";

/**
 * The pin a linked device accepted, with the provenance the approving browser
 * handed over, and the one admin whose MDX it runs by itself: the passkey
 * whose change linked it. Any other admin needs an explicit Run.
 */
export interface DeviceCheckpoint extends LinkedCheckpoint {
  runners: readonly EntryRunner[];
}
/** Where a linked device keeps the pin it accepted; the pin is public, but replacing it resets the device's trust. */
export interface DeviceCheckpointStore {
  read(): Promise<DeviceCheckpoint | null>;
  write(checkpoint: DeviceCheckpoint): Promise<void>;
}
export interface DeviceOptions extends PdsOptions {
  /**
   * Whose vault this device opens, such as `PLOT_APP`; NOTE's unless set. Link
   * and open with the same one, and give each app its own seed, credentials
   * and checkpoint.
   */
  app?: VaultApp;
  /**
   * The app's origin: its server links this device and saves for it, and its
   * link page approves it. `VaultApp.host` unless set. It must be
   * `https:`, or `http:` on `localhost`, `127.0.0.1` or `[::1]`, with no
   * credentials, path, query or fragment; anything else is refused with
   * `INVALID_NOTE_HOST`, naming the app, before any request.
   */
  host?: string;
  credentials: DeviceCredentialStore;
  checkpoints: DeviceCheckpointStore;
  /**
   * NOTE refused the device token, the vault dropped this device, or a
   * link couldn't be verified: wipe its tokens, and its seed unless it will
   * link again. Keep the checkpoint, so a relinked seed can't be walked back
   * to an older statement. The person should also remove the device from
   * the access list, where an unverified link shows as approved but not added.
   */
  onRemoved?(reason: "removed" | "revoked" | "unverified"): Promise<void>;
  /**
   * The IndexedDB this device's local databases live in, for a test or an
   * app that brings its own; Dexie's default otherwise.
   */
  indexedDB?: VaultStorage["indexedDB"];
  /** Merges an attachment this device and another writer changed at once; without it, sync keeps both as separate files. */
  mergeFile?: MergeFile;
}
/** What the device shows while the user approves it in a browser. */
export interface LinkPrompt {
  /** The code naming this request, as `XXXX-XXXX`. */
  userCode: string;
  /**
   * NOTE's link page for this request, `<host>/link?code=<userCode>`,
   * built on this device rather than taken from an answer.
   */
  linkPage: string;
  /**
   * The device secret the user types on the link page. Show it, never send
   * it anywhere: NOTE's server holds only a slow hash of it, so it can't vouch for
   * keys or a vault of its own choosing.
   */
  pairingCode: string;
  expiresIn: number;
}
export interface LinkOptions extends DeviceOptions {
  label: string;
  kind?: DeviceKind;
  onPrompt(prompt: LinkPrompt): void;
  signal?: AbortSignal;
  /** How long to wait for the approving tab's change once NOTE has issued the token; at most `PUBLISH_WAIT_MS`. */
  publishTimeoutMs?: number;
}
/** A note as `DeviceVault.read` returned it, or a new one; an existing note's `revision` and `digest` name the revision the person edited. */
export type DeviceNote = Pick<
  NoteView,
  "id" | "path" | "source" | "revision" | "digest"
>;
/**
 * `current`: compare-and-swap. The write is refused with `NoteChangedError`
 * unless its `revision` and `digest` name the stored revision itself, and
 * also when a sync lands mid-write, even one that changed another note: read
 * again and retry. Without it, a base this device can place on an older
 * revision is an edit of that revision: a note's typed text is kept beside
 * another writer's newer text (`SavedDeviceNote.kept`), and an attachment's
 * bytes replace whatever landed since.
 */
export interface WriteOptions extends MoveOptions {
  current?: boolean;
}

/** The revision a save's content now has; `kept` is the new note it went to when another writer had changed the one it was typed on. */
export interface SavedDeviceNote extends RevisionBase {
  kept?: DeviceNote;
}
/** An attachment as `DeviceVault.listAttachments` lists it: everything but its bytes. */
export type DeviceAttachment = AssetSummary;
/** An attachment to save; an existing one's `revision` and `digest` name the revision the device's copy came from. */
export interface DeviceAttachmentWrite {
  id: string;
  path: string;
  bytes: Uint8Array;
  /** Defaults to the type the bytes show, else the attachment's earlier type. */
  mime?: string;
  revision?: string;
  digest?: string;
}
/**
 * The linked notepad, through a seed session's own operations only. Every
 * write is signed as this device only when it is the device's own typing,
 * and code another admin signed that a write can't keep signed is left
 * unsigned and reported, never re-signed (`signsAsAdmin` in
 * `src/vault/session.ts`). Nothing here writes or signs a raw entry.
 */
export interface DeviceVault {
  /** Every note with its source; `.mdx` notes carry `origin`, whether their code runs here by itself. */
  read(): Promise<{ notes: NoteView[]; folders: string[] }>;
  /**
   * Saves what the person typed, judged against the revision they edited,
   * and resolves with the revision the saved content now has: pass it as the
   * next save's `revision` and `digest`, with no `read` in between. A new
   * `id` creates the note and a new `path` moves it; a save that changes
   * nothing writes nothing. When another writer changed the note's text
   * after that revision, the note keeps their change and the typed text is
   * kept beside it as a new note, `kept`, to go on editing in. An existing
   * note saved without a revision this device can place throws
   * `NoteChangedError`, and so does a move, without typed text, of a view
   * another writer replaced.
   */
  saveNote(note: DeviceNote, options?: WriteOptions): Promise<SavedDeviceNote>;
  /** Every attachment outside the trash, without its bytes. */
  listAttachments(): Promise<DeviceAttachment[]>;
  /** An attachment's bytes, as a copy the caller may zero. */
  readAttachment(id: string): Promise<Uint8Array>;
  /**
   * Saves an attachment's bytes at `path` under the same rules as
   * `saveNote`: it resolves with the revision the bytes now have, a move of
   * an older copy the device didn't change only moves it, and an existing
   * attachment saved without a revision this device can place throws
   * `NoteChangedError`. Paths ending in `.md` or `.mdx` are notes.
   */
  saveAttachment(
    attachment: DeviceAttachmentWrite,
    options?: WriteOptions,
  ): Promise<RevisionBase>;
  /**
   * Moves a note or an attachment and resolves with its new revision. A
   * note's move rewrites the links to it, in the notes `options.repairLinks`
   * selects (every one by default); an attachment's leaves them as written,
   * so save the notes that link to it. A move to the path it already has writes nothing and
   * resolves with its current revision. With `base`, it is refused with
   * `NoteChangedError` unless `base` names the stored revision.
   */
  rename(
    id: string,
    path: string,
    base?: RevisionBase,
    options?: MoveOptions,
  ): Promise<RevisionBase>;
  /** Moves a note or an attachment to the trash; with `base`, only while it names the stored revision. */
  remove(id: string, base?: RevisionBase): Promise<void>;
  compose(request: ComposeRequest): Promise<{ selectedId: string }>;
  /**
   * Writes sync on their own; this syncs now. When a sync is already
   * running, it also waits for one more run after it, so the run it reports
   * holds every save that resolved before the call. Unless something stays
   * queued, such as a run the account's host refused (the status listener then hears
   * something other than `SYNCED`), those saves are on that host when it
   * resolves. `read` says whether the run read the vault from the host:
   * until one has, what `read()` returns may be only this device's local
   * copy.
   */
  sync(): Promise<SyncReport>;
  /** `SYNC_LOCKED` means the device lost access and the keys are gone: open it again to learn why. */
  subscribe(listener: SyncListener): () => void;
  /** The host's own words for the refusal the last save met, when it gave any. */
  refusalDetail(): string | undefined;
  /** `SyncReport.unreadable` as of the last sync, this vault's own syncs included. */
  unreadable(): number;
  /** When this device last put its newer items back over an older copy the account's host returned (`RESTORED_NEWER`), in ms since the epoch. */
  restoredAt(): number | undefined;
  /** The ids of the notes, attachments and folders behind `SYNC_UNDECIDED`, as of the last sync. */
  undecided(): string[];
  /** Keeps the host's version of each `undecided` item as a copy beside this device's, and saves both. Call it only on the person's choice. */
  keepBoth(): Promise<SyncReport>;
  subscribeChanges(listener: () => void): () => void;
  /** Hears about every write that left another admin's code unsigned, or its links stale. */
  subscribeTrustLoss(listener: (loss: TrustLoss) => void): () => void;
  /**
   * Edits a re-key left in an earlier epoch's local database. Every open
   * reports them until `discard()`, so call it once their text is safe
   * elsewhere, and saved. Both calls are refused once `stop()` began, like
   * every other operation.
   */
  stranded?: StrandedEdits;
  /**
   * Refuses new operations, lets those already running finish, then wipes
   * the vault and signing keys and stops syncing. Resolves once nothing
   * touches the local database or the network any more, so `deleteDeviceStorage`
   * may follow. It never uploads anything itself: writes not yet synced
   * wait in the local database for the next open, so call `sync()` first to
   * send them.
   */
  stop(): Promise<void>;
}
/**
 * Deletes every local database this seed's vault sessions wrote, in every
 * epoch, with any edits not yet synced. Call it after `await vault.stop()`
 * when the device is unlinked; it never touches the network or another seed's databases,
 * which `openDeviceVault` names by each seed's recipient id.
 */
export async function deleteDeviceStorage(
  seed: Uint8Array,
  options: Pick<DeviceOptions, "app" | "indexedDB"> = {},
): Promise<void> {
  const storage = await deviceStorage(seed, options);
  const suffix = `#${storage.namespace}`;
  for (const name of await vaultDatabaseNames(storage))
    if (name.endsWith(suffix)) await deleteVaultDatabase(name, storage);
}
/** A seed's own databases, named by its recipient id; passkey sessions never carry one. */
async function deviceStorage(
  seed: Uint8Array,
  options: Pick<DeviceOptions, "app" | "indexedDB">,
): Promise<VaultStorage & { namespace: string }> {
  return {
    app: options.app,
    namespace: (await createSeedRecipient(seed, "device")).id,
    ...(options.indexedDB && { indexedDB: options.indexedDB }),
  };
}

export { NoteChangedError };

const invalidHost = ({ name }: VaultApp) =>
  `${name}'s address must be an https origin, or http on this machine.`;
export const INVALID_NOTE_HOST = invalidHost(NOTE_APP);
/** Where this device's requests go, with its host checked. */
function clientOf({
  app = NOTE_APP,
  host = app.host,
  fetch,
  plcUrl,
}: Pick<
  DeviceOptions,
  "app" | "host" | "fetch" | "plcUrl"
>): DeviceClientOptions {
  const origin = bareOrigin(host, true);
  if (!origin) throw new Error(invalidHost(app));
  return { app, host: origin, fetch, plcUrl };
}
/**
 * Unlinks this device at NOTE's server, so its tokens stop at once. Its
 * entry stays in the notepad's access list until someone removes it there.
 */
export async function unlinkDevice(
  options: Pick<
    DeviceOptions,
    "app" | "host" | "fetch" | "plcUrl" | "credentials"
  >,
): Promise<void> {
  await revokeOwnDevice(clientOf(options), options.credentials);
}
export const LINK_UNVERIFIED =
  "This device's link couldn't be verified. Link it again.";
/**
 * How long a link may take, on this device's own clock: the server's code
 * lifetime, and never longer whatever NOTE's server answers. The secret has only
 * about 2^40 values, so its commitment resists a search only for so long.
 */
export const LINK_WINDOW_MS = 10 * 60_000;
/** The longest a device waits for the approving tab's change once it has its tokens, whatever the caller asks. */
export const PUBLISH_WAIT_MS = 60_000;
/**
 * Milliseconds since it was started, on whichever clock has moved further:
 * the monotonic clock can pause while the machine sleeps, and the wall clock
 * can be stepped back, so neither alone may stretch the link's window.
 */
function stopwatch() {
  const monotonic = performance.now();
  const wall = Date.now();
  return () => Math.max(performance.now() - monotonic, Date.now() - wall);
}
export const LINK_EXPIRED =
  "This device's link wasn't approved within ten minutes. Link it again.";
/** Aborts at `deadline` on the `stopwatch` clock, rounded down because Node's timers refuse fractional milliseconds. */
const abortAt = (deadline: number, elapsed: () => number) =>
  AbortSignal.timeout(Math.max(0, Math.floor(deadline - elapsed())));

/** A fresh seed for one device; the caller keeps it outside the vault, e.g. in the OS keychain. */
export function createDeviceSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function readRecord(
  rpc: VaultReader,
  signal?: AbortSignal,
): Promise<{ header: VaultRecord; cid: string } | null> {
  const stored = await rpc.read(signal);
  return stored && { header: stored.value, cid: stored.cid };
}

/**
 * The pin the approving admin handed this seed's holder in the change that
 * listed it, or null while that change hasn't landed. Anything else that
 * lists this device without a valid handoff is refused, never trusted.
 */
export async function handedCheckpoint(
  record: { header: VaultRecord },
  seed: Uint8Array,
  did: string,
  secret: string,
): Promise<DeviceCheckpoint | null> {
  const own = await createSeedRecipient(seed, "device");
  let key: Uint8Array;
  try {
    key = await openWithSeed(
      { accessSalt: record.header.accessSalt, access: record.header.access },
      seed,
      did,
    );
  } catch {
    return null;
  }
  try {
    const { manifest, metadata } = await readVerifiedVaultRoot(
      key,
      did,
      record.header,
    );
    if (!metadata.link || !listsRecipient(metadata, own))
      throw new Error(LINK_UNVERIFIED);
    const context = { did, vault: manifest.vault, epoch: manifest.epoch };
    const candidate = {
      vault: manifest.vault,
      epoch: manifest.epoch,
      pinned: await acceptAccess(metadata, context, null),
      trust: metadata.link.trust,
    };
    if (
      !(await verifyLinkHandoff(
        metadata.link,
        seed,
        { secret, did, recipient: own },
        candidate,
      ))
    )
      throw new Error(LINK_UNVERIFIED);
    const linker = metadata.recipients.find(
      (recipient) => recipient.id === metadata.statement.signer,
    );
    if (!linker) throw new Error(LINK_UNVERIFIED);
    return {
      ...candidate,
      runners: [
        { recipientId: linker.id, signPublicKey: linker.signPublicKey },
      ],
    };
  } finally {
    key.fill(0);
  }
}

/** What this device asks NOTE's server to link: its public keys, the commitment to its secret, and its signature over both. */
async function authorizeRequest(
  seed: Uint8Array,
  kind: DeviceKind,
  label: string,
  secret: string,
): Promise<DeviceRequest> {
  const recipient = await createSeedRecipient(seed, kind, label);
  const keys = {
    kind,
    boxPublicKey: recipient.boxPublicKey,
    signPublicKey: recipient.signPublicKey,
  };
  const commitment = await linkCommitment(secret, { ...keys, label });
  const signingKey = await seedSigningKey(seed);
  try {
    return {
      ...keys,
      label,
      commitment,
      proof: sodium.to_base64(
        sodium.crypto_sign_detached(
          deviceAuthorizeMessage({ ...keys, commitment }),
          signingKey,
        ),
        sodium.base64_variants.URLSAFE_NO_PADDING,
      ),
    };
  } finally {
    signingKey.fill(0);
  }
}

/**
 * Polls for the device's tokens until `deadline` on this device's clock,
 * however long the server says its code lasts, and refuses tokens that arrive
 * after it, as they can through a `fetch` that ignores the abort.
 */
async function tokensBy(
  deadline: number,
  elapsed: () => number,
  authorization: DeviceAuthorization,
  client: DeviceClientOptions,
  signal?: AbortSignal,
) {
  const window = abortAt(deadline, elapsed);
  let tokens: Awaited<ReturnType<typeof pollDeviceTokens>>;
  try {
    tokens = await pollDeviceTokens(
      client,
      {
        ...authorization,
        expiresIn: Math.max(0, deadline - elapsed()) / 1000,
      },
      signal ? AbortSignal.any([signal, window]) : window,
    );
  } catch (error) {
    if (
      (window.aborted && !signal?.aborted) ||
      (error instanceof NoteError && error.code === "EXPIRED_TOKEN")
    )
      throw new Error(LINK_EXPIRED);
    throw error;
  }
  if (elapsed() >= deadline) throw new Error(LINK_EXPIRED);
  return tokens;
}

/**
 * Links this device to the account the user approves it from: asks NOTE
 * for a code, shows the user a fresh secret to type in the approving tab,
 * waits for the approval, then accepts only the pin that tab sealed under
 * that secret to this seed. Saves the device's credentials and checkpoint.
 * A user code outside the user-code alphabet is refused with
 * `LINK_UNVERIFIED` before the secret is shown, since it could be a secret
 * the server committed its own keys to.
 * The whole link runs on this device's clock: a code the server says lasts
 * longer than `LINK_WINDOW_MS` is refused before the secret is shown, and no
 * token or handoff is taken once that window (plus up to `PUBLISH_WAIT_MS`
 * for the handoff) has passed, however long a read is held open: each
 * read is aborted at the deadline, and whatever arrives is checked against
 * it again before it is kept.
 */
export async function linkDevice(
  seed: Uint8Array,
  options: LinkOptions,
): Promise<DeviceCheckpoint> {
  const client = clientOf(options);
  const elapsed = stopwatch();
  const secret = createLinkSecret();
  const authorization = await authorizeDevice(
    client,
    await authorizeRequest(
      seed,
      options.kind ?? "device",
      options.label.trim(),
      secret,
    ),
    options.signal,
  );
  if (authorization.expiresIn * 1000 > LINK_WINDOW_MS)
    throw new Error(LINK_EXPIRED);
  // The server picks the user code; one outside the user-code alphabet could be a secret it committed its own keys to, waiting to be typed.
  const code = normalizeUserCode(authorization.userCode);
  if (!code) throw new Error(LINK_UNVERIFIED);
  const userCode = `${code.slice(0, 4)}-${code.slice(4)}`;
  const linkPage = new URL("/link", client.host);
  linkPage.searchParams.set("code", userCode);
  options.onPrompt({
    userCode,
    linkPage: linkPage.href,
    pairingCode: formatPairingCode(secret),
    expiresIn: authorization.expiresIn,
  });
  const credentials = await tokensBy(
    LINK_WINDOW_MS,
    elapsed,
    authorization,
    client,
    options.signal,
  );
  await options.credentials.write(credentials);
  const rpc = deviceVaultRpc(client, credentials.did, options.credentials);
  const deadline =
    Math.min(elapsed(), LINK_WINDOW_MS) +
    Math.min(options.publishTimeoutMs ?? PUBLISH_WAIT_MS, PUBLISH_WAIT_MS);
  const readsEnd = abortAt(deadline, elapsed);
  const signal = options.signal
    ? AbortSignal.any([options.signal, readsEnd])
    : readsEnd;
  try {
    for (;;) {
      if (elapsed() >= deadline) throw new Error(LINK_UNVERIFIED);
      const record = await readRecord(rpc, signal).catch((error) => {
        if (interrupted(error)) return undefined;
        throw error;
      });
      if (record === null) throw new VaultMissingError(false, client.app);
      const checkpoint =
        record &&
        (await handedCheckpoint(record, seed, credentials.did, secret));
      // A read held open past the deadline may carry a handoff it only now could seal.
      if (elapsed() >= deadline) throw new Error(LINK_UNVERIFIED);
      if (checkpoint) {
        await options.checkpoints.write(checkpoint);
        return checkpoint;
      }
      await wait(
        Math.max(
          0,
          Math.min(authorization.interval * 1000, deadline - elapsed()),
        ),
        signal,
      );
    }
  } catch (error) {
    const late = readsEnd.aborted && !options.signal?.aborted;
    // A token without a verified pin opens nothing, but could still overwrite content.
    if (late || (error instanceof Error && error.message === LINK_UNVERIFIED))
      await options.onRemoved?.("unverified");
    if (late) throw new Error(LINK_UNVERIFIED);
    throw error;
  }
}

/**
 * Opens the vault this device was linked to, verified against its saved pin,
 * as a local session that reads from the account's host and saves through NOTE. A newer
 * statement the pin trusts moves the saved checkpoint forward. The local
 * database is IndexedDB, which Node needs installed (e.g. `fake-indexeddb`).
 */
export async function openDeviceVault(
  seed: Uint8Array,
  options: DeviceOptions,
): Promise<DeviceVault> {
  const credentials = await options.credentials.read();
  if (!credentials) throw new Error("This device isn't linked");
  const client = clientOf(options);
  const rpc = deviceVaultRpc(client, credentials.did, options.credentials);
  const own = await createSeedRecipient(seed, "device");
  const runners = (await options.checkpoints.read())?.runners ?? [];
  // The pin moves with newer statements; who may run MDX here stays the passkey that linked it.
  const save = async (value: Checkpoint) => {
    await options.checkpoints.write({
      vault: value.vault,
      epoch: value.epoch,
      pinned: pinnedAccessSchema.parse(value.pinned),
      trust: value.trust === "handed" ? "handed" : "tofu",
      runners,
    });
  };
  let opened: FencedVault | undefined;
  const port: SeedUnlockPort = {
    app: client.app,
    services: { mergeFile: options.mergeFile },
    current: () => ({
      did: credentials.did,
      recipientId: own.id,
      sessionVersion: 0,
    }),
    checkpoint: () => options.checkpoints.read(),
    saveCheckpoint: save,
    readHeader: () => readRecord(rpc),
    forget: async (reason) => {
      await options.onRemoved?.(reason);
    },
    runners,
    storage: await deviceStorage(seed, options),
    runtime(session, key, state) {
      const transport = new VaultTransport(rpc, {
        app: client.app,
        key,
        did: credentials.did,
        ...state,
        onPinned: ({ pinned }) =>
          save({
            vault: state.vault,
            epoch: state.epoch,
            pinned,
            trust: state.trust,
          }),
      });
      const runtime = synchronizedRuntime(session, async () => transport);
      opened = sessionVault(session, runtime, transport);
      return runtime;
    },
  };
  const { stranded } = await unlockVaultWithSeed(port, seed);
  if (!opened) throw new Error("Vault locked");
  const { vault, tracked } = opened;
  if (!stranded) return vault;
  // The earlier epoch's database is opened on demand, so after `stop()` and `deleteDeviceStorage` a read would create it again.
  const download = () => tracked(() => stranded.download());
  const discard = () => tracked(() => stranded.discard());
  return {
    ...vault,
    stranded: { count: stranded.count, download, discard },
  };
}

const baseOf = (
  { revision, digest }: { revision?: string; digest?: string },
  { current }: WriteOptions,
) => (revision && digest ? { revision, digest, current } : undefined);
/** A device vault, and the fence its operations run through: refused once `stop()` began, and awaited by it. */
interface FencedVault {
  vault: DeviceVault;
  tracked<T>(operation: () => Promise<T>): Promise<T>;
}
/** Only these closures leave the client: the session, its keys and the transport stay behind them. */
function sessionVault(
  session: VaultSession,
  runtime: ReturnType<typeof synchronizedRuntime>,
  transport: VaultTransport,
): FencedVault {
  let stopped = false;
  let stopping: Promise<void> | undefined;
  const inFlight = new Set<Promise<unknown>>();
  /** Runs one operation on the session, refused once `stop()` began, and tracked so `stop()` can wait for it. */
  function tracked<T>(operation: () => Promise<T>): Promise<T> {
    if (stopped) return Promise.reject(new Error("Vault locked"));
    const work = operation();
    inFlight.add(work);
    const settle = () => inFlight.delete(work);
    work.then(settle, settle);
    return work;
  }
  /** Operations already running finish first, so a save made before `stop()` lands in the outbox rather than failing half-way. */
  async function shutDown() {
    stopped = true;
    if (inFlight.size) await Promise.allSettled(inFlight);
    transport.stop();
    runtime.lock();
    await runtime.settled();
  }
  const vault: DeviceVault = {
    read: () => tracked(() => runtime.read()),
    saveNote: (note, options = {}) =>
      tracked(async () => {
        if (isInternalWritingPath(note.path))
          throw new Error("This path is reserved for vault preferences.");
        const base = baseOf(note, options);
        if (!(await session.places(note.id, base)))
          throw new NoteChangedError();
        const { kept, ...saved } = await swapped(!!base?.current, () =>
          session.saveNote(note.id, note.path, note.source, undefined, base, {
            repairLinks: options.repairLinks,
          }),
        );
        if (!kept) return { revision: saved.revision, digest: saved.digest };
        const { id, path, revision, digest } = kept;
        return {
          revision,
          digest,
          kept: { id, path, source: note.source, revision, digest },
        };
      }),
    listAttachments: () => tracked(() => session.listAssets()),
    readAttachment: (id) => tracked(() => session.openAsset(id)),
    saveAttachment: (attachment, options = {}) =>
      tracked(async () => {
        const { id, path, bytes, mime } = attachment;
        const base = baseOf(attachment, options);
        if (!(await session.places(id, base))) throw new NoteChangedError();
        return swapped(!!base?.current, () =>
          session.saveAsset(id, path, bytes, base, mime),
        );
      }),
    rename: (id, path, base, options = {}) =>
      tracked(async () => {
        if (isInternalWritingPath(path))
          throw new Error("This path is reserved for vault preferences.");
        return swapped(!!base, () =>
          session.rename(id, path, base, { repairLinks: options.repairLinks }),
        );
      }),
    remove: (id, base) =>
      tracked(async () => {
        await swapped(!!base, () => session.remove(id, undefined, base));
      }),
    compose: (request) => tracked(() => runtime.compose(request)),
    sync: () => runtime.sync(),
    subscribe: (listener) => runtime.subscribe(listener),
    refusalDetail: () => runtime.refusalDetail(),
    unreadable: () => runtime.unreadable(),
    restoredAt: () => runtime.restoredAt(),
    undecided: () => runtime.undecided(),
    keepBoth: () => tracked(() => runtime.keepBoth()),
    subscribeChanges: (listener) => runtime.subscribeChanges(listener),
    subscribeTrustLoss: (listener) => runtime.subscribeTrustLoss(listener),
    stop() {
      stopping ??= shutDown();
      return stopping;
    },
  };
  return { vault, tracked };
}
