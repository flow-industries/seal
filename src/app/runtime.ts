import type { VaultRecipient } from "../crypto/access.ts";
import type { RevisionOrigin } from "../crypto/authorship.ts";
import type { RecoveryFile } from "../crypto/index.ts";
import type { UnsealedEntry } from "../sync/rekey.ts";
import type { VaultFiles } from "../vault/files.ts";
import type {
  ContentSource,
  Provenance,
  RevisionRef,
  SelectedAsset,
  TrustLoss,
} from "../vault/session.ts";
import type { AttachmentInsertion } from "../writing/attachments.ts";
import type { ComposeRequest } from "../writing/composer.ts";
import type { WritingPreferences } from "../writing/preferences.ts";
import { NOTE_APP, type VaultApp } from "./profile.ts";
export interface NoteView {
  id: string;
  path: string;
  source: string;
  kind: "md" | "mdx";
  revision?: string;
  /** Set on versions from `history`: the unique row a restore names. */
  historyId?: string;
  /** The shown revision's digest, which trusting it and saving on it bind to (see `RevisionRef`, `RevisionBase`). */
  digest?: string;
  /** ISO 8601 times from the encrypted item; absent on notes created since the vault was last listed. */
  created?: string;
  modified?: string;
  /** Set on `.mdx` notes: whether this revision may run by itself, and who signed it. */
  origin?: RevisionOrigin;
}

/** Where a save kept its change instead of its note, which another writer changed or removed meanwhile (`ConflictCopy`). */
export interface KeptBeside {
  copy: NoteView;
  removed?: "trashed" | "deleted";
  /** The copy sync made of this device's unsynced edit to the note. */
  earlier?: { id: string; path: string };
}
/** A note matching a search, with the line of the task it matched when the query names tasks. */
export interface NoteSearchResult {
  id: string;
  line?: number;
}
/** Asked, with their paths, before imported code would be signed to run by itself. */
export type Endorse = (code: readonly string[]) => Promise<boolean>;
export interface NoteRuntime {
  read(): Promise<{ notes: NoteView[]; folders: string[] }>;
  list(): Promise<NoteView[]>;
  preferences(): Promise<WritingPreferences>;
  savePreferences(value: WritingPreferences): Promise<void>;
  assets(note: NoteView): Promise<SelectedAsset[]>;
  addAttachments(
    note: Pick<NoteView, "id" | "path">,
    files: File[],
  ): Promise<AttachmentInsertion[]>;
  folders(): Promise<string[]>;
  createFolder(path: string): Promise<void>;
  trash(): Promise<NoteView[]>;
  /**
   * Puts a trashed note back under a new id, which it resolves with: at the
   * top of the notepad, or with `inPlace` in its old folder when that still
   * has room. `endorsed`: the `holdsCode` digest of the row to sign as the
   * person's own rather than drop another admin's signature.
   */
  restore(id: string, endorsed?: string, inPlace?: boolean): Promise<string>;
  permanentRemove(id: string): Promise<void>;
  /**
   * `provenance` marks content the person didn't type in the editor (see
   * `Provenance`). Resolves with the conflict copy that holds `note.source`
   * when another writer changed the note's text after `note.revision`; the
   * note itself keeps their change (`ConflictCopy`).
   */
  save(
    note: NoteView,
    provenance?: Provenance,
  ): Promise<KeptBeside | undefined>;
  /**
   * Who wrote code that saving `note` from `sources` would sign and so let
   * run by itself; ask the person first. Null when it would promote nothing.
   */
  writerToEndorse(
    note: Pick<NoteView, "path"> & { id?: string },
    sources?: readonly ContentSource[],
  ): Promise<string | null>;
  /** Whether `trust` can record anything here: only a session that signs what it writes can. */
  canTrust(): boolean;
  /** Signs exactly these revisions as the person's own after they chose to trust them; refuses any that changed. */
  trust(revisions: readonly RevisionRef[]): Promise<void>;
  compose(
    request: ComposeRequest,
    endorsed?: boolean,
  ): Promise<{ selectedId: string }>;
  /** `endorsed`: as for `restore`. */
  remove(id: string, endorsed?: string): Promise<void>;
  /** The digest of this item's row when rewriting it here would drop the signature of an admin this browser can't confirm, so a direct action asks first; null otherwise. */
  holdsCode(id: string): Promise<string | null>;
  import(files: File[], endorse?: Endorse): Promise<NoteView[]>;
  export(mode?: "exact" | "obsidian"): Promise<Blob>;
  /** The note's exact source file, or a ZIP of it with the attachments it links and the notes it embeds. */
  exportNote(note: Pick<NoteView, "id" | "source">): Promise<File>;
  history(id: string): Promise<NoteView[]>;
  /** Restores the history row `historyId` itself, vouched for by that row alone; `endorsed` signs it regardless. Resolves with the note as restored. */
  restoreVersion(
    id: string,
    historyId: string,
    endorsed?: boolean,
  ): Promise<NoteView>;
  search(query: string): Promise<NoteSearchResult[]>;
  subscribeChanges(listener: () => void): () => void;
  /** Writes that left another admin's code unsigned, or its links stale (see `TrustLoss`). */
  subscribeTrustLoss?(listener: (loss: TrustLoss) => void): () => void;
  subscribe?(listener: SyncListener): () => void;
  sync?(): Promise<SyncReport>;
  /**
   * Reads now, and saves only if a save is due, as the runtime does by itself
   * every `SYNC_INTERVAL_MS`: for an app that hears the vault changed, where
   * `sync()` would have two writers answer each other's saves without end.
   * While a refusal's or a busy answer's wait runs it does nothing. During a
   * sync, one more follows it, however many calls ask.
   */
  syncWhenDue?(): void;
  /** The host's own words for the refusal the last save met, when it gave any. */
  refusalDetail?(): string | undefined;
  /** Who can open the vault, as this runtime last verified it; absent on a runtime that never syncs. */
  access?(): VaultAccessView;
  /** Entries the last sync couldn't read; they stay out of this device until a re-key drops them. */
  unreadable?(): number;
  /**
   * When this device last put its newer items back after the account's host
   * returned an older copy (`RESTORED_NEWER`), in ms since the epoch. It stays
   * until the notepad closes or it happens again; the status is `SYNCED`.
   */
  restoredAt?(): number | undefined;
  /** The items behind `SYNC_UNDECIDED`, as of the last sync. */
  undecided?(): string[];
  /**
   * The person's answer to `SYNC_UNDECIDED`: the host's version of each of
   * those items, exactly as last read, becomes a copy beside this device's,
   * and both are saved. An item deleted on the host keeps this device's
   * version as a recovered draft instead.
   */
  keepBoth?(): Promise<SyncReport>;
  /** The vault as opaque files, for an app that stores no notes; absent on a runtime over no session. */
  files?: VaultFiles;
  lock(): void;
}
/** What one sync achieved. */
export interface SyncReport {
  /**
   * The sync read the vault from the PDS and applied it, so what this
   * device reads now reflects the vault. False when the host couldn't be
   * reached or refused the read, or the vault stopped: plan nothing against
   * a vault no sync has read.
   */
  read: boolean;
  /**
   * Items the vault holds that this device can't read, such as a newer
   * client's. They are missing from what it reads, but they weren't deleted.
   */
  unreadable: number;
}
export interface VaultAccessView {
  did: string;
  vault: string;
  /** The recipient id this runtime unlocked as. */
  self: string;
  /** False while this browser's pin was trusted on first use: it reads and writes, but can't sign access changes. */
  canChange: boolean;
  recipients: VaultRecipient[];
}

export const SYNC_LOCKED = "Your notepad changed. Unlock again.";
export const SYNCED = "Synced";
export const SYNC_PENDING = "Saved locally · Sync pending";
export const SYNC_BLOCKED = "Saved locally · Sync blocked";
export const SYNC_QUOTA_REACHED = "Saved locally · Your account’s host is full";
export const SYNC_RATE_LIMITED =
  "Saved locally · Your account’s host is limiting uploads";
export const SYNC_TOO_LARGE = "Saved locally · Notepad too large to sync";
/** The host refuses files of the one size a notepad is stored in, so nothing the person deletes helps. */
export const SYNC_HOST_SIZE =
  "Saved locally · Your account’s host refuses files this large";
/** NOTE may no longer save for this account. Edits stay here until the person signs in again. */
export const SYNC_RECONNECT_REQUIRED = "Saved locally · Reconnect to sync";
/** No complete answer came back, or the server stopped receiving the request; the cause may be on either side. Sync keeps its normal cadence. */
export const SYNC_CONNECTION_FAILED = "Saved locally · Connection failed";
/** What to say while `restoredAt` is set. Other devices put back what only they hold. */
export const RESTORED_NEWER =
  "Your account’s server returned an older copy. This device restored the newer one.";
/** The host took this device's newer items and then returned the same older copy again. Saves stop until it returns another, or the notepad opens again. */
export const SYNC_OLDER_COPY =
  "Saved locally · Your account’s server keeps returning an older copy";
/**
 * The host holds a version of some items (`undecided`) that is either older
 * than this device's or another device's edit of an older one. Those items
 * wait, with their edits, until the host moves on or `keepBoth`; everything
 * else syncs.
 */
export const SYNC_UNDECIDED =
  "Saved locally · Can’t tell which version of some notes is newer";
/** NOTE has too many uploads in flight for this account; each such answer gets one retry after its short wait. */
export const SYNC_BUSY = "Saved locally · Syncing again in a moment";
/**
 * Why a request didn't go through, after a `transientFailure`. "Connection"
 * covers both a lost answer and an upload NOTE stopped receiving, and the
 * cause may be on either side, so neither line blames the person's network.
 */
export const transientCauses = ({ name }: VaultApp) => ({
  connection: "The connection failed.",
  busy: `${name} is busy with other uploads from your account.`,
});
export const TRANSIENT_CAUSES = transientCauses(NOTE_APP);
/** What an unlock or a link says after a `transientFailure`. */
export function transientFailures(app: VaultApp) {
  const { connection, busy } = transientCauses(app);
  return {
    connection: `${connection} Try again in a moment.`,
    busy: `${busy} Try again in a moment.`,
  };
}
export const TRANSIENT_FAILURES = transientFailures(NOTE_APP);

/** A refusal that sync waits out before trying on its own again. */
export type SyncRefusal =
  | typeof SYNC_QUOTA_REACHED
  | typeof SYNC_RATE_LIMITED
  | typeof SYNC_TOO_LARGE
  | typeof SYNC_HOST_SIZE;
const NEXT_SYNC = " · Next sync ";
export type SyncBackoffStatus = `${SyncRefusal}${typeof NEXT_SYNC}${string}`;

/** Names the local minute by which the next automatic sync has started. */
export function syncBackoffStatus(
  refusal: SyncRefusal,
  retryAt: number,
): SyncBackoffStatus {
  const minute = Math.ceil(retryAt / 60_000) * 60_000;
  const time = new Date(minute).toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
  });
  return `${refusal}${NEXT_SYNC}${time}`;
}

export function parseSyncBackoff(
  status: string,
): { refusal: SyncRefusal; time: string } | undefined {
  for (const refusal of [
    SYNC_QUOTA_REACHED,
    SYNC_RATE_LIMITED,
    SYNC_TOO_LARGE,
    SYNC_HOST_SIZE,
  ] as const)
    if (status.startsWith(`${refusal}${NEXT_SYNC}`))
      return { refusal, time: status.slice(refusal.length + NEXT_SYNC.length) };
  return undefined;
}

/**
 * On `SYNC_LOCKED`, sync has already stopped and the vault stays open only
 * until a returned promise settles, so queued edits can still be saved, and
 * never longer than `LOCK_FLUSH_TIMEOUT_MS`.
 */
export type SyncListener = (status: SyncStatus) => void | Promise<void>;
/** Bounds how long the key outlives revoked access while queued edits save locally. */
export const LOCK_FLUSH_TIMEOUT_MS = 10_000;

/** Waits until `work` settles or `limit` ms pass, whichever comes first; never rejects. */
export async function waitAtMost(work: Promise<unknown>, limit: number) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      work.catch(() => {}),
      new Promise((resolve) => {
        timer = setTimeout(resolve, limit);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
export type SyncStatus =
  | typeof SYNC_LOCKED
  | typeof SYNCED
  | typeof SYNC_PENDING
  | typeof SYNC_BLOCKED
  | typeof SYNC_CONNECTION_FAILED
  | typeof SYNC_BUSY
  | typeof SYNC_OLDER_COPY
  | typeof SYNC_UNDECIDED
  | SyncBackoffStatus
  | typeof SYNC_RECONNECT_REQUIRED;

/** An unlock failure whose message is written for the person unlocking. */
export class UnlockError extends Error {}
/**
 * This holder's slot is gone from a vault it had pinned (`slot`), or NOTE
 * refused its device token (`token`). A missing slot can't be told apart from
 * a header someone rewrote, so that copy doesn't claim a removal happened.
 */
export class AccessRemovedError extends UnlockError {
  readonly reason: "slot" | "token";
  constructor(reason: "slot" | "token" = "slot") {
    super(
      reason === "token"
        ? "This device was unlinked from your notepad. Link it again to keep using it."
        : "This passkey or device isn’t in your notepad’s access any more. If you didn’t remove it, open your notepad on another device and check Access.",
    );
    this.reason = reason;
  }
}
/** The account holds no notepad: `held` when this device had one from it before. */
export class VaultMissingError extends UnlockError {
  readonly held: boolean;
  constructor(held: boolean, app: VaultApp = NOTE_APP) {
    super(
      held
        ? "Your account no longer holds your notepad. If you didn’t delete it, keep this device’s copy: it may be the only one left."
        : `Your account has no notepad yet. Set one up in ${app.name} first.`,
    );
    this.held = held;
  }
}
/**
 * The notepad at `cid` has no slot for this passkey, and this browser's pin
 * doesn't name it as an admin. The person may replace exactly that record
 * with a new notepad (`UnlockOptions.startOver`).
 */
export class NotListedError extends UnlockError {
  readonly cid: string;
  constructor(cid: string) {
    super(
      "This passkey can’t open your notepad. Use the passkey you set it up with, or your recovery file. If you have neither, you can start a new notepad.",
    );
    this.cid = cid;
  }
}
/**
 * The record at `cid` is in a format from before NOTE's encryption was made
 * safe against quantum computers, and nothing opens it any more. The person
 * may replace exactly that record (`UnlockOptions.startOver`).
 */
export class VaultOutdatedError extends UnlockError {
  readonly cid: string;
  constructor(cid: string, { name }: VaultApp = NOTE_APP) {
    super(
      `Your notepad was saved with an older kind of encryption that ${name} can’t open any more. Start a new notepad in ${name} to continue.`,
    );
    this.cid = cid;
  }
}
/** The account holds a record in a format from before the vault this device pinned, so its host went back. */
export class VaultRolledBackError extends UnlockError {
  constructor({ name }: VaultApp = NOTE_APP) {
    super(
      `Your account returned a copy of your notepad from long before the one this device opened, so ${name} stopped. Keep this device’s copy: it may be the only one left.`,
    );
  }
}
/**
 * A device pinned before the recovery recipient that just signed a change
 * existed can't verify it: its pin has no path to that admin. Linking again
 * hands it the current pin.
 */
export class RelinkRequiredError extends UnlockError {
  constructor() {
    super(
      "This device can’t confirm the latest change to who can open your notepad. Link it again to keep using it.",
    );
  }
}
/**
 * A recovery on a browser with no trusted pin waits for the person to accept
 * that it drops everyone but this passkey and the file: this browser can't
 * tell a planted access list, or a lookalike recipient, from a real one, so it
 * gives the notepad a new key and carries nobody over.
 */
export class RecoveryConfirmationError extends UnlockError {
  constructor() {
    super("Confirm recovery with a new key.");
  }
}
/**
 * Shown when a pin refuses the root. A start-over with a recovery file under
 * another passkey looks exactly like a planted change, so this says both, and
 * what each means. A browser opens the new root again once it has no pin.
 */
export const untrustedChange = ({ name }: VaultApp) =>
  `${name} detected an untrusted change to who can open your notepad and stopped to protect it. If you started over with a recovery file on another device, that change is yours: clearing this site’s data in your browser lets this browser open it, and discards any edits it hasn’t synced. If you didn’t, leave this browser as it is and open your notepad on a device you trust.`;
export const UNTRUSTED_CHANGE = untrustedChange(NOTE_APP);
/**
 * Entries that couldn't be re-sealed; dropping them lets the removal finish.
 * `revoked` says the removed devices' tokens were already revoked on an
 * earlier attempt, though the key wasn't rotated.
 */
export class RekeyBlockedError extends UnlockError {
  readonly failed: UnsealedEntry[];
  constructor(
    failed: UnsealedEntry[],
    revoked = false,
    reset = false,
    { name }: VaultApp = NOTE_APP,
  ) {
    const items = failed.length === 1 ? "one item" : `${failed.length} items`;
    let message: string;
    if (reset)
      message = revoked
        ? `${name} couldn’t re-encrypt ${items}, so the reset didn’t finish, though linked devices were already signed out. Remove the items to finish.`
        : `${name} couldn’t re-encrypt ${items}, so nothing was reset. Remove them to finish.`;
    else
      message = revoked
        ? `${name} couldn’t re-encrypt ${items}, so the removal didn’t finish. Whoever you removed can still read new notes until it does. Remove the items to finish.`
        : `${name} couldn’t re-encrypt ${items}, so nobody was removed. They may have been written by the device you’re removing. Remove them to finish.`;
    super(message);
    this.failed = failed;
  }
}
/** A reset that didn't publish: everyone listed before still opens the vault's current key. */
export const RESET_INCOMPLETE =
  "Resetting who can open your notepad didn’t finish. Until you try again, everyone listed before can still open it.";
/** A removal that didn't publish: the removed holders still open the vault's current key. */
export class AccessChangeIncompleteError extends UnlockError {
  constructor(names: string, plural: boolean) {
    super(
      `Removing ${names} didn’t finish. ${plural ? "They" : "It"} can still read new notes until you try again.`,
    );
  }
}

export type VaultPresence = "present" | "absent";
/** What the locked screen may offer: one path per known state, none while checking. */
export type VaultState = VaultPresence | "checking" | "unavailable";

export interface UnlockResult {
  runtime: NoteRuntime;
  status: typeof SYNC_PENDING | typeof SYNCED;
  /**
   * Present when the notepad opened before the host confirmed its header. It
   * rejects with the reason once that check fails and the runtime is locked.
   */
  verified?: Promise<void>;
  /** Edits left in an earlier epoch's local database, sealed under a key this session doesn't hold. */
  stranded?: StrandedEdits;
}
/** Reported on every open until `discard`, however the opens before it ended. */
export interface StrandedEdits {
  /** Null when the earlier database couldn't be read, so there may be some. */
  count: number | null;
  /** The encrypted edits as JSON, to keep until they can be opened again. */
  download(): Promise<Blob>;
  /** Deletes them for good. Call it only once the person kept them, or gave them up. */
  discard(): Promise<void>;
}

/** An admin's change to who can open a vault. */
export interface AccessChange {
  /** Recipient ids to remove. Any removal re-keys the whole vault under a new epoch. With `reset`, everyone listed but this passkey, exactly as the person saw them. */
  revoke: string[];
  /**
   * The person, on a browser that can't change access, chose to give the
   * notepad a new key only this passkey opens (`changeVaultAccess`). Only
   * the Access panel's confirmation sets it.
   */
  reset?: true;
  /** A recovery file the person already saved, whose recipient this change lists. */
  recovery?: RecoveryFile;
  /** `digest`s of entries a re-key couldn't re-seal (`RekeyBlockedError`) that the person chose to delete. */
  drop?: string[];
}
/**
 * At most one of `setup`, `recovery` and `startOver`. A new notepad always
 * takes the recovery file the person already saved and gave back, read from
 * their copy: it lists the file's key beside the passkey's in its first
 * statement, so no notepad ever has a passkey as its only way in.
 */
export interface UnlockOptions {
  setup?: RecoveryFile;
  recovery?: RecoveryFile;
  /** With `recovery`: open with the file alone, for this session, on a device whose passkeys can't open a notepad. Access stays as it is. */
  sessionOnly?: boolean;
  /** The person accepted recovering with a new key (`RecoveryConfirmationError`). */
  confirmRecovery?: boolean;
  /**
   * The person confirmed deleting the notepad at `cid`, which they can't open,
   * for a new one this passkey and `recovery` open. Only the locked screen's
   * typed confirmation sets it.
   */
  startOver?: { cid: string; recovery: RecoveryFile };
  change?: AccessChange;
}
export type UnlockVault = (options?: UnlockOptions) => Promise<UnlockResult>;

/** This passkey opens the record, or this browser's pin names it an admin: Access, not a start-over, changes that notepad. */
export const START_OVER_LISTED =
  "This passkey can open your notepad, so nothing was deleted. Unlock to open it.";
/** The put went out but never came back confirmed, so the old notepad may already be replaced. */
export const START_OVER_UNCONFIRMED =
  "Couldn’t confirm your new notepad. Linked devices were signed out; link them again once your notepad opens. Unlock again before trying anything else.";
/** A start-over failed once its write went out and the host didn't refuse it, so the old notepad may already be replaced, whatever stopped it. */
export class ResetUnconfirmedError extends UnlockError {}
