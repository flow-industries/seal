import {
  ACCESS_FORMAT,
  type AccessContext,
  type AccessMetadata,
  type AccessSigner,
  acceptAccess,
  createAccess,
  createSeedRecipient,
  isPinnedAdmin,
  listsRecipient,
  nextSequence,
  openWithSeed,
  type PinnedAccess,
  passkeyAdmin,
  pinnedRecipients,
  type RecipientRef,
  type StatementKind,
  seedRecipientId,
  seedSigner,
  seedSigningKey,
  UNTRUSTED_ACCESS,
  type VaultAccess,
  type VaultRecipient,
} from "../crypto/access.ts";
import type {
  EntryRunner,
  EntrySigner,
  RunPolicy,
} from "../crypto/authorship.ts";
import {
  createVaultKey,
  type RecoveryFile,
  recoverySeed,
} from "../crypto/index.ts";
import { matchesLinkCommitment, sealLinkHandoff } from "../crypto/link.ts";
import {
  ACCESS_SLOTS,
  NO_ACCESS_SLOT,
  prfInput,
  unwrapAccessKey,
} from "../crypto/slots.ts";
import { NoteError } from "../note/types.ts";
import { rekeySnapshot } from "../sync/rekey.ts";
import { type SnapshotEntry, snapshotRemote } from "../sync/vault-snapshot.ts";
import {
  readVerifiedVaultRoot,
  type VaultRecord,
  vaultSchemas,
} from "../sync/vault-transport.ts";
import { createSession, type SessionServices } from "../vault/session.ts";
import {
  databaseName,
  deleteVaultDatabase,
  retireEarlierEpochs,
  strandedEdits,
  type VaultStorage,
} from "../vault/storage.ts";
import { localRuntime } from "./local-runtime.ts";
import { NOTE_APP, type VaultApp } from "./profile.ts";
import { passkeyLabel, recoveryLabel } from "./recipients.ts";
import {
  AccessRemovedError,
  type NoteRuntime,
  NotListedError,
  RecoveryConfirmationError,
  RelinkRequiredError,
  ResetUnconfirmedError,
  START_OVER_LISTED,
  START_OVER_UNCONFIRMED,
  SYNC_PENDING,
  UnlockError,
  type UnlockOptions,
  type UnlockResult,
  VaultMissingError,
  VaultOutdatedError,
  VaultRolledBackError,
} from "./runtime.ts";

/**
 * The highest root sequence an unpinned recovery continues from. That
 * sequence is unverified, so a hostile one near `MAX_SAFE_INTEGER` must not
 * push the recovery statement past the schema; honest vaults never get near.
 */
export const UNPINNED_SEQUENCE_CAP = 2 ** 32;
/**
 * The root is another vault than the one this browser last held, and this
 * passkey didn't sign it: it may be planted, so the copy never advises
 * clearing the pin that refused it.
 */
export const VAULT_REPLACED = "Vault replaced since this device last held it";
/** The root is another vault than the one this browser last held, and this very passkey signed it (`signedBy`): its own start-over. */
export const VAULT_STARTED_OVER =
  "Vault started over by this passkey since this device last held it";
/** A recovery file with no slot in the vault: it was removed from Access, or the vault was started over. */
export const RECOVERY_SUPERSEDED = "Recovery file superseded";
/** Whose vault a passkey opens. The passkey itself is known only once it answers: any of the account's may. */
export interface VaultIdentity {
  did: string;
  sessionVersion: number;
}
/** A device, agent or recovery holder, known by its recipient id rather than a credential. */
export interface SeedIdentity extends VaultIdentity {
  recipientId: string;
}
export type VaultHeader = VaultRecord;
/**
 * How this browser came to trust its pin. A pin accepted from an earlier pin
 * keeps that pin's provenance, so one rooted in first use stays `tofu`.
 * - `created`: this browser made the vault or the epoch, a re-keying recovery
 *   included, or found the root signed by the very passkey unlocking it
 *   (`selfSigned`);
 * - `handed`: an admin handed it over (`linkedCheckpoint`);
 * - `tofu`: trusted on first use.
 * Only a created or handed pin may sign a change to access.
 */
export type PinTrust = "created" | "handed" | "tofu";
/** The last vault a device accepted. */
export interface Checkpoint {
  vault: string;
  epoch: number;
  pinned: PinnedAccess;
  trust: PinTrust;
}
/** The passkey that answered, and the admin derived from its own PRF, never read from a root or cache. */
export interface UnlockingPasskey {
  credentialId: string;
  recipient: VaultRecipient;
}
export interface VerifiedVault extends Checkpoint {
  access: VaultAccess;
  ownRecipient: RecipientRef;
  /** Absent for a seed session. */
  unlockedBy?: UnlockingPasskey;
}
export const savedCheckpoint = ({
  vault,
  epoch,
  pinned,
  trust,
}: VerifiedVault): Checkpoint => ({ vault, epoch, pinned, trust });
export type CheckpointPolicy =
  | Checkpoint
  | { resetCandidates: { vault: string; epoch: number }[] };
function matchesCheckpoint(
  value: { vault: string; epoch: number },
  checkpoint: CheckpointPolicy,
) {
  const candidates =
    "resetCandidates" in checkpoint ? checkpoint.resetCandidates : [checkpoint];
  return candidates.some(
    (candidate) =>
      value.vault === candidate.vault && value.epoch >= candidate.epoch,
  );
}
export const lastCheckpoint = (checkpoint: CheckpointPolicy | null) =>
  checkpoint && !("resetCandidates" in checkpoint) ? checkpoint : null;
interface VaultPort<Identity> {
  /**
   * Whose vault this port opens; NOTE's unless set. It decides the record
   * type, recovery file, local databases and wording of the whole unlock. The
   * port's own transports, reader and server client take it separately.
   */
  app?: VaultApp;
  current(): Identity | null;
  dispose?(): void;
  /**
   * Drops what this device cached about a vault it can no longer open:
   * `removed` when its slot is gone, `revoked` when NOTE also refused its
   * device credential. Neither may touch the checkpoint, which stays the trust
   * anchor if the device is added again.
   */
  forget?(reason: "removed" | "revoked"): Promise<void>;
  /** The preview planner and search index the app lends each session it opens. */
  services?: SessionServices;
  /** Where this holder's local database lives (`SessionOptions.storage`). */
  storage?: Omit<VaultStorage, "app">;
  runtime?(
    session: ReturnType<typeof createSession>,
    key: Uint8Array,
    state: VerifiedVault,
  ): NoteRuntime;
  checkpoint(): Promise<CheckpointPolicy | null>;
  saveCheckpoint(value: Checkpoint): Promise<void>;
  readHeader(): Promise<{ header: VaultHeader; cid: string } | null>;
}
export interface UnlockPort extends VaultPort<VaultIdentity> {
  /** The header is this device's cached copy, not one just read from the account's host. */
  cached?: true;
  /**
   * `root`: only access changes, under the same key, so only the record is
   * rewritten and no chunk moves. `mayHaveLanded` runs once the record put
   * has settled without an answer that proves nothing landed: it succeeded,
   * no answer came back, or the answer may have come after the write. A put
   * that never started, or one refused before it reached the record, leaves
   * it unrun.
   */
  publish(
    key: Uint8Array,
    state: VerifiedVault,
    expectedCid: string | null,
    scope?: "root",
    mayHaveLanded?: () => void,
  ): Promise<void>;
  /** Asks for any passkey of this vault's and evaluates `input` with it. The caller wipes `prf`. */
  evaluatePrf(input: Uint8Array): Promise<{
    credentialId: string;
    prf: Uint8Array;
  }>;
  /**
   * Reads the record verified at `expectedCid` with `from`, re-encrypts its
   * entries and writes them under `to` in one CAS put, returning what it
   * wrote. A record that moved since raises a sync conflict and writes nothing.
   */
  rekey?(
    from: { key: Uint8Array; state: VerifiedVault },
    to: { key: Uint8Array; state: VerifiedVault },
    expectedCid: string,
    reencrypt: (entries: SnapshotEntry[]) => Promise<SnapshotEntry[]>,
  ): Promise<SnapshotEntry[]>;
  /** Revokes NOTE's device tokens for these recipients, or for every linked device but those listed in `except`, so none can write once access changes. */
  revokeDevices?(
    recipientIds: readonly string[] | { except: readonly string[] },
  ): Promise<void>;
  /** Replacing the notepad at `cid`, which this passkey can't open, with a new one (`prepareStartOver`). `replaces` is `"outdated"` for one in a format nobody can open (`VaultOutdatedError`). */
  prepareStartOver?(cid: string): Promise<{
    replaces: VaultHeader | "outdated";
    publish(key: Uint8Array, state: VerifiedVault): Promise<void>;
  }>;
}
/**
 * Opens a vault with a holder's seed instead of a PRF; it has no way to change
 * access. `checkpoint()` must return the pin its enrolling admin handed over
 * (`linkedCheckpoint`): a seed holder never trusts on first use.
 */
export type SeedUnlockPort = VaultPort<SeedIdentity> & {
  /** The admins whose MDX this seed's sessions run by itself: for a linked device, the passkey its handoff named. Absent, they run none. */
  runners?: readonly EntryRunner[];
};
/**
 * What an enrolling admin hands a newly linked seed holder, after publishing
 * the change that lists it. A pin is only as trusted as the browser handing
 * it over, so a first-use pin hands over a first-use pin.
 */
export function linkedCheckpoint(
  state: VerifiedVault,
): Checkpoint & { trust: "handed" | "tofu" } {
  return {
    ...savedCheckpoint(state),
    trust: state.trust === "tofu" ? "tofu" : "handed",
  };
}
export const FIRST_USE_PIN = "Vault access trusted on first use";
export const UNTRUSTED_PIN = "Vault pin trusted on first use";
export const ACCESS_ADMIN_REQUIRED = "Vault access admin required";
export const ALREADY_LISTED = "Vault recipient already listed";
/** The pin, when this browser created it or was handed it, directly or through the pins it accepted since. */
export function trustedPin(
  checkpoint: CheckpointPolicy | null,
): PinnedAccess | null {
  const last = lastCheckpoint(checkpoint);
  return last && last.trust !== "tofu" ? last.pinned : null;
}
/**
 * Which of `assertTrustedPin`'s refusals this checkpoint will meet, so a page
 * can say so before the person types anything; null when it meets neither.
 */
export function approvalRefusal(
  checkpoint: CheckpointPolicy | null,
): typeof FIRST_USE_PIN | typeof UNTRUSTED_PIN | null {
  if (!lastCheckpoint(checkpoint)) return FIRST_USE_PIN;
  return trustedPin(checkpoint) ? null : UNTRUSTED_PIN;
}
/**
 * The precondition for signing any change to access: a pin this browser held
 * before the change began and didn't take on first use. A first-use pin may
 * be a planted root's, and signing from it would carry the planter into every
 * pinned device.
 */
export function assertTrustedPin(
  checkpoint: CheckpointPolicy | null,
): PinnedAccess {
  const pin = trustedPin(checkpoint);
  if (!pin) throw new Error(approvalRefusal(checkpoint) ?? UNTRUSTED_PIN);
  return pin;
}
export function identityGuard<Identity extends VaultIdentity>(
  port: Pick<VaultPort<Identity>, "current">,
  identity: Identity,
) {
  return () => {
    const next = port.current();
    if (
      next?.did !== identity.did ||
      next.sessionVersion !== identity.sessionVersion
    )
      throw new Error("Account changed");
  };
}
/** The signed-in account and the guard that every step after an await runs. */
export function signedInIdentity<Identity extends VaultIdentity>(
  port: Pick<VaultPort<Identity>, "current">,
) {
  const current = port.current();
  if (!current) throw new Error("Sign-in required");
  const identity = { ...current };
  return { ...identity, guard: identityGuard(port, identity) };
}
/** Evaluates a passkey's PRF once and derives its admin from it; the caller wipes `prf` and `admin.privateKey`. */
export async function answeringPasskey(
  port: Pick<UnlockPort, "evaluatePrf">,
  did: string,
  guard: () => void,
): Promise<{ credentialId: string; prf: Uint8Array; admin: AccessSigner }> {
  const input = await prfInput();
  let prf: Uint8Array | undefined;
  try {
    const answer = await port.evaluatePrf(input);
    prf = answer.prf;
    guard();
    if (prf.length !== 32) throw new Error("Actual successful PRF required");
    const { credentialId } = answer;
    const admin = await passkeyAdmin(prf, credentialId, did);
    return { credentialId, prf, admin };
  } catch (error) {
    prf?.fill(0);
    throw error;
  } finally {
    input.fill(0);
  }
}
/**
 * Authenticates the root against the header, then accepts its access
 * statement against the device's pin. An epoch above the checkpoint is a
 * re-key.
 */
export async function verifyHeader(
  key: Uint8Array,
  did: string,
  header: VaultHeader,
  ownRecipient: RecipientRef,
  checkpoint: CheckpointPolicy | null,
  unlocker?: VaultRecipient,
): Promise<VerifiedVault> {
  const { manifest, metadata } = await readVerifiedVaultRoot(key, did, header);
  const context = { did, vault: manifest.vault, epoch: manifest.epoch };
  const last = lastCheckpoint(checkpoint);
  if (checkpoint && !matchesCheckpoint(manifest, checkpoint)) {
    if (!last || last.vault === manifest.vault)
      throw new Error("Vault rollback or key loss detected");
    // Clearing the pin is advised only for a vault this passkey provably made; anything else may be planted.
    throw new Error(
      unlocker && (await signedBy(metadata, context, unlocker))
        ? VAULT_STARTED_OVER
        : VAULT_REPLACED,
    );
  }
  const pinned = await acceptAccess(metadata, context, last?.pinned ?? null);
  if (!listsRecipient(metadata, ownRecipient))
    throw new Error("This credential isn't listed in the vault");
  return {
    vault: manifest.vault,
    epoch: manifest.epoch,
    access: {
      header: { accessSalt: header.accessSalt, access: header.access },
      metadata,
    },
    pinned,
    ownRecipient,
    trust: last?.trust ?? "tofu",
  };
}
export const refOf = (recipient: VaultRecipient): RecipientRef => ({
  id: recipient.id,
  boxPublicKey: recipient.boxPublicKey,
});
export const signerOf = (
  recipient: VaultRecipient,
  privateKey: Uint8Array,
): EntrySigner => ({
  recipientId: recipient.id,
  signPublicKey: recipient.signPublicKey,
  privateKey,
});
export async function signedState(
  key: Uint8Array,
  context: AccessContext,
  statement: {
    kind: StatementKind;
    sequence: number;
    recipients: readonly VaultRecipient[];
    signer: AccessSigner;
  },
  trust: PinTrust,
): Promise<VerifiedVault> {
  if (statement.recipients.length > ACCESS_SLOTS)
    throw new Error("Vault credential limit reached");
  const access = await createAccess(key, context, statement);
  return {
    vault: context.vault,
    epoch: context.epoch,
    access,
    pinned: await acceptAccess(access.metadata, context, null),
    ownRecipient: refOf(statement.signer.recipient),
    trust,
  };
}
/** This holder's entry in a verified root. */
export const listedSelf = (metadata: AccessMetadata, signer: VaultRecipient) =>
  metadata.recipients.find(
    (recipient) =>
      recipient.id === signer.id &&
      recipient.boxPublicKey === signer.boxPublicKey,
  );
const labelledPasskey = (recipient: VaultRecipient, label?: string) => ({
  ...recipient,
  label: label ?? passkeyLabel(recipient.id),
});
/** Whether `file` was made for this account in this app: one from another app would give two vaults the same id and recovery key. */
const recovers = (file: RecoveryFile, did: string, app: VaultApp) =>
  file.did === did && file.format === app.recoveryFormat;
/** The admin a saved recovery file stands for, in the vault it was made for and no other. */
export async function recoveryRecipient(
  file: RecoveryFile,
  did: string,
  vault: string,
  app: VaultApp = NOTE_APP,
): Promise<VaultRecipient> {
  if (!recovers(file, did, app) || file.vault !== vault)
    throw new Error("Recovery belongs to another vault");
  const seed = await recoverySeed(file);
  try {
    const recipient = await createSeedRecipient(seed, "recovery");
    return { ...recipient, label: recoveryLabel(recipient.id) };
  } finally {
    seed.fill(0);
  }
}
/**
 * A new vault under a new key, for a recovery file the person already saved
 * and gave back. Its first statement lists that file beside the passkey, so
 * no vault ever exists with one way in.
 */
async function createdState(
  key: Uint8Array,
  did: string,
  file: RecoveryFile,
  admin: AccessSigner,
  app?: VaultApp,
): Promise<VerifiedVault> {
  return signedState(
    key,
    { did, vault: file.vault, epoch: 1 },
    {
      kind: "create",
      sequence: 1,
      recipients: [
        labelledPasskey(admin.recipient),
        await recoveryRecipient(file, did, file.vault, app),
      ],
      signer: admin,
    },
    "created",
  );
}
/**
 * Re-keys a recovered vault: a new key at the next epoch under `statement`.
 * Whoever changed the root may hold the old key, so, as a rotation does, the
 * entries are re-sealed first, then every linked device the new statement
 * doesn't list loses its NOTE token, then one CAS put publishes it.
 * Entries come across unsigned, so MDX needs trust once, and entries that won't
 * re-seal are dropped: no reader would accept them either. This browser made
 * the new epoch, so its pin is `created`.
 */
async function rekeyRecovered(
  port: UnlockPort,
  context: AccessContext,
  from: { key: Uint8Array; state: VerifiedVault },
  expectedCid: string,
  statement: Parameters<typeof signedState>[2],
  guard: () => void,
): Promise<{
  key: Uint8Array;
  state: VerifiedVault;
  entries: SnapshotEntry[];
}> {
  const revokeDevices = port.revokeDevices?.bind(port);
  if (!port.rekey || !revokeDevices)
    throw new Error("Vault re-key unavailable");
  const next = await createVaultKey();
  try {
    const to = { key: next, epoch: context.epoch + 1 };
    const state = await signedState(
      next,
      { ...context, epoch: to.epoch },
      statement,
      "created",
    );
    const listed = state.access.metadata.recipients.map(
      (recipient) => recipient.id,
    );
    const owner = { did: context.did, vault: context.vault };
    const entries = await port.rekey(
      from,
      { key: next, state },
      expectedCid,
      async (current) => {
        const sealed = await rekeySnapshot(
          current,
          owner,
          { key: from.key, epoch: context.epoch },
          to,
        );
        await revokeDevices({ except: listed });
        guard();
        return sealed.entries;
      },
    );
    return { key: next, state, entries };
  } catch (error) {
    next.fill(0);
    throw error;
  }
}
/**
 * Whether `state` is a statement the very passkey unlocking it signed, which
 * gives a browser that lost its pin (to cleared or evicted storage, or a new
 * browser) the trust its own browsers earned. Only this passkey's admin key,
 * derived from its PRF, can produce that signature, so neither NOTE nor the
 * account's host can forge it, and a root anyone else signed stays first use.
 * It applies only while this browser holds no created or handed pin and no
 * start-over is pending, and nothing is written. In a vault with one passkey
 * every statement but a recovery's is that passkey's; with several, a browser
 * recovers when the latest change was its own.
 *
 * It holds because a passkey signs a `create` only over a key it made, and a
 * `change` only behind `assertTrustedPin` or over a new key listing nobody
 * but itself.
 *
 * A browser with no memory can't detect rollback: a host may serve an older
 * statement this passkey signed. That matters only together with the keys of
 * a recipient removed since, and a removal re-keys, so the old epoch's key is
 * what that recipient holds; a browser that kept the newer pin still refuses
 * the older statement and any change signed from it.
 */
export async function selfSigned(
  state: VerifiedVault,
  did: string,
  checkpoint: CheckpointPolicy | null,
  self: VaultRecipient,
): Promise<boolean> {
  if (state.trust !== "tofu" || (checkpoint && "resetCandidates" in checkpoint))
    return false;
  return signedBy(
    state.access.metadata,
    { did, vault: state.vault, epoch: state.epoch },
    self,
  );
}
/** Whether `self` signed `metadata`, listing itself as an admin under its own signing key. */
async function signedBy(
  metadata: AccessMetadata,
  context: AccessContext,
  self: VaultRecipient,
): Promise<boolean> {
  const listed = listedSelf(metadata, self);
  if (
    metadata.statement.signer !== self.id ||
    listed?.role !== "admin" ||
    listed.signPublicKey !== self.signPublicKey
  )
    return false;
  // Verified here, not through the pin: a pin of this very statement skips the signature check.
  return acceptAccess(metadata, context, null).then(
    () => true,
    () => false,
  );
}
/**
 * Opens a vault through a recovery file's own slot, the one its `recovery`
 * admin recipient keeps across rotations, and checks that recipient is listed
 * as a signing admin. The caller wipes `key` and `signer.privateKey`.
 */
async function openRecovery(
  did: string,
  header: VaultHeader,
  checkpoint: CheckpointPolicy | null,
  file: RecoveryFile,
  guard: () => void,
  app: VaultApp = NOTE_APP,
): Promise<{ key: Uint8Array; verified: VerifiedVault; signer: AccessSigner }> {
  if (!recovers(file, did, app))
    throw new Error("Recovery belongs to another vault");
  const seed = await recoverySeed(file);
  let signingKey: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  try {
    const recovery = await seedSigner(seed);
    signingKey = recovery.privateKey;
    key = await openWithSeed(
      { accessSalt: header.accessSalt, access: header.access },
      seed,
      did,
    ).catch((error) => {
      throw noSlot(error) ? new Error(RECOVERY_SUPERSEDED) : error;
    });
    guard();
    const verified = await verifyHeader(
      key,
      did,
      header,
      refOf(recovery.recipient),
      checkpoint,
    );
    guard();
    if (verified.vault !== file.vault)
      throw new Error("Recovery belongs to another vault");
    const listed = listedSelf(verified.access.metadata, recovery.recipient);
    if (
      listed?.role !== "admin" ||
      listed.signPublicKey !== recovery.recipient.signPublicKey
    )
      throw new Error(UNTRUSTED_ACCESS);
    return {
      key,
      verified,
      signer: { recipient: listed, privateKey: recovery.privateKey },
    };
  } catch (error) {
    key?.fill(0);
    signingKey?.fill(0);
    throw error;
  } finally {
    seed.fill(0);
  }
}
// biome-ignore lint/plugin: Caught failures are classified here by their fixed message.
const noSlot = (error: unknown) =>
  error instanceof Error && error.message === NO_ACCESS_SLOT;
/** An unlocked vault, before its session opens; `entries` is what a re-key just wrote. */
interface OpenedVault {
  key: Uint8Array;
  state: VerifiedVault;
  entries: SnapshotEntry[];
}
/**
 * Recovers with a file, then signs a `change`, as the recovery admin, that
 * lists the passkey that answered.
 * - A device with a trusted pin (`trustedPin`) judges the current statement
 *   by it, keeps the key, and adds this passkey. Devices pinned to the
 *   recovery admin accept it.
 * - A device with no pin, or one it took on first use, can't tell a planted
 *   root from a real one, and a planted root's key is known to whoever
 *   planted it. Nor can it tell a real recipient from a lookalike a planter
 *   listed with its own keys under the real id and label. So, once the person
 *   confirms, it re-keys (`rekeyRecovered`) and lists only the recovery
 *   recipient and this passkey, so every linked device loses its token. Other
 *   passkeys re-add themselves with the recovery file on their own pinned
 *   device, and devices link again.
 */
async function recoverWithSeed(
  port: UnlockPort,
  did: string,
  remote: { header: VaultHeader; cid: string },
  checkpoint: CheckpointPolicy | null,
  file: RecoveryFile,
  confirmed: boolean,
  own: VaultRecipient,
  guard: () => void,
): Promise<OpenedVault> {
  const { key, verified, signer } = await openRecovery(
    did,
    remote.header,
    checkpoint,
    file,
    guard,
    port.app,
  );
  let kept = false;
  try {
    const { metadata } = verified.access;
    const ownRecipient = refOf(own);
    const context = { did, vault: verified.vault, epoch: verified.epoch };
    const listed = labelledPasskey(own);
    if (!trustedPin(checkpoint)) {
      if (!confirmed) throw new RecoveryConfirmationError();
      const rekeyed = await rekeyRecovered(
        port,
        context,
        { key, state: verified },
        remote.cid,
        {
          kind: "change",
          // This root is unverified, so its sequence is attacker-chosen.
          sequence: Math.min(
            nextSequence(metadata, null),
            UNPINNED_SEQUENCE_CAP + 1,
          ),
          recipients: [signer.recipient, listed],
          signer,
        },
        guard,
      );
      return { ...rekeyed, state: { ...rekeyed.state, ownRecipient } };
    }
    let state = verified;
    if (listedSelf(metadata, own)?.signPublicKey !== own.signPublicKey) {
      state = await signedState(
        key,
        context,
        {
          kind: "change",
          sequence: nextSequence(metadata, verified.pinned),
          recipients: [
            ...metadata.recipients.filter(
              (recipient) => recipient.id !== own.id,
            ),
            listed,
          ],
          signer,
        },
        verified.trust,
      );
      guard();
      await port.publish(key, state, remote.cid, "root");
      guard();
    }
    kept = true;
    return { key, state: { ...state, ownRecipient }, entries: [] };
  } finally {
    if (!kept) key.fill(0);
    signer.privateKey.fill(0);
  }
}
/** Runs `confirm` with everyone a change will carry; it expires after `CONFIRM_WITHIN_MS` so the unlocked keys don't linger. */
type ConfirmCarried = (carried: CarriedRecipient[]) => Promise<void>;
/** A device or agent waiting for approval on the link page. */
export interface DeviceAddition {
  recipient: VaultRecipient;
  link: {
    /**
     * The device secret the user typed from the device. It must match the
     * device's `commitment` to the recipient's kind, label and keys, and it
     * keys the pin handoff; NOTE's server never sees it.
     */
    secret: string;
    /** The device's commitment, as NOTE's `lookup` relayed it. */
    commitment: string;
    /** Approves the device at NOTE and returns its device id. */
    approve(): Promise<string>;
    /**
     * Revokes whatever NOTE approved for this recipient: the device id when
     * approve answered, otherwise every device listed with its recipient id.
     * It must throw when it can't confirm the revocation.
     */
    revoke(device: { deviceId?: string; recipientId: string }): Promise<void>;
  };
}
/** Another passkey of the person's, which just answered on this device. Its recipient is derived here from its own PRF, never taken from anyone. The caller wipes `prf`. */
export interface PasskeyAddition {
  passkey: { credentialId: string; prf: Uint8Array; label?: string };
}
/** What an admin adds, once `confirm` was shown everyone the change will carry and didn't reject. */
export type RecipientRequest = (DeviceAddition | PasskeyAddition) & {
  confirm: ConfirmCarried;
};
export interface CarriedRecipient {
  recipient: VaultRecipient;
  /** Listed in the statement this browser pinned before this change. */
  trusted: boolean;
  /** The passkey approving this change. */
  self: boolean;
}
/** NOTE still holds an approval this browser couldn't undo; the person must remove it. */
export class LinkCleanupError extends Error {
  constructor() {
    super("Device approval not undone");
  }
}
export const LINK_UNCONFIRMED = "Device link not confirmed";
/**
 * The change listing the recipient went out and its answer never came, and
 * reading the vault back failed too, so NOTE can't tell whether it landed. The
 * approval stays: undoing it could leave a listed device without a token.
 */
export class LinkUnconfirmedError extends Error {
  constructor(options?: ErrorOptions) {
    super(LINK_UNCONFIRMED, options);
  }
}
/** The change listing the recipient was published, so it stays approved; only this browser's own follow-up failed. */
export class LinkedWithCleanupError extends Error {
  readonly deviceId: string | undefined;
  constructor(deviceId: string | undefined) {
    super("Linked; some cleanup failed");
    this.deviceId = deviceId;
  }
}
export const CONFIRM_EXPIRED = "Vault change confirmation expired";
/** How long `confirm` may keep the vault key, the PRF output and the admin's signing key in memory. */
export const CONFIRM_WITHIN_MS = 120_000;
async function confirmedWithin(confirmation: Promise<void>, ms: number) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      confirmation,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(CONFIRM_EXPIRED)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
export const LINK_SECRET_MISMATCH = "Link secret does not match the device";
export const LINK_CHECK_FAILED = "Link secret could not be checked";
async function checkedDevice({ recipient, link }: DeviceAddition) {
  if (
    recipient.kind !== "device" ||
    recipient.id !== (await seedRecipientId(recipient.signPublicKey))
  )
    throw new Error("Invalid vault recipient request");
  let matches: boolean;
  try {
    matches = await matchesLinkCommitment(
      link.secret,
      {
        kind: recipient.kind,
        label: recipient.label ?? "",
        boxPublicKey: recipient.boxPublicKey,
        signPublicKey: recipient.signPublicKey,
      },
      link.commitment,
    );
  } catch {
    throw new Error(LINK_CHECK_FAILED);
  }
  if (!matches) throw new Error(LINK_SECRET_MISMATCH);
  return recipient;
}
async function requestedRecipient(request: RecipientRequest, did: string) {
  if ("link" in request) return checkedDevice(request);
  const { credentialId, prf, label } = request.passkey;
  const { recipient, privateKey } = await passkeyAdmin(prf, credentialId, did);
  privateKey.fill(0);
  return labelledPasskey(recipient, label);
}
/**
 * Whether the vault lists `recipient` now, read back after a publish whose
 * put may have landed. It is verified against `replaced`, the statement the
 * change was signed over, which accepts
 * that statement and the change alike, and nothing an admin it doesn't pin
 * signed. Undefined when it can't be read or verified, so nobody can tell.
 */
async function listedAfterLostAnswer(
  port: Pick<UnlockPort, "readHeader" | "checkpoint" | "app">,
  key: Uint8Array,
  did: string,
  recipient: VaultRecipient,
  self: RecipientRef,
  replaced: Checkpoint,
  guard: () => void,
): Promise<boolean | undefined> {
  try {
    const remote = await readRemoteHeader(port, guard);
    if (!remote) return false;
    const read = await verifyHeader(key, did, remote.header, self, replaced);
    guard();
    return listsRecipient(read.access.metadata, recipient);
  } catch {
    return undefined;
  }
}
/** Retries a revoke a few times; a lingering approval is worse than a slow one. */
async function undoApproval(
  link: DeviceAddition["link"],
  device: { deviceId?: string; recipientId: string },
) {
  for (let attempt = 1; ; attempt++)
    try {
      return await link.revoke(device);
    } catch {
      if (attempt === 3) throw new LinkCleanupError();
      await new Promise((resolve) => setTimeout(resolve, 500 * attempt));
    }
}
/**
 * Adds a device or passkey after one fresh passkey unlock in this call, with
 * a `change` signed by that passkey. The browser's pin must be one it created
 * or was handed (`assertTrustedPin`); the passkey must be one of its pinned
 * admins, and `confirm` sees everyone the change carries before anything is
 * approved or written, within `confirmWithin`. Before any of that, a device's
 * typed secret must match the commitment it registered for this kind, label
 * and these keys. A device is approved at NOTE only after confirmation and
 * gets its pin through the change, sealed under its secret
 * (`sealLinkHandoff`). A failed publish revokes it again only once that
 * provably didn't list it: the put never left or was refused, or reading the
 * vault back shows it unlisted (`listedAfterLostAnswer`).
 */
export async function addVaultRecipient(
  port: UnlockPort,
  request: RecipientRequest,
  confirmWithin = CONFIRM_WITHIN_MS,
): Promise<{ deviceId?: string }> {
  let key: Uint8Array | undefined;
  let answer: Awaited<ReturnType<typeof answeringPasskey>> | undefined;
  try {
    const { did, guard } = signedInIdentity(port);
    const recipient = await requestedRecipient(request, did);
    const link = "link" in request ? request.link : undefined;
    guard();
    const remote = await readRemoteHeader(port, guard);
    const checkpoint = await port.checkpoint();
    guard();
    if (!remote) throw new VaultMissingError(!!checkpoint, port.app);
    const earlier = assertTrustedPin(checkpoint);
    answer = await answeringPasskey(port, did, guard);
    const { admin } = answer;
    const signer = admin.recipient;
    key = await unwrapAccessKey(
      { accessSalt: remote.header.accessSalt, access: remote.header.access },
      answer.prf,
      answer.credentialId,
      did,
    );
    guard();
    const verified = await verifyHeader(
      key,
      did,
      remote.header,
      refOf(signer),
      checkpoint,
      signer,
    );
    guard();
    const { metadata } = verified.access;
    if (listsRecipient(metadata, recipient)) throw new Error(ALREADY_LISTED);
    if (
      metadata.recipients.some(
        (listed) =>
          listed.id === recipient.id ||
          listed.boxPublicKey === recipient.boxPublicKey,
      )
    )
      throw new Error("Vault recipient conflict");
    if (!(await isPinnedAdmin(signer, verified.pinned)))
      throw new Error(ACCESS_ADMIN_REQUIRED);
    const trusted = new Set(
      (await pinnedRecipients(metadata, earlier)).map((listed) => listed.id),
    );
    await confirmedWithin(
      request.confirm(
        metadata.recipients.map((listed) => ({
          recipient: listed,
          trusted: trusted.has(listed.id),
          self: listed.id === signer.id,
        })),
      ),
      confirmWithin,
    );
    guard();
    const added = await signedState(
      key,
      { did, vault: verified.vault, epoch: verified.epoch },
      {
        kind: "change",
        sequence: nextSequence(metadata, verified.pinned),
        recipients: [...metadata.recipients, recipient],
        signer: admin,
      },
      verified.trust,
    );
    const state: VerifiedVault = link
      ? {
          ...added,
          access: {
            ...added.access,
            metadata: {
              ...added.access.metadata,
              link: await sealLinkHandoff(
                { secret: link.secret, did, recipient },
                linkedCheckpoint(added),
              ),
            },
          },
        }
      : added;
    guard();
    let deviceId: string | undefined;
    let mayHaveLanded = false;
    try {
      deviceId = await link?.approve();
      guard();
      await port.publish(key, state, remote.cid, "root", () => {
        mayHaveLanded = true;
      });
    } catch (error) {
      if (!link) throw error;
      const listed = mayHaveLanded
        ? await listedAfterLostAnswer(
            port,
            key,
            did,
            recipient,
            refOf(signer),
            savedCheckpoint(verified),
            guard,
          )
        : false;
      if (listed === undefined)
        throw new LinkUnconfirmedError({ cause: error });
      if (listed) throw new LinkedWithCleanupError(deviceId);
      // NOTE may have committed an approval whose answer never arrived, so a failed approve is undone by recipient too.
      await undoApproval(link, { deviceId, recipientId: recipient.id });
      throw error;
    }
    // The vault lists the recipient now; undoing its approval would leave a listed device without a token.
    try {
      guard();
      await port.saveCheckpoint(savedCheckpoint(state));
      guard();
    } catch {
      throw new LinkedWithCleanupError(deviceId);
    }
    return { deviceId };
  } finally {
    key?.fill(0);
    answer?.prf.fill(0);
    answer?.admin.privateKey.fill(0);
    port.dispose?.();
  }
}
/** The version in the host's answer isn't authenticated, so for a device that pinned the current format an outdated record is a rollback. */
function refuseRollback(checkpoint: CheckpointPolicy | null, app?: VaultApp) {
  if (lastCheckpoint(checkpoint)?.pinned.format === ACCESS_FORMAT)
    throw new VaultRolledBackError(app);
}
/** The account's record, or null when it has none. Throws `VaultOutdatedError` for one nothing opens any more, or `VaultRolledBackError` when this device pinned a newer one. */
export async function readRemoteHeader(
  port: Pick<VaultPort<unknown>, "readHeader" | "checkpoint" | "app">,
  guard: () => void,
) {
  const remote = await port.readHeader().catch(async (error) => {
    if (error instanceof VaultOutdatedError)
      refuseRollback(await port.checkpoint(), port.app);
    throw error;
  });
  guard();
  if (remote) {
    remote.header = vaultSchemas(port.app ?? NOTE_APP).record.parse(
      remote.header,
    );
    if (!remote.cid || remote.cid.length > 512)
      throw new Error("Invalid vault header CID");
  }
  return remote;
}
/**
 * Pins `state` and opens its epoch's local database. The session copies
 * `signer`'s key and wipes it on lock, so it signs what it writes without the
 * key being stored. `runners` is decided by the caller, which knows whether
 * the device's pin was trusted on first use. Earlier epochs' databases are
 * retired, and `entries` (the snapshot the caller just wrote after a re-key)
 * seed the new one so the notepad isn't empty until the first sync.
 */
export async function openSession<Identity>(
  port: VaultPort<Identity>,
  did: string,
  key: Uint8Array,
  state: VerifiedVault,
  guard: () => void,
  signer: EntrySigner,
  runners: RunPolicy,
  entries: readonly SnapshotEntry[] = [],
): Promise<UnlockResult> {
  await port.saveCheckpoint(savedCheckpoint(state));
  guard();
  const { vault } = state;
  const storage: VaultStorage = { ...port.storage, app: port.app };
  const left = await retireEarlierEpochs(did, vault, state.epoch, storage);
  const stranded = left && {
    count: left.count,
    download: () => strandedEdits(did, vault, left.epoch, storage),
    discard: () =>
      deleteVaultDatabase(
        databaseName(did, vault, left.epoch, storage.namespace, port.app),
        storage,
      ),
  };
  const session = createSession({
    ...port.services,
    storage,
    owner: did,
    vault,
    key,
    epoch: state.epoch,
    authorship: { signer, access: state.access.metadata, runners },
  });
  try {
    for (const entry of entries) {
      const { remote, blobs } = snapshotRemote(entry);
      // An item this client can't read (a newer client's) is the sync's to set aside on every sync (`validateRemote`); seeding skips it rather than failing a change that already landed.
      if (
        await session.validateRemote(remote, blobs).then(
          () => true,
          () => false,
        )
      )
        await session.applyRemote(remote, blobs);
    }
    guard();
    const result: UnlockResult = {
      runtime: port.runtime?.(session, key, state) ?? localRuntime(session),
      status: SYNC_PENDING,
    };
    if (stranded) result.stranded = stranded;
    return result;
  } catch (error) {
    session.lock();
    throw error;
  }
}
/** Whether this passkey, with no slot in the root, is an admin `pin` names: removed, or its root replaced, rather than never listed. */
const removedAdmin = async (
  signer: VaultRecipient,
  checkpoint: CheckpointPolicy | null,
) => {
  const last = lastCheckpoint(checkpoint);
  return !!last && (await isPinnedAdmin(signer, last.pinned));
};
/** Replaces a notepad this passkey can't open with a new one the passkey and a saved recovery file open. */
async function startOver(
  port: UnlockPort,
  did: string,
  { cid, recovery }: NonNullable<UnlockOptions["startOver"]>,
  guard: () => void,
): Promise<UnlockResult> {
  const replacement = await port.prepareStartOver?.(cid);
  if (!replacement) throw new Error("Reset unavailable");
  const checkpoint = await port.checkpoint();
  guard();
  if (replacement.replaces === "outdated") refuseRollback(checkpoint, port.app);
  // The new notepad takes its id from the file, and may not share the old one's local database.
  if (lastCheckpoint(checkpoint)?.vault === recovery.vault)
    throw new Error("Recovery belongs to another vault");
  const { credentialId, prf, admin } = await answeringPasskey(port, did, guard);
  let key: Uint8Array | undefined;
  let replaced = false;
  try {
    const signer = admin.recipient;
    if (replacement.replaces !== "outdated") {
      const { accessSalt, access } = replacement.replaces;
      const opens = await unwrapAccessKey(
        { accessSalt, access },
        prf,
        credentialId,
        did,
      ).catch((error) => {
        if (noSlot(error)) return null;
        throw error;
      });
      opens?.fill(0);
      // A passkey this browser's pin names an admin was removed, not unlisted, and doesn't start over.
      if (opens || (await removedAdmin(signer, checkpoint)))
        throw new UnlockError(START_OVER_LISTED);
    }
    guard();
    key = await createVaultKey();
    const state = await createdState(key, did, recovery, admin, port.app);
    guard();
    await replacement.publish(key, state);
    replaced = true;
    guard();
    return await openAsPasskey(
      port,
      did,
      { key, state, entries: [] },
      { credentialId, admin },
      guard,
    );
  } catch (error) {
    if (!replaced) throw error;
    throw new ResetUnconfirmedError(START_OVER_UNCONFIRMED, { cause: error });
  } finally {
    key?.fill(0);
    prf.fill(0);
    admin.privateKey.fill(0);
  }
}
/** A passkey device may have trusted its pin on first use, so only this passkey's own signatures run. */
function openAsPasskey(
  port: UnlockPort,
  did: string,
  { key, state, entries }: OpenedVault,
  { credentialId, admin }: { credentialId: string; admin: AccessSigner },
  guard: () => void,
): Promise<UnlockResult> {
  const { recipient, privateKey } = admin;
  const endorser = signerOf(recipient, privateKey);
  return openSession(
    port,
    did,
    key,
    { ...state, unlockedBy: { credentialId, recipient } },
    guard,
    endorser,
    [endorser],
    entries,
  );
}
/**
 * Opens the vault with a recovery file alone, for a device none of whose
 * passkeys can. Nothing about access changes, and what this session writes is
 * signed as the recovery file.
 */
async function openWithFile(
  port: UnlockPort,
  did: string,
  header: VaultHeader,
  checkpoint: CheckpointPolicy | null,
  file: RecoveryFile,
  guard: () => void,
): Promise<UnlockResult> {
  const { key, verified, signer } = await openRecovery(
    did,
    header,
    checkpoint,
    file,
    guard,
    port.app,
  );
  try {
    const endorser = signerOf(signer.recipient, signer.privateKey);
    return await openSession(port, did, key, verified, guard, endorser, [
      endorser,
    ]);
  } finally {
    key.fill(0);
    signer.privateKey.fill(0);
  }
}
/** Opens the vault through the slot of the passkey that answered. */
async function openWithPasskey(
  port: UnlockPort,
  did: string,
  remote: { header: VaultHeader; cid: string },
  checkpoint: CheckpointPolicy | null,
  { credentialId, prf, admin }: Awaited<ReturnType<typeof answeringPasskey>>,
  guard: () => void,
): Promise<OpenedVault> {
  const signer = admin.recipient;
  const { accessSalt, access } = remote.header;
  const key = await unwrapAccessKey(
    { accessSalt, access },
    prf,
    credentialId,
    did,
  ).catch(async (error) => {
    if (!noSlot(error)) throw error;
    // A pinned admin's slot gone means it was removed, or the header was replaced by someone who can't sign; neither is retried.
    if (await removedAdmin(signer, checkpoint)) {
      await port.forget?.("removed");
      throw new AccessRemovedError();
    }
    throw new NotListedError(remote.cid);
  });
  try {
    guard();
    const state = await verifyHeader(
      key,
      did,
      remote.header,
      refOf(signer),
      checkpoint,
      signer,
    );
    // A cached header earns nothing until the host confirms it.
    if (!port.cached && (await selfSigned(state, did, checkpoint, signer)))
      state.trust = "created";
    guard();
    return { key, state, entries: [] };
  } catch (error) {
    key.fill(0);
    throw error;
  }
}
export async function unlockVault(
  port: UnlockPort,
  options: UnlockOptions = {},
): Promise<UnlockResult> {
  const { setup, recovery } = options;
  let answer: Awaited<ReturnType<typeof answeringPasskey>> | undefined;
  let opened: OpenedVault | undefined;
  try {
    if ([options.startOver, setup, recovery].filter(Boolean).length > 1)
      throw new Error("Choose either reset, setup or recovery");
    const { did, guard } = signedInIdentity(port);
    if (options.startOver)
      return await startOver(port, did, options.startOver, guard);
    const remote = await readRemoteHeader(port, guard);
    const checkpoint = await port.checkpoint();
    guard();
    if (!remote) {
      if (checkpoint || !setup)
        throw new VaultMissingError(!!checkpoint, port.app);
      answer = await answeringPasskey(port, did, guard);
      const key = await createVaultKey();
      opened = {
        key,
        state: await createdState(key, did, setup, answer.admin, port.app),
        entries: [],
      };
      guard();
      await port.publish(key, opened.state, null);
      guard();
    } else if (setup) throw new Error("A vault already exists");
    else if (recovery) {
      if (options.sessionOnly)
        return await openWithFile(
          port,
          did,
          remote.header,
          checkpoint,
          recovery,
          guard,
        );
      if (!options.confirmRecovery && !trustedPin(checkpoint)) {
        // Asked before the passkey prompt, once the file is known to open this vault.
        const preview = await openRecovery(
          did,
          remote.header,
          checkpoint,
          recovery,
          guard,
          port.app,
        );
        preview.key.fill(0);
        preview.signer.privateKey.fill(0);
        throw new RecoveryConfirmationError();
      }
      answer = await answeringPasskey(port, did, guard);
      opened = await recoverWithSeed(
        port,
        did,
        remote,
        checkpoint,
        recovery,
        options.confirmRecovery === true,
        answer.admin.recipient,
        guard,
      );
    } else {
      answer = await answeringPasskey(port, did, guard);
      opened = await openWithPasskey(
        port,
        did,
        remote,
        checkpoint,
        answer,
        guard,
      );
    }
    return await openAsPasskey(port, did, opened, answer, guard);
  } finally {
    opened?.key.fill(0);
    answer?.prf.fill(0);
    answer?.admin.privateKey.fill(0);
    port.dispose?.();
  }
}

async function seedVault(port: SeedUnlockPort, seed: Uint8Array) {
  const { did, recipientId, guard } = signedInIdentity(port);
  let remote: Awaited<ReturnType<typeof readRemoteHeader>>;
  try {
    remote = await readRemoteHeader(port, guard);
  } catch (error) {
    if (!(error instanceof NoteError && error.code === "INVALID_GRANT"))
      throw error;
    await port.forget?.("revoked");
    throw new AccessRemovedError("token");
  }
  const checkpoint = await port.checkpoint();
  guard();
  if (!remote) throw new VaultMissingError(!!checkpoint, port.app);
  if (!lastCheckpoint(checkpoint))
    throw new Error("Vault access isn't pinned on this device");
  // Only the id and box key locate this holder's slot, so any seed kind yields the same reference.
  const own = await createSeedRecipient(seed, "device");
  if (own.id !== recipientId) throw new Error("Vault recipient changed");
  const key = await openWithSeed(
    { accessSalt: remote.header.accessSalt, access: remote.header.access },
    seed,
    did,
  ).catch(async (error) => {
    if (!noSlot(error)) throw error;
    await port.forget?.("removed");
    throw new AccessRemovedError();
  });
  try {
    guard();
    // A seed device has no recovery path: a change it can't verify (one signed by a recovery admin its pin predates, or a planted one) leaves linking again as the remedy.
    const state = await verifyHeader(
      key,
      did,
      remote.header,
      refOf(own),
      checkpoint,
    ).catch((error) => {
      throw error instanceof Error && error.message === UNTRUSTED_ACCESS
        ? new RelinkRequiredError()
        : error;
    });
    guard();
    return { did, guard, key, state, own };
  } catch (error) {
    key.fill(0);
    throw error;
  }
}

/**
 * Opens an existing vault with a device or agent seed as a local
 * session that signs what it writes as the seed, and saves the checkpoint it
 * verified against. The device must already hold the pin its enrolling admin
 * handed over, and the root must carry a statement that pin trusts.
 */
export async function unlockVaultWithSeed(
  port: SeedUnlockPort,
  seed: Uint8Array,
): Promise<UnlockResult> {
  let key: Uint8Array | undefined;
  let signingKey: Uint8Array | undefined;
  try {
    const opened = await seedVault(port, seed);
    key = opened.key;
    signingKey = await seedSigningKey(seed);
    // Fails closed: a seed holder runs MDX by itself only from the admins it was handed, a linked device the passkey that linked it.
    return await openSession(
      port,
      opened.did,
      key,
      opened.state,
      opened.guard,
      signerOf(opened.own, signingKey),
      port.runners ?? [],
    );
  } finally {
    key?.fill(0);
    signingKey?.fill(0);
    port.dispose?.();
  }
}
