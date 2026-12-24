import sodium from "libsodium-wrappers-sumo";
import { z } from "zod";
import { boxKeyPair, openBox } from "./sealed-box.ts";
import {
  ACCESS_SLOTS,
  type AccessHeader,
  accessHeaderCommitment,
  createAccessHeader,
  createAccessRecipient,
  deriveSeed,
  encoded32,
  encodedBoxKey,
  openAccessSlot,
  passkeySeed,
} from "./slots.ts";

const encoder = new TextEncoder();
export const encoded64 = z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/);
/** Only `admin` can sign access changes; `writer` and `agent` are advisory until agent runtimes are restricted. */
const roles = {
  passkey: "admin",
  recovery: "admin",
  device: "writer",
  agent: "agent",
} as const;
export type RecipientKind = keyof typeof roles;
/** The version of the access metadata, and of the pins taken from it. */
export const ACCESS_FORMAT = 4;
export const vaultRecipientSchema = z
  .object({
    id: encoded32,
    kind: z.enum(["passkey", "recovery", "device", "agent"]),
    role: z.enum(["admin", "writer", "agent"]),
    boxPublicKey: encodedBoxKey,
    signPublicKey: encoded32,
    label: z.string().min(1).max(64).optional(),
  })
  .strict()
  .refine((recipient) => recipient.role === roles[recipient.kind]);
export type VaultRecipient = z.infer<typeof vaultRecipientSchema>;
/** What a holder needs to recognise its own slot in a verified root. */
export type RecipientRef = Pick<VaultRecipient, "id" | "boxPublicKey">;
const distinct = (values: readonly string[]) =>
  new Set(values).size === values.length;
const statementKind = z.enum(["create", "change"]);
/** Only a `change` by a pinned admin may replace a pinned statement. */
export type StatementKind = z.infer<typeof statementKind>;
/**
 * The pin handoff for the device the current statement linked (see
 * `src/crypto/link.ts`). It sits outside the statement and the salt, so a
 * content write may drop or garble it; the device then refuses to link.
 */
export const linkHandoffSchema = z
  .object({
    recipient: encoded32,
    sealed: z.string().regex(/^[A-Za-z0-9_-]{1558}$/),
    /** How the approving browser came to trust the pin it hands over; the device inherits it, and the sealed tag binds it. */
    trust: z.enum(["handed", "tofu"]),
  })
  .strict();
export type LinkHandoff = z.infer<typeof linkHandoffSchema>;
export const accessMetadataSchema = z
  .object({
    version: z.literal(ACCESS_FORMAT),
    epoch: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
    recipients: z.array(vaultRecipientSchema).min(1).max(32),
    accessCommitment: z.string().length(43),
    statement: z
      .object({
        kind: statementKind,
        signer: encoded32,
        sequence: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
        nonce: encoded32,
        signature: encoded64,
      })
      .strict(),
    link: linkHandoffSchema.optional(),
  })
  .strict()
  .refine(
    ({ recipients }) =>
      distinct(recipients.map((recipient) => recipient.id)) &&
      distinct(recipients.map((recipient) => recipient.boxPublicKey)),
  );
export type AccessMetadata = z.infer<typeof accessMetadataSchema>;
/**
 * Digests only, so a device's checkpoint holds no root metadata in the clear:
 * the accepted statement, its sequence, the admins able to sign the next one,
 * and every recipient, so recovery can tell which entries it already trusted.
 * `format` is the metadata's version. A pin without it is from a format nothing
 * reads any more, so it can't show that a vault in that format is a rollback.
 */
export const pinnedAccessSchema = z
  .object({
    format: z.literal(ACCESS_FORMAT),
    statement: encoded32,
    sequence: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    admins: z.array(encoded32).max(32),
    recipients: z.array(encoded32).min(1).max(32),
  })
  .strict();
export type PinnedAccess = z.infer<typeof pinnedAccessSchema>;
/** The slots and the root metadata that describes them; content writes reuse both verbatim. */
export interface VaultAccess {
  header: AccessHeader;
  metadata: AccessMetadata;
}
/** An admin able to sign access statements. The caller wipes `privateKey`. */
export interface AccessSigner {
  recipient: VaultRecipient;
  privateKey: Uint8Array;
}
export interface AccessContext {
  did: string;
  vault: string;
  epoch: number;
}

function encode(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}
function decode(value: string): Uint8Array {
  return sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
}
async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const joined = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
}
const digest = async (text: string) =>
  encode(await sha256(encoder.encode(text)));

/** NOTE's server derives the same id when it registers a device, so the two must agree byte for byte. */
export async function seedRecipientId(signPublicKey: string): Promise<string> {
  return encode(
    await sha256(
      encoder.encode("flow-note/v3/seed-recipient"),
      decode(signPublicKey),
    ),
  );
}

export function listsRecipient(
  metadata: AccessMetadata,
  own: RecipientRef,
): boolean {
  return metadata.recipients.some(
    (recipient) =>
      recipient.id === own.id && recipient.boxPublicKey === own.boxPublicKey,
  );
}

/** The passkey's admin recipient and signing key from one PRF evaluation; persist neither secret. */
export async function passkeyAdmin(
  prf: Uint8Array,
  credentialId: string,
  did: string,
): Promise<AccessSigner> {
  const box = await createAccessRecipient(prf, credentialId, did);
  const seed = await passkeySeed(
    prf,
    credentialId,
    did,
    "flow-note/v3/admin-sign",
  );
  try {
    const pair = sodium.crypto_sign_seed_keypair(seed);
    return {
      recipient: {
        id: box.credentialHash,
        kind: "passkey",
        role: "admin",
        boxPublicKey: box.publicKey,
        signPublicKey: encode(pair.publicKey),
      },
      privateKey: pair.privateKey,
    };
  } finally {
    sodium.memzero(seed);
  }
}
async function seedPair(seed: Uint8Array, purpose: "box" | "sign") {
  await sodium.ready;
  if (seed.length !== 32) throw new Error("Invalid recipient seed");
  const derived = await deriveSeed(
    seed,
    new Uint8Array(32),
    purpose === "box" ? "flow-note/v4/box" : "flow-note/v3/sign",
  );
  try {
    return purpose === "box"
      ? boxKeyPair(derived)
      : sodium.crypto_sign_seed_keypair(derived);
  } finally {
    sodium.memzero(derived);
  }
}

/**
 * The public recipient for a holder's 32-byte seed; the holder keeps custody
 * of the seed. The seed isn't bound to a DID: a device derives its recipient
 * when it asks to be linked, before it knows which account will approve it.
 */
export async function createSeedRecipient(
  seed: Uint8Array,
  kind: Exclude<RecipientKind, "passkey">,
  label?: string,
): Promise<VaultRecipient> {
  const box = await seedPair(seed, "box");
  sodium.memzero(box.privateKey);
  const sign = await seedPair(seed, "sign");
  sodium.memzero(sign.privateKey);
  const signPublicKey = encode(sign.publicKey);
  const recipient: VaultRecipient = {
    id: await seedRecipientId(signPublicKey),
    kind,
    role: roles[kind],
    boxPublicKey: encode(box.publicKey),
    signPublicKey,
  };
  if (label !== undefined) recipient.label = label;
  return vaultRecipientSchema.parse(recipient);
}

/** The seed holder's Ed25519 key for signing the entries it writes; the caller wipes it. */
export async function seedSigningKey(seed: Uint8Array): Promise<Uint8Array> {
  return (await seedPair(seed, "sign")).privateKey;
}
/** A recovery seed's admin recipient and signing key; the caller wipes `privateKey`. */
export async function seedSigner(seed: Uint8Array): Promise<AccessSigner> {
  return {
    recipient: await createSeedRecipient(seed, "recovery"),
    privateKey: await seedSigningKey(seed),
  };
}

/** A recipient for public seed keys someone else reported, with its id derived here rather than trusted. */
export async function seedRecipientFromKeys(
  kind: Exclude<RecipientKind, "passkey">,
  boxPublicKey: string,
  signPublicKey: string,
  label: string,
): Promise<VaultRecipient> {
  return vaultRecipientSchema.parse({
    id: await seedRecipientId(signPublicKey),
    kind,
    role: roles[kind],
    boxPublicKey,
    signPublicKey,
    label,
  });
}

/** Opens a box sealed to the seed's box key; null when it was sealed to another key. */
export async function openSealedToSeed(
  sealed: Uint8Array,
  seed: Uint8Array,
): Promise<Uint8Array | null> {
  const pair = await seedPair(seed, "box");
  try {
    return openBox(sealed, pair.privateKey);
  } finally {
    sodium.memzero(pair.privateKey);
  }
}

/** The returned key must still authenticate the root and its access statement before use. */
export async function openWithSeed(
  header: AccessHeader,
  seed: Uint8Array,
  did: string,
): Promise<Uint8Array> {
  const pair = await seedPair(seed, "box");
  try {
    return await openAccessSlot(header, pair.privateKey, did);
  } finally {
    sodium.memzero(pair.privateKey);
  }
}

function sortById(recipients: readonly VaultRecipient[]): VaultRecipient[] {
  return [...recipients].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
}
function tuples(recipients: readonly VaultRecipient[]) {
  return sortById(recipients).map((recipient) => [
    recipient.id,
    recipient.kind,
    recipient.role,
    recipient.boxPublicKey,
    recipient.signPublicKey,
    recipient.label ?? null,
  ]);
}
interface StatementFields {
  kind: StatementKind;
  signer: string;
  sequence: number;
  recipients: readonly VaultRecipient[];
}
/**
 * The header's salt commits to everything the statement says except its
 * signature, so the statement cannot change while the slots stay
 * byte-identical, which is all NOTE's server lets a device token write.
 *
 * This salt and `statementMessage` (with the `tuples` both encode) are frozen:
 * signed vaults exist. Every reader recomputes them, recovery included, so a
 * changed format would strand them beyond even their recovery file. A new
 * format takes a new prefix (`flow-note/v5/...`).
 */
async function signedSalt(
  fields: StatementFields,
  context: AccessContext,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  return sha256(
    encoder.encode("flow-note/v4/access-salt"),
    nonce,
    encoder.encode(
      JSON.stringify([
        fields.kind,
        context.did,
        context.vault,
        context.epoch,
        fields.signer,
        fields.sequence,
        tuples(fields.recipients),
      ]),
    ),
  );
}
/** The salt a statement requires of its header. */
export async function accessSaltFor(
  metadata: AccessMetadata,
  context: AccessContext,
): Promise<string> {
  return encode(
    await signedSalt(
      { ...metadata.statement, recipients: metadata.recipients },
      context,
      decode(metadata.statement.nonce),
    ),
  );
}
/** What an admin signs; frozen with {@link signedSalt}. */
function statementMessage(
  fields: StatementFields,
  context: AccessContext,
  accessCommitment: string,
): Uint8Array {
  return encoder.encode(
    JSON.stringify([
      "flow-note/v4/access",
      fields.kind,
      context.did,
      context.vault,
      context.epoch,
      fields.signer,
      fields.sequence,
      accessCommitment,
      tuples(fields.recipients),
    ]),
  );
}
function adminDigest(recipient: VaultRecipient): Promise<string> {
  return digest(
    JSON.stringify([
      "flow-note/v3/admin",
      recipient.id,
      recipient.signPublicKey,
    ]),
  );
}
function recipientDigest(recipient: VaultRecipient): Promise<string> {
  return digest(
    JSON.stringify(["flow-note/v4/recipient", ...tuples([recipient])]),
  );
}
/** The pinned statement's sequence, or the root's, whichever is later; a new statement must exceed it. */
export function nextSequence(
  metadata: AccessMetadata,
  pinned: PinnedAccess | null,
): number {
  return Math.max(pinned?.sequence ?? 0, metadata.statement.sequence) + 1;
}

/**
 * Seals `key` to fresh slots for every recipient and signs the result. The
 * signer stays listed as an admin, so readers can check it against their pin.
 */
export async function createAccess(
  key: Uint8Array,
  context: AccessContext,
  statement: Omit<StatementFields, "signer"> & { signer: AccessSigner },
): Promise<VaultAccess> {
  await sodium.ready;
  const recipients = sortById(
    z
      .array(vaultRecipientSchema)
      .min(1)
      .max(ACCESS_SLOTS)
      .parse(statement.recipients),
  );
  const signer = statement.signer.recipient;
  if (
    !recipients.some(
      (recipient) =>
        recipient.role === "admin" &&
        recipient.id === signer.id &&
        recipient.signPublicKey === signer.signPublicKey,
    )
  )
    throw new Error("Access signer must remain an admin");
  const fields = { ...statement, signer: signer.id, recipients };
  const nonce = sodium.randombytes_buf(32);
  const header = await createAccessHeader(
    key,
    recipients.map((recipient) => recipient.boxPublicKey),
    context.did,
    await signedSalt(fields, context, nonce),
  );
  const accessCommitment = await accessHeaderCommitment(header);
  return {
    header,
    metadata: accessMetadataSchema.parse({
      version: ACCESS_FORMAT,
      epoch: context.epoch,
      recipients,
      accessCommitment,
      statement: {
        kind: fields.kind,
        signer: fields.signer,
        sequence: fields.sequence,
        nonce: encode(nonce),
        signature: encode(
          sodium.crypto_sign_detached(
            statementMessage(fields, context, accessCommitment),
            statement.signer.privateKey,
          ),
        ),
      },
    }),
  };
}

/** The recipients of `metadata` this device trusted when it pinned its last statement. */
export async function pinnedRecipients(
  metadata: AccessMetadata,
  pinned: PinnedAccess,
): Promise<VaultRecipient[]> {
  const kept: VaultRecipient[] = [];
  for (const recipient of metadata.recipients)
    if (pinned.recipients.includes(await recipientDigest(recipient)))
      kept.push(recipient);
  return kept;
}
export async function isPinnedAdmin(
  recipient: VaultRecipient,
  pinned: PinnedAccess,
): Promise<boolean> {
  return (
    recipient.role === "admin" &&
    pinned.admins.includes(await adminDigest(recipient))
  );
}
/** The one error for any access statement this device cannot trust. */
export const UNTRUSTED_ACCESS =
  "Vault access change not signed by a trusted key";

/**
 * Accepts `metadata` (already bound to its header by the root's commitment
 * and salt) and returns the admin set to pin.
 *
 * With a pin, only the pinned statement or a later `change` signed by a pinned
 * admin passes, a re-key included. Without one, the first self-consistent
 * statement is trusted; how far is the caller's to say (`PinTrust`).
 */
export async function acceptAccess(
  metadata: AccessMetadata,
  context: AccessContext,
  pinned: PinnedAccess | null,
): Promise<PinnedAccess> {
  await sodium.ready;
  const { kind, signer, signature } = metadata.statement;
  if (
    metadata.epoch !== context.epoch ||
    (kind === "create" && context.epoch !== 1)
  )
    throw new Error(UNTRUSTED_ACCESS);
  const fields = { ...metadata.statement, recipients: metadata.recipients };
  const message = statementMessage(fields, context, metadata.accessCommitment);
  const statement = await digest(
    JSON.stringify(["flow-note/v4/statement", encode(message), signature]),
  );
  if (pinned?.statement === statement) return pinned;
  const author = metadata.recipients.find(
    (recipient) => recipient.id === signer && recipient.role === "admin",
  );
  if (!author) throw new Error(UNTRUSTED_ACCESS);
  for (const recipient of metadata.recipients)
    if (
      recipient.kind !== "passkey" &&
      recipient.id !== (await seedRecipientId(recipient.signPublicKey))
    )
      throw new Error(UNTRUSTED_ACCESS);
  if (
    !sodium.crypto_sign_verify_detached(
      decode(signature),
      message,
      decode(author.signPublicKey),
    )
  )
    throw new Error(UNTRUSTED_ACCESS);
  if (
    pinned &&
    !(
      kind === "change" &&
      metadata.statement.sequence > pinned.sequence &&
      (await isPinnedAdmin(author, pinned))
    )
  )
    throw new Error(UNTRUSTED_ACCESS);
  const admins: string[] = [];
  const recipients: string[] = [];
  for (const recipient of metadata.recipients) {
    recipients.push(await recipientDigest(recipient));
    if (recipient.role === "admin") admins.push(await adminDigest(recipient));
  }
  return pinnedAccessSchema.parse({
    format: metadata.version,
    statement,
    sequence: metadata.statement.sequence,
    admins,
    recipients,
  });
}
