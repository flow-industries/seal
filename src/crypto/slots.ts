import sodium from "libsodium-wrappers-sumo";
import { z } from "zod";
import { type BoxKeyPair, boxKeyPair, openBox, sealBox } from "./sealed-box.ts";

const encoder = new TextEncoder();
export const encoded32 = z
  .string()
  .regex(/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/);
/** A recipient's X-Wing public key: 1,216 bytes. */
export const encodedBoxKey = z.string().regex(/^[A-Za-z0-9_-]{1621}[AQgw]$/);
/** A sealed 64-byte slot payload: 1,200 bytes, which end on a whole character. */
const encodedSlot = z.string().regex(/^[A-Za-z0-9_-]{1600}$/);
/** Every header holds this many slots, so it never shows how many can open it. */
export const ACCESS_SLOTS = 16;
export const accessSlotSchema = z
  .object({ keyId: encoded32, wrapped: encodedSlot })
  .strict();
export const accessSlotsSchema = z.array(accessSlotSchema).length(ACCESS_SLOTS);
export const accessHeaderSchema = z
  .object({ accessSalt: encoded32, access: accessSlotsSchema })
  .strict()
  .refine(
    (header) =>
      new Set(header.access.map((slot) => slot.keyId)).size ===
      header.access.length,
  );
/** The public half of a passkey's slot key. */
export interface AccessRecipient {
  credentialHash: string;
  publicKey: string;
}
export type AccessSlot = z.infer<typeof accessSlotSchema>;
export type AccessHeader = z.infer<typeof accessHeaderSchema>;

function encode(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}
function decode(value: string): Uint8Array {
  return sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
}
function checkDid(did: string): void {
  if (!/^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/.test(did) || did.length > 4096)
    throw new Error("Invalid access identity");
}
async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(value)),
  );
}

/** Every vault asks for the same domain-separated PRF input, so an input can never identify a slot. */
export function prfInput(): Promise<Uint8Array> {
  return digest("flow-note/v2/prf");
}
/** A passkey recipient's id. */
export async function credentialHash(credentialId: string): Promise<string> {
  if (!credentialId || credentialId.length > 4096)
    throw new Error("Invalid credential identifier");
  return encode(await digest(credentialId));
}
/** The caller owns and must wipe the returned 32 bytes. */
export async function deriveSeed(
  secret: Uint8Array,
  salt: Uint8Array,
  info: string,
): Promise<Uint8Array> {
  const copy = new Uint8Array(secret);
  let material: CryptoKey;
  try {
    material = await crypto.subtle.importKey("raw", copy, "HKDF", false, [
      "deriveBits",
    ]);
  } finally {
    copy.fill(0);
  }
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(salt),
        info: encoder.encode(info),
      },
      material,
      256,
    ),
  );
}
/** Every key a passkey holds derives from its PRF under this salt, separated by `info`. */
export async function passkeySeed(
  prf: Uint8Array,
  credentialId: string,
  did: string,
  info: string,
): Promise<Uint8Array> {
  await sodium.ready;
  checkDid(did);
  if (prf.length !== 32) throw new Error("Actual successful PRF required");
  return deriveSeed(
    prf,
    await digest(JSON.stringify([did, await credentialHash(credentialId)])),
    info,
  );
}
async function recipientKeyPair(
  prf: Uint8Array,
  credentialId: string,
  did: string,
): Promise<BoxKeyPair> {
  const seed = await passkeySeed(
    prf,
    credentialId,
    did,
    "flow-note/v4/access-recipient",
  );
  try {
    return boxKeyPair(seed);
  } finally {
    sodium.memzero(seed);
  }
}

/** Only the public recipient capability may be persisted inside the encrypted root. */
export async function createAccessRecipient(
  prf: Uint8Array,
  credentialId: string,
  did: string,
): Promise<AccessRecipient> {
  const pair = await recipientKeyPair(prf, credentialId, did);
  try {
    return {
      credentialHash: await credentialHash(credentialId),
      publicKey: encode(pair.publicKey),
    };
  } finally {
    sodium.memzero(pair.privateKey);
  }
}
function contextDigest(
  did: string,
  accessSalt: string,
  keyId: string,
): Promise<Uint8Array> {
  return digest(
    JSON.stringify(["flow-note/v4/access-wrap", did, accessSalt, keyId]),
  );
}

/**
 * Re-randomizes every slot, including real recipients, without retaining any
 * PRF-derived secret. The salt is the one the access statement derives, so the
 * slots can't outlive the statement they were signed under.
 */
export async function createAccessHeader(
  key: Uint8Array,
  publicKeys: readonly string[],
  did: string,
  signedSalt: Uint8Array,
): Promise<AccessHeader> {
  await sodium.ready;
  checkDid(did);
  if (key.length !== 32) throw new Error("Invalid vault key");
  const checked = z
    .array(encodedBoxKey)
    .min(1)
    .max(ACCESS_SLOTS)
    .parse(publicKeys);
  if (new Set(checked).size !== checked.length)
    throw new Error("Duplicate access recipient");
  const accessSalt = encode(signedSalt);
  const access: AccessSlot[] = [];
  for (const publicKey of checked) {
    const keyId = encode(sodium.randombytes_buf(32));
    const payload = new Uint8Array(64);
    payload.set(key);
    payload.set(await contextDigest(did, accessSalt, keyId), 32);
    try {
      access.push({
        keyId,
        wrapped: encode(sealBox(payload, decode(publicKey))),
      });
    } finally {
      sodium.memzero(payload);
    }
  }
  while (access.length < ACCESS_SLOTS) {
    const dummy = sodium.crypto_kem_xwing_keypair();
    try {
      access.push({
        keyId: encode(sodium.randombytes_buf(32)),
        wrapped: encode(sealBox(sodium.randombytes_buf(64), dummy.publicKey)),
      });
    } finally {
      sodium.memzero(dummy.privateKey);
    }
  }
  for (let index = access.length - 1; index > 0; index--) {
    const other = sodium.randombytes_uniform(index + 1);
    [access[index], access[other]] = [access[other], access[index]];
  }
  return accessHeaderSchema.parse({ accessSalt, access });
}

/** The returned key must still authenticate the root and its header commitment before use. */
export async function unwrapAccessKey(
  header: AccessHeader,
  prf: Uint8Array,
  credentialId: string,
  did: string,
): Promise<Uint8Array> {
  const pair = await recipientKeyPair(prf, credentialId, did);
  try {
    return await openAccessSlot(header, pair.privateKey, did);
  } finally {
    sodium.memzero(pair.privateKey);
  }
}

/** No slot in the header is sealed to the caller's key. */
export const NO_ACCESS_SLOT = "This credential cannot unlock the vault";
/** Opens the slot sealed to `privateKey`, which the caller still owns and wipes. */
export async function openAccessSlot(
  header: AccessHeader,
  privateKey: Uint8Array,
  did: string,
): Promise<Uint8Array> {
  await sodium.ready;
  checkDid(did);
  const checked = accessHeaderSchema.parse(header);
  for (const slot of checked.access) {
    const payload = openBox(decode(slot.wrapped), privateKey);
    if (!payload) continue;
    try {
      if (
        payload.length !== 64 ||
        !sodium.memcmp(
          payload.subarray(32),
          await contextDigest(did, checked.accessSalt, slot.keyId),
        )
      )
        throw new Error("Access context verification failed");
      return payload.slice(0, 32);
    } finally {
      sodium.memzero(payload);
    }
  }
  throw new Error(NO_ACCESS_SLOT);
}

/** Bind this digest inside the authenticated root and verify it before accepting an unlock. */
export async function accessHeaderCommitment(
  header: AccessHeader,
): Promise<string> {
  await sodium.ready;
  const checked = accessHeaderSchema.parse(header);
  return encode(
    await digest(
      JSON.stringify([
        "flow-note/v4/access-header",
        checked.accessSalt,
        checked.access.map(({ keyId, wrapped }) => [keyId, wrapped]),
      ]),
    ),
  );
}
