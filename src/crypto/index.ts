import sodium from "libsodium-wrappers-sumo";
import { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";

export interface CryptoContext {
  did: string;
  vault: string;
  item: string;
  revision: string;
  epoch: number;
  assets: readonly string[];
  chunkIndex?: number;
  chunkCount?: number;
}
export interface Envelope {
  version: 1;
  nonce: string;
  ciphertext: string;
}
const envelopeSchema = z
  .object({
    version: z.literal(1),
    nonce: z.string().max(128),
    ciphertext: z.string().max(900_000),
  })
  .strict();
const strictUtf8 = new TextDecoder("utf-8", { fatal: true });
/**
 * An attachment chunk's stored envelope. Readers and the re-key both parse
 * chunks here, strictly, so a chunk one of them would refuse can't sit
 * unnoticed in a vault until a rotation trips over it.
 */
export function parseEnvelope(bytes: Uint8Array): Envelope {
  return envelopeSchema.parse(JSON.parse(strictUtf8.decode(bytes)));
}
/** The seed of a `recovery` admin recipient; it opens its own slot in every epoch until that recipient is revoked. */
export interface RecoveryFile {
  /** `VaultApp.recoveryFormat` of the app it was made for; no other app takes it. */
  format: string;
  version: 2;
  did: string;
  vault: string;
  seed: string;
}
const encoder = new TextEncoder();
const domain = "flow-note/v1";
export const ready = sodium.ready;
const encode = (bytes: Uint8Array) =>
  sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
const decode = (value: string) =>
  sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
function keyCheck(key: Uint8Array): void {
  if (key.length !== 32) throw new Error("Invalid key length");
}
function validIdentifier(value: string): boolean {
  // biome-ignore lint/plugin: Persisted recovery context crosses a security boundary.
  return typeof value === "string" && value.length > 0 && value.length <= 4096;
}
function associatedData(context: CryptoContext, purpose: string): Uint8Array {
  const {
    did,
    vault,
    item,
    revision,
    epoch,
    assets,
    chunkIndex = 0,
    chunkCount = 1,
  } = context;
  if (
    ![did, vault, item, revision].every(validIdentifier) ||
    !Number.isSafeInteger(epoch) ||
    epoch < 0 ||
    !Number.isSafeInteger(chunkIndex) ||
    !Number.isSafeInteger(chunkCount) ||
    chunkCount < 1 ||
    chunkIndex < 0 ||
    chunkIndex >= chunkCount ||
    !Array.isArray(assets) ||
    assets.length > 10_000 ||
    !assets.every(validIdentifier) ||
    new Set(assets).size !== assets.length
  )
    throw new Error("Invalid encryption context");
  return encoder.encode(
    JSON.stringify([
      domain,
      purpose,
      did,
      vault,
      item,
      revision,
      epoch,
      assets,
      chunkIndex,
      chunkCount,
    ]),
  );
}
export async function createVaultKey(): Promise<Uint8Array> {
  await ready;
  return sodium.randombytes_buf(32);
}
async function seal(
  plaintext: Uint8Array,
  key: Uint8Array,
  context: CryptoContext,
  purpose: string,
): Promise<Envelope> {
  await ready;
  keyCheck(key);
  const nonce = sodium.randombytes_buf(24);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    associatedData(context, purpose),
    null,
    nonce,
    key,
  );
  return { version: 1, nonce: encode(nonce), ciphertext: encode(ciphertext) };
}
async function open(
  envelope: Envelope,
  key: Uint8Array,
  context: CryptoContext,
  purpose: string,
): Promise<Uint8Array> {
  await ready;
  keyCheck(key);
  if (envelope.version !== 1) throw new Error("Unsupported encryption version");
  const nonce = decode(envelope.nonce);
  if (nonce.length !== 24) throw new Error("Invalid nonce");
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    decode(envelope.ciphertext),
    associatedData(context, purpose),
    nonce,
    key,
  );
}
export const encrypt = (
  plaintext: Uint8Array,
  key: Uint8Array,
  context: CryptoContext,
) => seal(plaintext, key, context, "item");
export const decrypt = (
  envelope: Envelope,
  key: Uint8Array,
  context: CryptoContext,
) => open(envelope, key, context, "item");
/** A new recovery seed and the file that carries it; the caller wipes the seed once its recipient is derived. */
export async function createRecoverySeed(
  did: string,
  vault: string,
  app: VaultApp = NOTE_APP,
): Promise<{ seed: Uint8Array; file: RecoveryFile }> {
  const seed = await createVaultKey();
  return {
    seed,
    file: {
      format: app.recoveryFormat,
      version: 2,
      did,
      vault,
      seed: encode(seed),
    },
  };
}
/** The caller wipes the returned seed. */
export async function recoverySeed(file: RecoveryFile): Promise<Uint8Array> {
  await ready;
  const seed = decode(file.seed);
  keyCheck(seed);
  return seed;
}
