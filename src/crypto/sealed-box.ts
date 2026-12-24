import sodium from "libsodium-wrappers-sumo";

/** The X-Wing ciphertext and the Poly1305 tag that a sealed box adds to its message. */
export const BOX_OVERHEAD = 1120 + 16;
const DOMAIN = new TextEncoder().encode("flow-note/v4/sealed-box");
/** Each box has a key of its own, so its nonce never repeats under one. */
const NONCE = new Uint8Array(24);

export interface BoxKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/** The X-Wing key pair a 32-byte seed stands for. The caller wipes `privateKey`. */
export function boxKeyPair(seed: Uint8Array): BoxKeyPair {
  const { publicKey, privateKey } = sodium.crypto_kem_xwing_seed_keypair(seed);
  return { publicKey, privateKey };
}

/**
 * Seals `message` so that only the holder of `publicKey`'s private half opens
 * it. X-Wing combines X25519 with ML-KEM-768, so the box holds while either
 * one does: a copy kept today stays closed to a quantum computer later, and a
 * flaw found in ML-KEM leaves it as strong as X25519. The shared secret is a
 * hash output bound to the ciphertext and the key, used once, so it keys
 * XChaCha20-Poly1305 directly.
 */
export function sealBox(
  message: Uint8Array,
  publicKey: Uint8Array,
): Uint8Array {
  const { ciphertext, sharedSecret } = sodium.crypto_kem_xwing_enc(publicKey);
  try {
    const body = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      message,
      DOMAIN,
      null,
      NONCE,
      sharedSecret,
    );
    const sealed = new Uint8Array(ciphertext.length + body.length);
    sealed.set(ciphertext);
    sealed.set(body, ciphertext.length);
    return sealed;
  } finally {
    sodium.memzero(sharedSecret);
  }
}

/** The message in `sealed`, or null when it was sealed to another key or changed since. The caller wipes it. */
export function openBox(
  sealed: Uint8Array,
  privateKey: Uint8Array,
): Uint8Array | null {
  if (sealed.length < BOX_OVERHEAD) return null;
  const split = sodium.crypto_kem_xwing_CIPHERTEXTBYTES;
  let sharedSecret: Uint8Array | undefined;
  try {
    sharedSecret = sodium.crypto_kem_xwing_dec(
      sealed.subarray(0, split),
      privateKey,
    );
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      sealed.subarray(split),
      DOMAIN,
      NONCE,
      sharedSecret,
    );
  } catch {
    return null;
  } finally {
    if (sharedSecret) sodium.memzero(sharedSecret);
  }
}
