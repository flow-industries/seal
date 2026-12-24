import { expect, test } from "bun:test";
import sodium from "libsodium-wrappers-sumo";
import { BOX_OVERHEAD, boxKeyPair, openBox, sealBox } from "./sealed-box.ts";

await sodium.ready;
const seed = (fill: number) => new Uint8Array(32).fill(fill);
const message = new TextEncoder().encode("the vault key");

test("only the key a box was sealed to opens it, and each box is fresh", () => {
  const own = boxKeyPair(seed(1));
  const box = sealBox(message, own.publicKey);
  expect(box).toHaveLength(message.length + BOX_OVERHEAD);
  expect(openBox(box, own.privateKey)).toEqual(message);
  expect(openBox(box, boxKeyPair(seed(2)).privateKey)).toBeNull();
  expect(sealBox(message, own.publicKey)).not.toEqual(box);
});

test("a change to the X25519 share, the ML-KEM ciphertext or the body closes the box", () => {
  const own = boxKeyPair(seed(1));
  const box = sealBox(message, own.publicKey);
  // X-Wing puts ML-KEM's 1,088 bytes first and X25519's 32 after them.
  for (const index of [0, 1087, 1088, 1119, 1120, box.length - 1]) {
    const changed = box.slice();
    changed[index] ^= 1;
    expect(openBox(changed, own.privateKey)).toBeNull();
  }
  expect(openBox(box.slice(0, BOX_OVERHEAD - 1), own.privateKey)).toBeNull();
});

test("a public key that is no X-Wing key is refused rather than sealed to", () => {
  for (const key of [
    new Uint8Array(32).fill(9),
    new Uint8Array(1216).fill(255),
  ])
    expect(() => sealBox(message, key)).toThrow();
});

test("a public key whose X25519 half is of low order is refused, so no box rests on ML-KEM alone", () => {
  for (const first of [0, 1]) {
    const { publicKey } = boxKeyPair(new Uint8Array(32).fill(4));
    publicKey.fill(0, 1184);
    publicKey[1184] = first;
    expect(() => sealBox(message, publicKey)).toThrow();
  }
});

// Computed with @noble/post-quantum 0.8.1, which shares no code with libsodium.
test("keys and shared secrets are X-Wing's as another implementation computes them", () => {
  const { publicKey } = boxKeyPair(
    sodium.from_hex(
      "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa266526",
    ),
  );
  const { ciphertext, sharedSecret } =
    sodium.crypto_kem_xwing_enc_deterministic(
      publicKey,
      new Uint8Array(64).fill(7),
    );
  const digest = (bytes: Uint8Array) =>
    sodium.to_hex(sodium.crypto_hash_sha256(bytes));
  expect({
    publicKey: digest(publicKey),
    ciphertext: digest(ciphertext),
    sharedSecret: sodium.to_hex(sharedSecret),
  }).toEqual({
    publicKey:
      "d90e40952a2da258d28335b71150d4b0185dff0b9385cfe526284a51ff39c3b8",
    ciphertext:
      "1f1f289680d0cb3acbd6d7deae80d01722500a3ef535fe51d49aa0ef53e84b61",
    sharedSecret:
      "3851996ea1abf93874c02d0a86c91195684470991c7087099b808d3c8d68fd49",
  });
});
