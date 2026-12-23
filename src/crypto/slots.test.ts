import { expect, test } from "bun:test";
import sodium from "libsodium-wrappers-sumo";
import {
  ACCESS_SLOTS,
  accessHeaderCommitment,
  accessHeaderSchema,
  createAccessHeader,
  createAccessRecipient,
  prfInput,
  unwrapAccessKey,
} from "./slots.ts";

const did = "did:plc:owner";
const prf = new Uint8Array(32).fill(7);
const key = new Uint8Array(32).fill(11);
const header = (
  vaultKey: Uint8Array,
  publicKeys: readonly string[],
  salt = crypto.getRandomValues(new Uint8Array(32)),
) => createAccessHeader(vaultKey, publicKeys, did, salt);

test("one and five recipients have the same public shape and every publication rerandomizes every slot", async () => {
  const recipients = await Promise.all(
    Array.from({ length: 5 }, (_, index) =>
      createAccessRecipient(
        new Uint8Array(32).fill(index + 1),
        `credential-${index}`,
        did,
      ),
    ),
  );
  const publicKeys = recipients.map((recipient) => recipient.publicKey);
  const one = await header(key, publicKeys.slice(0, 1));
  const five = await header(key, publicKeys);
  const next = await header(key, publicKeys);
  expect(JSON.stringify(one).length).toBe(JSON.stringify(five).length);
  expect(accessHeaderSchema.parse(five).access).toHaveLength(16);
  expect(next.accessSalt).not.toBe(five.accessSalt);
  for (const slot of next.access) {
    expect(
      five.access.some(
        (old) => old.keyId === slot.keyId || old.wrapped === slot.wrapped,
      ),
    ).toBe(false);
    const sealed = sodium.from_base64(
      slot.wrapped,
      sodium.base64_variants.URLSAFE_NO_PADDING,
    );
    expect(sealed).toHaveLength(112);
    expect(sealed[31] & 128).toBe(0);
  }
  for (let index = 0; index < recipients.length; index++)
    expect(
      await unwrapAccessKey(
        five,
        new Uint8Array(32).fill(index + 1),
        `credential-${index}`,
        did,
      ),
    ).toEqual(key);
});

test("PRF, credential, DID, salt and slot context each gate access", async () => {
  const recipient = await createAccessRecipient(prf, "credential", did);
  const sealed = await header(key, [recipient.publicKey]);
  expect(await unwrapAccessKey(sealed, prf, "credential", did)).toEqual(key);
  await expect(
    unwrapAccessKey(sealed, new Uint8Array(31), "credential", did),
  ).rejects.toThrow();
  await expect(
    unwrapAccessKey(sealed, new Uint8Array(32), "credential", did),
  ).rejects.toThrow();
  await expect(unwrapAccessKey(sealed, prf, "other", did)).rejects.toThrow();
  await expect(
    unwrapAccessKey(sealed, prf, "credential", "did:plc:other"),
  ).rejects.toThrow();
  const other = await header(key, [recipient.publicKey]);
  await expect(
    unwrapAccessKey(
      { ...sealed, accessSalt: other.accessSalt },
      prf,
      "credential",
      did,
    ),
  ).rejects.toThrow();
  await expect(
    unwrapAccessKey(
      {
        ...sealed,
        access: sealed.access.map((slot, index) => ({
          ...slot,
          keyId: other.access[index].keyId,
        })),
      },
      prf,
      "credential",
      did,
    ),
  ).rejects.toThrow();
  expect(await prfInput()).toHaveLength(32);
  expect(await prfInput()).toEqual(await prfInput());
});

test("removed recipient and its old decrypted registry cannot unwrap a rotated key", async () => {
  const retained = await createAccessRecipient(prf, "retained", did);
  const revokedPrf = new Uint8Array(32).fill(8);
  const revoked = await createAccessRecipient(revokedPrf, "revoked", did);
  const before = await header(key, [retained.publicKey, revoked.publicKey]);
  expect(
    await unwrapAccessKey(before, revokedPrf, "revoked", did),
  ).toEqual(key);
  const rotated = new Uint8Array(32).fill(19);
  const after = await header(rotated, [retained.publicKey]);
  expect(await unwrapAccessKey(after, prf, "retained", did)).toEqual(
    rotated,
  );
  await expect(
    unwrapAccessKey(after, revokedPrf, "revoked", did),
  ).rejects.toThrow();
  expect(Object.keys(retained).sort()).toEqual(["credentialHash", "publicKey"]);
});

test("root commitment covers all slots including dummies and their ordering; schema refuses malformed slots", async () => {
  const recipient = await createAccessRecipient(prf, "credential", did);
  const sealed = await header(key, [recipient.publicKey]);
  const commitment = await accessHeaderCommitment(sealed);
  expect(
    await accessHeaderCommitment({
      ...sealed,
      access: [...sealed.access].reverse(),
    }),
  ).not.toBe(commitment);
  expect(
    accessHeaderSchema.safeParse({ ...sealed, access: sealed.access.slice(1) })
      .success,
  ).toBe(false);
  expect(accessHeaderSchema.safeParse({ ...sealed, epoch: 1 }).success).toBe(
    false,
  );
  expect(
    accessHeaderSchema.safeParse({
      ...sealed,
      access: [...sealed.access, sealed.access[0]],
    }).success,
  ).toBe(false);
  expect(
    accessHeaderSchema.safeParse({
      ...sealed,
      access: sealed.access.map(() => sealed.access[0]),
    }).success,
  ).toBe(false);
  await expect(
    header(key, [recipient.publicKey, recipient.publicKey]),
  ).rejects.toThrow();
});

test("a header holds exactly 16 slots, sealed under the salt it is given", async () => {
  const recipient = await createAccessRecipient(prf, "credential", did);
  const other = await createAccessRecipient(prf, "other", did);
  const salt = new Uint8Array(32).fill(5);
  const first = await header(key, [recipient.publicKey], salt);
  const second = await header(key, [other.publicKey]);
  expect(first.accessSalt).toBe(
    sodium.to_base64(salt, sodium.base64_variants.URLSAFE_NO_PADDING),
  );
  expect(first.access).toHaveLength(ACCESS_SLOTS);
  expect(await unwrapAccessKey(first, prf, "credential", did)).toEqual(key);
  const wide = [...first.access, ...second.access];
  for (const length of [15, 17, 31, 32])
    expect(
      accessHeaderSchema.safeParse({
        accessSalt: first.accessSalt,
        access: wide.slice(0, length),
      }).success,
    ).toBe(false);
});
