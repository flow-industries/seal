import { describe, expect, test } from "bun:test";
import sodium from "libsodium-wrappers-sumo";
import {
  encryptedHeader,
  recordOver,
  signedVault,
} from "../../tests/unlock-fixture.ts";
import {
  type AccessMetadata,
  type AccessSigner,
  createSeedRecipient,
  passkeyAdmin,
  seedSigner,
  UNTRUSTED_ACCESS,
  type VaultRecipient,
} from "../crypto/access.ts";
import {
  createRecoverySeed,
  type RecoveryFile,
} from "../crypto/index.ts";
import {
  accessHeaderCommitment,
  deriveSeed,
} from "../crypto/slots.ts";
import {
  readVerifiedVaultRoot,
  type VaultRecord,
} from "../sync/vault-transport.ts";
import { localRuntime } from "./local-runtime.ts";
import { RecoveryConfirmationError } from "./runtime.ts";
import {
  type CheckpointPolicy,
  RECOVERY_SUPERSEDED,
  savedCheckpoint,
  type UnlockPort,
  unlockVault,
  type VerifiedVault,
  verifyHeader,
} from "./unlock.ts";

const did = "did:plc:review";
const prf = () => new Uint8Array(32).fill(7);
const encode = (bytes: Uint8Array) =>
  sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
const refOf = (recipient: VaultRecipient) => ({
  id: recipient.id,
  boxPublicKey: recipient.boxPublicKey,
});
/** A key holder's own "recovery" admin: any seed yields a schema-valid admin recipient. */
async function selfMadeAdmin(fill: number): Promise<AccessSigner> {
  await sodium.ready;
  const seed = new Uint8Array(32).fill(fill);
  const derived = await deriveSeed(
    seed,
    new Uint8Array(32),
    "flow-note/v3/sign",
  );
  return {
    recipient: await createSeedRecipient(seed, "recovery", "Backup"),
    privateKey: sodium.crypto_sign_seed_keypair(derived).privateKey,
  };
}
/** Signs any statement over an existing header, as a device token could pair it with frozen slots. */
async function statementOverHeader(
  context: { did: string; vault: string; epoch: number },
  header: { accessSalt: string; access: VaultRecord["access"] },
  recipients: VaultRecipient[],
  signer: AccessSigner,
  sequence: number,
): Promise<AccessMetadata> {
  const accessCommitment = await accessHeaderCommitment(header);
  const sorted = [...recipients].sort((a, b) => (a.id < b.id ? -1 : 1));
  const tuples = sorted.map((r) => [
    r.id,
    r.kind,
    r.role,
    r.boxPublicKey,
    r.signPublicKey,
    r.label ?? null,
  ]);
  const message = JSON.stringify([
    "flow-note/v3/access",
    "change",
    context.did,
    context.vault,
    context.epoch,
    signer.recipient.id,
    sequence,
    accessCommitment,
    tuples,
  ]);
  return {
    version: 3,
    epoch: context.epoch,
    recipients: sorted,
    accessCommitment,
    statement: {
      kind: "change",
      signer: signer.recipient.id,
      sequence,
      nonce: encode(sodium.randombytes_buf(32)),
      signature: encode(
        sodium.crypto_sign_detached(
          new TextEncoder().encode(message),
          signer.privateKey,
        ),
      ),
    },
  };
}

async function world() {
  const key = new Uint8Array(32).fill(9);
  const admin = await passkeyAdmin(prf(), "connected", did);
  const vault = crypto.randomUUID();
  const { seed, file } = await createRecoverySeed(did, vault);
  const recovery = await seedSigner(seed);
  const device = await createSeedRecipient(
    new Uint8Array(32).fill(3),
    "device",
    "Laptop",
  );
  const context = { did, vault, epoch: 1 };
  const enrolled = await signedVault(
    key,
    context,
    [admin.recipient, recovery.recipient, device],
    admin,
    "change",
    2,
  );
  let header: VaultRecord = await encryptedHeader(key, enrolled, did);
  let checkpoint: CheckpointPolicy | null = savedCheckpoint(enrolled);
  const published: VerifiedVault[] = [];
  const revocations: Parameters<NonNullable<UnlockPort["revokeDevices"]>>[0][] =
    [];
  let current = key;
  let credentialId = "connected";
  let prompts = 0;
  const port: UnlockPort = {
    current: () => ({ did, sessionVersion: 1 }),
    checkpoint: async () => checkpoint,
    saveCheckpoint: async (value) => {
      checkpoint = value;
    },
    readHeader: async () => ({ header, cid: "cid" }),
    publish: async (publishedKey, value) => {
      published.push(value);
      header = await encryptedHeader(publishedKey, value, did);
    },
    rekey: async (_from, to, _expectedCid, reencrypt) => {
      const entries = await reencrypt([]);
      published.push(to.state);
      header = await encryptedHeader(to.key, to.state, did);
      // unlockVault wipes the key it opened with once it locks.
      current = to.key.slice();
      return entries;
    },
    revokeDevices: async (select) => {
      revocations.push(select);
    },
    evaluatePrf: async () => {
      prompts++;
      return { credentialId, prf: prf() };
    },
    runtime: (session) => localRuntime(session),
  };
  return {
    key,
    admin,
    recovery,
    /** The recovery file the vault lists. */
    file,
    device,
    context,
    enrolled,
    port,
    published,
    revocations,
    /** The vault key now, which a recovery that re-keys replaces. */
    currentKey: () => current,
    header: () => header,
    setHeader: (value: VaultRecord) => {
      header = value;
    },
    checkpoint: () => checkpoint,
    setCheckpoint: (value: CheckpointPolicy | null) => {
      checkpoint = value;
    },
    setCredential: (value: string) => {
      credentialId = value;
    },
    prompts: () => prompts,
  };
}
/** A recovery that re-keys asks before the passkey prompt and writes nothing until the person confirms. */
async function recoverConfirmed(
  w: Awaited<ReturnType<typeof world>>,
  recovery: RecoveryFile = w.file,
) {
  const before = {
    prompts: w.prompts(),
    published: w.published.length,
    revocations: w.revocations.length,
  };
  await expect(unlockVault(w.port, { recovery })).rejects.toBeInstanceOf(RecoveryConfirmationError);
  expect({
    prompts: w.prompts(),
    published: w.published.length,
    revocations: w.revocations.length,
  }).toEqual(before);
  (
    await unlockVault(w.port, { recovery, confirmRecovery: true })
  ).runtime.lock();
}
const lastStatement = async (w: Awaited<ReturnType<typeof world>>) => {
  const { metadata } = await readVerifiedVaultRoot(
    w.currentKey(),
    did,
    w.header(),
  );
  return metadata;
};

describe("security review regressions", () => {
  test("a statement swapped in over frozen slots fails header authentication, even unpinned and in recovery", async () => {
    const w = await world();
    const attacker = await selfMadeAdmin(66);
    const frozen = {
      accessSalt: w.header().accessSalt,
      access: w.header().access,
    };
    const forged = await statementOverHeader(
      w.context,
      frozen,
      [w.admin.recipient, w.device, attacker.recipient],
      attacker,
      3,
    );
    const rewritten = await encryptedHeader(
      w.key,
      { ...w.context, access: { header: frozen, metadata: forged } },
      did,
    );
    expect(rewritten.accessSalt).toBe(w.enrolled.access.header.accessSalt);
    expect(rewritten.access).toEqual(w.enrolled.access.header.access);
    w.setHeader(rewritten);
    await expect(
      verifyHeader(w.key, did, rewritten, refOf(w.admin.recipient), null),
    ).rejects.toThrow("Vault header authentication failed");
    await expect(unlockVault(w.port)).rejects.toThrow(
      "Vault header authentication failed",
    );
    await expect(
      unlockVault(w.port, { recovery: w.file }),
    ).rejects.toThrow("Vault header authentication failed");
    expect(w.published).toEqual([]);
  });

  test("on a browser with a trusted pin, recovery refuses a statement a key holder signed, and writes nothing", async () => {
    const w = await world();
    const attacker = await selfMadeAdmin(66);
    const takeover = await signedVault(
      w.key,
      w.context,
      [
        w.admin.recipient,
        w.recovery.recipient,
        w.device,
        attacker.recipient,
      ],
      attacker,
      "change",
      3,
    );
    w.setHeader(await encryptedHeader(w.key, takeover, did));
    await expect(unlockVault(w.port)).rejects.toThrow(UNTRUSTED_ACCESS);
    for (const options of [{}, { confirmRecovery: true }, { sessionOnly: true }])
      await expect(
        unlockVault(w.port, { recovery: w.file, ...options }),
      ).rejects.toThrow(UNTRUSTED_ACCESS);
    expect(w.published).toEqual([]);
    expect(w.revocations).toEqual([]);
    expect(w.checkpoint()).toEqual(savedCheckpoint(w.enrolled));
  });

  test("recovery on a browser with no pin, or a first-use one, re-keys and keeps only the recovering passkey and its file", async () => {
    for (const pinned of [false, true]) {
      const w = await world();
      const attacker = await selfMadeAdmin(66);
      const planted = await signedVault(
        w.key,
        w.context,
        [
          w.admin.recipient,
          w.recovery.recipient,
          w.device,
          attacker.recipient,
        ],
        attacker,
        "change",
        3,
      );
      w.setHeader(await encryptedHeader(w.key, planted, did));
      w.setCheckpoint(
        pinned ? { ...savedCheckpoint(planted), trust: "tofu" } : null,
      );
      await recoverConfirmed(w);
      const recovered = await lastStatement(w);
      expect(recovered.epoch).toBe(2);
      // Whoever planted the list held the old key, so the repair can't keep it.
      await expect(
        readVerifiedVaultRoot(w.key, did, w.header()),
      ).rejects.toThrow();
      expect(recovered.statement).toMatchObject({
        kind: "change",
        signer: w.recovery.recipient.id,
        sequence: 4,
      });
      const kept = [w.admin.recipient.id, w.recovery.recipient.id].sort();
      expect(recovered.recipients.map((r) => r.id).sort()).toEqual(kept);
      expect(w.revocations).toEqual([{ except: expect.any(Array) }]);
      const [selection] = w.revocations;
      expect(
        selection && "except" in selection && [...selection.except].sort(),
      ).toEqual(kept);
      expect(w.checkpoint()).toMatchObject({ epoch: 2, trust: "created" });
      (await unlockVault(w.port)).runtime.lock();
      expect(w.published).toHaveLength(1);
    }
  });

  test("an older change signed by a still-pinned admin cannot be replayed", async () => {
    const w = await world();
    const older = w.header();
    const dropped = await signedVault(
      w.key,
      w.context,
      [w.admin.recipient],
      w.admin,
      "change",
      3,
    );
    w.setHeader(await encryptedHeader(w.key, dropped, did));
    w.setCheckpoint(savedCheckpoint(dropped));
    (await unlockVault(w.port)).runtime.lock();
    w.setHeader(older);
    await expect(unlockVault(w.port)).rejects.toThrow(
      "not signed by a trusted key",
    );
    expect(w.checkpoint()).toEqual(savedCheckpoint(dropped));
  });

  test("unsigned access planted over the slots is refused everywhere, and never republished", async () => {
    const w = await world();
    const frozen = w.enrolled.access.header;
    const planted = await recordOver(w.key, w.context, frozen, {
      recipients: [
        {
          credentialHash: w.admin.recipient.id,
          publicKey: w.admin.recipient.boxPublicKey,
        },
        {
          credentialHash: encode(new Uint8Array(32).fill(1)),
          publicKey: encode(new Uint8Array(32).fill(5)),
        },
      ],
      accessCommitment: await accessHeaderCommitment(frozen),
    });
    w.setHeader(planted);
    for (const checkpoint of [savedCheckpoint(w.enrolled), null]) {
      w.setCheckpoint(checkpoint);
      for (const options of [
        {},
        { recovery: w.file, sessionOnly: true },
        { recovery: w.file, confirmRecovery: true },
      ])
        await expect(unlockVault(w.port, options)).rejects.toThrow();
      expect(w.checkpoint()).toEqual(checkpoint);
    }
    expect(w.published).toEqual([]);
    expect(w.revocations).toEqual([]);
  });

  test("recovery on a fresh browser caps an unpinned root's sequence", async () => {
    const w = await world();
    const intruder = await passkeyAdmin(
      new Uint8Array(32).fill(4),
      "intruder",
      did,
    );
    w.setHeader(
      await encryptedHeader(
        w.key,
        await signedVault(
          w.key,
          w.context,
          [w.admin.recipient, w.recovery.recipient, intruder.recipient],
          intruder,
          "change",
          Number.MAX_SAFE_INTEGER,
        ),
        did,
      ),
    );
    w.setCheckpoint(null);
    await recoverConfirmed(w);
    const recovered = await lastStatement(w);
    expect(recovered.statement).toMatchObject({
      kind: "change",
      signer: w.recovery.recipient.id,
      sequence: 2 ** 32 + 1,
    });
    expect(recovered.epoch).toBe(2);
    expect(recovered.recipients).toHaveLength(2);
  });

  test("on a trusted browser a new passkey joins with the file under the same key, nobody is dropped, and pinned devices follow", async () => {
    const w = await world();
    (await unlockVault(w.port, { recovery: w.file })).runtime.lock();
    expect(w.published).toEqual([]);
    const second = await passkeyAdmin(prf(), "second", did);
    w.setCredential("second");
    (await unlockVault(w.port, { recovery: w.file })).runtime.lock();
    const joined = await lastStatement(w);
    expect(joined).toMatchObject({
      epoch: 1,
      statement: {
        kind: "change",
        signer: w.recovery.recipient.id,
        sequence: 3,
      },
    });
    expect(joined.recipients.map((r) => r.id).sort()).toEqual(
      [
        w.admin.recipient.id,
        w.recovery.recipient.id,
        w.device.id,
        second.recipient.id,
      ].sort(),
    );
    expect(w.revocations).toEqual([]);
    (await unlockVault(w.port)).runtime.lock();
    w.setCredential("connected");
    w.setCheckpoint(savedCheckpoint(w.enrolled));
    (await unlockVault(w.port)).runtime.lock();
  });

  test("a recovery file for one session changes nothing about access and asks no passkey", async () => {
    const w = await world();
    const before = w.header();
    w.setCheckpoint(null);
    const { runtime } = await unlockVault(w.port, {
      recovery: w.file,
      sessionOnly: true,
    });
    const id = crypto.randomUUID();
    await runtime.save({ id, path: "Here.mdx", source: "# Here", kind: "mdx" });
    expect((await runtime.list())[0]?.origin).toMatchObject({ runs: true });
    runtime.lock();
    expect(w.header()).toBe(before);
    expect(w.prompts()).toBe(0);
    expect(w.published).toEqual([]);
    // It signed nothing, so this browser still can't change access.
    expect(w.checkpoint()).toMatchObject({ trust: "tofu" });
  });

  test("a recovery file that was replaced, or belongs to another notepad or account, opens nothing", async () => {
    const w = await world();
    const { file: replaced } = await createRecoverySeed(did, w.context.vault);
    const cases: [RecoveryFile, string][] = [
      [replaced, RECOVERY_SUPERSEDED],
      [{ ...w.file, vault: crypto.randomUUID() }, "another vault"],
      [{ ...w.file, did: "did:plc:other" }, "another vault"],
    ];
    for (const checkpoint of [savedCheckpoint(w.enrolled), null])
      for (const [recovery, refusal] of cases) {
        w.setCheckpoint(checkpoint);
        for (const options of [{}, { sessionOnly: true }])
          await expect(
            unlockVault(w.port, { recovery, ...options }),
          ).rejects.toThrow(refusal);
        expect(w.checkpoint()).toEqual(checkpoint);
      }
    expect(w.published).toEqual([]);
  });
});
