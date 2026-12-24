import { describe, expect, test } from "bun:test";
import Dexie from "dexie";
import { IDBKeyRange, indexedDB } from "fake-indexeddb";
import {
  encryptedHeader,
  passkeyVault,
  recordOver,
  signedVault,
} from "../../tests/unlock-fixture.ts";
import {
  createAccess,
  createSeedRecipient,
  passkeyAdmin,
  UNTRUSTED_ACCESS,
} from "../crypto/access.ts";
import {
  createRecoverySeed,
  createVaultKey,
  type RecoveryFile,
} from "../crypto/index.ts";
import {
  accessHeaderCommitment,
  prfInput,
  unwrapAccessKey,
} from "../crypto/slots.ts";
import {
  readVerifiedVaultRoot,
  type VaultRecord,
} from "../sync/vault-transport.ts";
import { localRuntime } from "./local-runtime.ts";
import {
  AccessRemovedError,
  NotListedError,
  RelinkRequiredError,
  ResetUnconfirmedError,
  START_OVER_LISTED,
  VaultMissingError,
  VaultOutdatedError,
  VaultRolledBackError,
} from "./runtime.ts";
import {
  type Checkpoint,
  type CheckpointPolicy,
  linkedCheckpoint,
  type SeedUnlockPort,
  savedCheckpoint,
  type UnlockPort,
  unlockVault,
  unlockVaultWithSeed,
  VAULT_REPLACED,
  VAULT_STARTED_OVER,
  type VerifiedVault,
  verifyHeader,
} from "./unlock.ts";

Dexie.dependencies.indexedDB = indexedDB;
Dexie.dependencies.IDBKeyRange = IDBKeyRange;
const did = "did:plc:test";
const prfOf = (fill: number) => new Uint8Array(32).fill(fill);
const record = (key: Uint8Array, state: VerifiedVault) =>
  encryptedHeader(key, state, did);
const contextOf = (state: VerifiedVault) => ({
  did,
  vault: state.vault,
  epoch: state.epoch,
});
async function metadataOf(key: Uint8Array, header: VaultRecord) {
  return (await readVerifiedVaultRoot(key, did, header)).metadata;
}
async function recoveryFor(
  vault: string = crypto.randomUUID(),
  account = did,
): Promise<RecoveryFile> {
  return (await createRecoverySeed(account, vault)).file;
}
async function fixture() {
  const key = new Uint8Array(32).fill(9);
  const { admin, state } = await passkeyVault(key, did, prfOf(7), "connected");
  let header: VaultRecord | null = await record(key, state);
  let version = 1;
  let checkpoint: CheckpointPolicy | null = savedCheckpoint(state);
  let evaluations = 0;
  let writes = 0;
  let account = did;
  let passkey = { credentialId: "connected", fill: 7 };
  const forgotten: string[] = [];
  const handed: Uint8Array[] = [];
  const cid = () => `cid-${version}`;
  const publish = async (
    publishedKey: Uint8Array,
    publishedState: VerifiedVault,
  ) => {
    writes++;
    version++;
    header = await record(publishedKey, publishedState);
  };
  const port: UnlockPort = {
    current: () => ({ did: account, sessionVersion: 1 }),
    checkpoint: async () => checkpoint,
    saveCheckpoint: async (value) => {
      checkpoint = value;
    },
    readHeader: async () => (header ? { header, cid: cid() } : null),
    publish: async (publishedKey, publishedState, expectedCid) => {
      expect(expectedCid).toBe(header ? cid() : null);
      await publish(publishedKey, publishedState);
    },
    evaluatePrf: async (input) => {
      expect(input).toEqual(await prfInput());
      evaluations++;
      const prf = prfOf(passkey.fill);
      handed.push(prf);
      return { credentialId: passkey.credentialId, prf };
    },
    forget: async (reason) => {
      forgotten.push(reason);
    },
    prepareStartOver: async (expected) => {
      if (!header || expected !== cid()) throw new Error("CONFLICT");
      return { replaces: header, publish };
    },
    runtime: (session) => localRuntime(session),
  };
  return {
    port,
    key,
    admin,
    state,
    forgotten,
    /** Every PRF output a passkey gave this browser. */
    handed,
    cid,
    header: () => {
      if (!header) throw new Error("Missing test header");
      return header;
    },
    setHeader: (value: VaultRecord | null) => {
      header = value;
      version++;
    },
    checkpoint: () => checkpoint,
    setCheckpoint: (value: CheckpointPolicy | null) => {
      checkpoint = value;
    },
    signInAs: (value: string) => {
      account = value;
    },
    connect: (credentialId: string, fill: number) => {
      passkey = { credentialId, fill };
    },
    counts: () => ({ evaluations, writes }),
  };
}
describe("unlock", () => {
  test("evaluates the PRF over its fixed domain on every unlock, and rewrites nothing", async () => {
    const f = await fixture();
    const before = f.header();
    (await unlockVault(f.port)).runtime.lock();
    (await unlockVault(f.port)).runtime.lock();
    expect(f.counts()).toEqual({ evaluations: 2, writes: 0 });
    expect(f.header()).toBe(before);
    expect(f.handed.every((prf) => prf.every((byte) => byte === 0))).toBe(true);
  });
  test("authenticates a pinned admin's re-randomized header and rejects revoked membership and rollback", async () => {
    const f = await fixture();
    const changed = await signedVault(
      f.key,
      contextOf(f.state),
      [f.admin.recipient],
      f.admin,
      "change",
      2,
    );
    const fresh = await record(f.key, changed);
    expect(fresh.accessSalt).not.toBe(f.header().accessSalt);
    const verified = await verifyHeader(
      f.key,
      did,
      fresh,
      f.state.ownRecipient,
      savedCheckpoint(f.state),
    );
    expect(verified.access).toEqual(changed.access);
    expect(verified.pinned).toEqual(changed.pinned);
    const other = await passkeyAdmin(prfOf(7), "other", did);
    const dropped = await record(
      f.key,
      await signedVault(f.key, contextOf(f.state), [other.recipient], other),
    );
    await expect(
      verifyHeader(f.key, did, dropped, f.state.ownRecipient, null),
    ).rejects.toThrow("isn't listed in the vault");
    await expect(
      verifyHeader(f.key, did, fresh, f.state.ownRecipient, {
        ...savedCheckpoint(f.state),
        epoch: 2,
      }),
    ).rejects.toThrow("rollback");
    await expect(
      verifyHeader(
        f.key,
        did,
        { ...fresh, accessSalt: f.header().accessSalt },
        f.state.ownRecipient,
        savedCheckpoint(f.state),
      ),
    ).rejects.toThrow("header authentication");
  });
  test("a removed admin is told so and keeps its pin; a passkey nobody listed is told it can't open this notepad", async () => {
    const f = await fixture();
    const other = await passkeyAdmin(prfOf(8), "other", did);
    f.setHeader(
      await record(
        f.key,
        await signedVault(f.key, contextOf(f.state), [other.recipient], other),
      ),
    );
    await expect(unlockVault(f.port)).rejects.toBeInstanceOf(
      AccessRemovedError,
    );
    expect(f.forgotten).toEqual(["removed"]);
    expect(f.checkpoint()).toEqual(savedCheckpoint(f.state));
    f.setCheckpoint(null);
    const failure = await unlockVault(f.port).catch((error: Error) => error);
    expect(failure).toBeInstanceOf(NotListedError);
    expect(failure).toMatchObject({ cid: f.cid() });
    expect(f.forgotten).toEqual(["removed"]);
    expect(f.checkpoint()).toBeNull();
  });
  test("unsigned access over the slots it opens is refused: only a key holder's downgrade produces it", async () => {
    const f = await fixture();
    const { header } = f.state.access;
    f.setHeader(
      await recordOver(f.key, contextOf(f.state), header, {
        recipients: [
          {
            credentialHash: f.admin.recipient.id,
            publicKey: f.admin.recipient.boxPublicKey,
          },
        ],
        accessCommitment: await accessHeaderCommitment(header),
      }),
    );
    for (const checkpoint of [savedCheckpoint(f.state), null]) {
      f.setCheckpoint(checkpoint);
      await expect(unlockVault(f.port)).rejects.toThrow();
      expect(f.checkpoint()).toEqual(checkpoint);
    }
    expect(f.counts().writes).toBe(0);
  });
  test("a pinned browser refuses a statement an admin it never pinned signed", async () => {
    const f = await fixture();
    const intruder = await passkeyAdmin(prfOf(4), "intruder", did);
    f.setHeader(
      await record(
        f.key,
        await signedVault(
          f.key,
          contextOf(f.state),
          [f.admin.recipient, intruder.recipient],
          intruder,
          "change",
        ),
      ),
    );
    await expect(unlockVault(f.port)).rejects.toThrow(UNTRUSTED_ACCESS);
    expect(f.checkpoint()).toEqual(savedCheckpoint(f.state));
    expect(f.counts().writes).toBe(0);
  });
  test("an epoch increase is accepted only with a change signed by a pinned admin", async () => {
    const f = await fixture();
    const rotated = new Uint8Array(32).fill(12);
    const context = { ...contextOf(f.state), epoch: 2 };
    f.setHeader(
      await record(rotated, {
        ...f.state,
        epoch: 2,
        access: await createAccess(rotated, context, {
          kind: "create",
          sequence: 1,
          recipients: [f.admin.recipient],
          signer: f.admin,
        }),
      }),
    );
    await expect(unlockVault(f.port)).rejects.toThrow(UNTRUSTED_ACCESS);
    const change = await signedVault(
      rotated,
      context,
      [f.admin.recipient],
      f.admin,
      "change",
      2,
    );
    f.setHeader(await record(rotated, change));
    (await unlockVault(f.port)).runtime.lock();
    expect(f.checkpoint()).toEqual(savedCheckpoint(change));
  });
  test("a browser with no pin trusts its own passkey's statement as created, but not from a cached copy, and anyone else's on first use", async () => {
    const f = await fixture();
    f.setCheckpoint(null);
    (await unlockVault({ ...f.port, cached: true })).runtime.lock();
    expect(f.checkpoint()).toMatchObject({ trust: "tofu" });
    f.setCheckpoint(null);
    (await unlockVault(f.port)).runtime.lock();
    expect(f.checkpoint()).toEqual(savedCheckpoint(f.state));
    const other = await passkeyAdmin(prfOf(8), "other", did);
    f.setHeader(
      await record(
        f.key,
        await signedVault(
          f.key,
          contextOf(f.state),
          [f.admin.recipient, other.recipient],
          other,
        ),
      ),
    );
    f.setCheckpoint(null);
    (await unlockVault(f.port)).runtime.lock();
    expect(f.checkpoint()).toMatchObject({ trust: "tofu" });
  });
  test("another vault under a held pin is refused, and named as this passkey's own start-over only when it signed it", async () => {
    const f = await fixture();
    const elsewhere = { did, vault: crypto.randomUUID(), epoch: 1 };
    const own = await signedVault(
      f.key,
      elsewhere,
      [f.admin.recipient],
      f.admin,
    );
    f.setHeader(await record(f.key, own));
    await expect(unlockVault(f.port)).rejects.toThrow(VAULT_STARTED_OVER);
    const other = await passkeyAdmin(prfOf(8), "other", did);
    f.setHeader(
      await record(
        f.key,
        await signedVault(
          f.key,
          elsewhere,
          [f.admin.recipient, other.recipient],
          other,
        ),
      ),
    );
    await expect(unlockVault(f.port)).rejects.toThrow(VAULT_REPLACED);
    expect(f.checkpoint()).toEqual(savedCheckpoint(f.state));
  });
});

describe("setting up a notepad", () => {
  test("lists the saved recovery file beside the passkey in the first statement, under a key derived from nothing public", async () => {
    const f = await fixture();
    f.setHeader(null);
    f.setCheckpoint(null);
    const setup = await recoveryFor();
    (await unlockVault(f.port, { setup })).runtime.lock();
    expect(f.counts()).toEqual({ evaluations: 1, writes: 1 });
    const written = f.header();
    expect(Object.keys(written).sort()).toEqual([
      "$type",
      "access",
      "accessSalt",
      "blobs",
      "root",
      "version",
    ]);
    expect(written.access).toHaveLength(16);
    const key = await unwrapAccessKey(
      { accessSalt: written.accessSalt, access: written.access },
      prfOf(7),
      "connected",
      did,
    );
    const created = await metadataOf(key, written);
    expect(created).toMatchObject({
      version: 4,
      epoch: 1,
      statement: {
        kind: "create",
        signer: f.admin.recipient.id,
        sequence: 1,
      },
    });
    expect(created.recipients.map(({ kind, role }) => [kind, role])).toEqual(
      expect.arrayContaining([
        ["passkey", "admin"],
        ["recovery", "admin"],
      ]),
    );
    expect(created.recipients).toHaveLength(2);
    expect(f.checkpoint()).toMatchObject({ vault: setup.vault, epoch: 1 });
    // The file alone opens what setup just wrote.
    f.setCheckpoint(null);
    (
      await unlockVault(f.port, { recovery: setup, sessionOnly: true })
    ).runtime.lock();
    expect(f.counts()).toEqual({ evaluations: 1, writes: 1 });
    // Two setups by one passkey share nothing.
    f.setHeader(null);
    f.setCheckpoint(null);
    (await unlockVault(f.port, { setup })).runtime.lock();
    await expect(metadataOf(key, f.header())).rejects.toThrow();
  });
  test("is explicit, and refuses to replace a notepad this browser held or one that exists", async () => {
    const f = await fixture();
    const setup = await recoveryFor();
    await expect(unlockVault(f.port, { setup })).rejects.toThrow(
      "already exists",
    );
    f.setHeader(null);
    for (const options of [{ setup }, {}]) {
      const lost = await unlockVault(f.port, options).catch(
        (error: Error) => error,
      );
      expect(lost).toBeInstanceOf(VaultMissingError);
      expect(lost).toMatchObject({ held: true });
    }
    f.setCheckpoint(null);
    const missing = await unlockVault(f.port).catch((error: Error) => error);
    expect(missing).toBeInstanceOf(VaultMissingError);
    expect(missing).toMatchObject({ held: false });
    expect(f.counts()).toEqual({ evaluations: 0, writes: 0 });
  });
  test("publishes nothing with a recovery file made for another account", async () => {
    const f = await fixture();
    f.setHeader(null);
    f.setCheckpoint(null);
    const setup = await recoveryFor(undefined, "did:plc:other");
    await expect(unlockVault(f.port, { setup })).rejects.toThrow(
      "another vault",
    );
    expect(f.counts().writes).toBe(0);
    expect(f.checkpoint()).toBeNull();
  });
  test("an account that changed under the prompt publishes nothing and wipes the PRF", async () => {
    const f = await fixture();
    f.setHeader(null);
    f.setCheckpoint(null);
    const { evaluatePrf } = f.port;
    f.port.evaluatePrf = async (input) => {
      const answer = await evaluatePrf(input);
      f.signInAs("did:plc:other");
      return answer;
    };
    await expect(
      unlockVault(f.port, { setup: await recoveryFor() }),
    ).rejects.toThrow("Account changed");
    expect(f.handed).toHaveLength(1);
    expect(f.handed[0]?.every((byte) => byte === 0)).toBe(true);
    expect(f.counts().writes).toBe(0);
  });
});

describe("starting over", () => {
  /** A notepad only `other` opens, seen from a browser that never pinned it. */
  async function lockedOut() {
    const f = await fixture();
    const other = await passkeyAdmin(prfOf(8), "other", did);
    const theirs = await record(
      f.key,
      await signedVault(f.key, contextOf(f.state), [other.recipient], other),
    );
    f.setHeader(theirs);
    f.setCheckpoint(null);
    return { f, theirs };
  }
  test("replaces exactly the notepad this passkey can't open, with one it and the saved file open", async () => {
    const { f } = await lockedOut();
    const denied = await unlockVault(f.port).catch((error: Error) => error);
    if (!(denied instanceof NotListedError)) throw denied;
    const recovery = await recoveryFor();
    (
      await unlockVault(f.port, { startOver: { cid: denied.cid, recovery } })
    ).runtime.lock();
    expect(f.checkpoint()).toMatchObject({
      vault: recovery.vault,
      epoch: 1,
      trust: "created",
    });
    (await unlockVault(f.port)).runtime.lock();
    f.setCheckpoint(null);
    (await unlockVault(f.port, { recovery, sessionOnly: true })).runtime.lock();
    await expect(metadataOf(f.key, f.header())).rejects.toThrow();
  });
  test("deletes nothing when the record moved, when this passkey opens it, or when it was an admin here", async () => {
    const { f, theirs } = await lockedOut();
    const recovery = await recoveryFor();
    await expect(
      unlockVault(f.port, { startOver: { cid: "cid-0", recovery } }),
    ).rejects.toThrow("CONFLICT");
    f.setCheckpoint(savedCheckpoint(f.state));
    await expect(
      unlockVault(f.port, { startOver: { cid: f.cid(), recovery } }),
    ).rejects.toThrow(START_OVER_LISTED);
    f.setCheckpoint(null);
    f.connect("other", 8);
    await expect(
      unlockVault(f.port, { startOver: { cid: f.cid(), recovery } }),
    ).rejects.toThrow(START_OVER_LISTED);
    expect(f.header()).toBe(theirs);
    expect(f.counts().writes).toBe(0);
  });
  /** The host answers with a record nothing opens any more. */
  function outdated(f: Awaited<ReturnType<typeof fixture>>): UnlockPort {
    return {
      ...f.port,
      readHeader: async () => {
        throw new VaultOutdatedError(f.cid());
      },
      prepareStartOver: async (cid) => {
        const plan = await f.port.prepareStartOver?.(cid);
        if (!plan) throw new Error("No start-over");
        return { ...plan, replaces: "outdated" };
      },
    };
  }
  /** The pin of a browser that last opened a notepad before pins named their format. */
  function pinWithoutFormat(state: VerifiedVault): Checkpoint {
    const saved = savedCheckpoint(state);
    Reflect.deleteProperty(saved.pinned, "format");
    return { ...saved, vault: crypto.randomUUID() };
  }
  test("a notepad nobody can open any more is named and replaced, with or without a pin from its own time", async () => {
    for (const pinned of [false, true]) {
      const f = await fixture();
      f.setCheckpoint(pinned ? pinWithoutFormat(f.state) : null);
      const port = outdated(f);
      const refused = await unlockVault(port).catch((error) => error);
      expect(refused).toBeInstanceOf(VaultOutdatedError);
      const recovery = await recoveryFor();
      (
        await unlockVault(port, {
          startOver: { cid: refused.cid, recovery },
        })
      ).runtime.lock();
      expect(f.checkpoint()).toMatchObject({ vault: recovery.vault, epoch: 1 });
      expect(f.counts().writes).toBe(1);
    }
  });
  test("a browser that pinned a newer notepad calls such a record a rollback, and replaces nothing", async () => {
    const f = await fixture();
    const port = outdated(f);
    for (const options of [
      undefined,
      { startOver: { cid: f.cid(), recovery: await recoveryFor() } },
    ])
      await expect(unlockVault(port, options)).rejects.toBeInstanceOf(
        VaultRolledBackError,
      );
    expect(f.counts()).toEqual({ evaluations: 0, writes: 0 });
  });
  test("a recovery file of the notepad last opened here can't start the new one", async () => {
    const f = await fixture();
    const saved = pinWithoutFormat(f.state);
    f.setCheckpoint(saved);
    const recovery = { ...(await recoveryFor()), vault: saved.vault };
    await expect(
      unlockVault(outdated(f), { startOver: { cid: f.cid(), recovery } }),
    ).rejects.toThrow("Recovery belongs to another vault");
    expect(f.counts().writes).toBe(0);
  });
  test("a failure after the new notepad was written says it may already be there", async () => {
    const { f } = await lockedOut();
    const port: UnlockPort = {
      ...f.port,
      saveCheckpoint: async () => {
        throw new Error("Storage unavailable");
      },
    };
    await expect(
      unlockVault(port, {
        startOver: { cid: f.cid(), recovery: await recoveryFor() },
      }),
    ).rejects.toBeInstanceOf(ResetUnconfirmedError);
    expect(f.counts().writes).toBe(1);
  });
  test("goes with neither setup nor recovery", async () => {
    const { f } = await lockedOut();
    const recovery = await recoveryFor();
    for (const options of [
      { recovery, setup: recovery },
      { startOver: { cid: f.cid(), recovery }, recovery },
    ])
      await expect(unlockVault(f.port, options)).rejects.toThrow(
        "Choose either",
      );
    expect(f.counts()).toEqual({ evaluations: 0, writes: 0 });
  });
});

describe("a linked device", () => {
  test("opens its slot with its seed and no PRF, never changes access, and stops at a pin it can't follow", async () => {
    const f = await fixture();
    const seed = new Uint8Array(32).fill(3);
    const device = await createSeedRecipient(seed, "device", "Laptop");
    const enrolled = await signedVault(
      f.key,
      contextOf(f.state),
      [f.admin.recipient, device],
      f.admin,
      "change",
      2,
    );
    f.setHeader(await record(f.key, enrolled));
    let checkpoint: CheckpointPolicy | null = linkedCheckpoint(f.state);
    let recipientId = device.id;
    const port: SeedUnlockPort = {
      current: () => ({ did, recipientId, sessionVersion: 1 }),
      checkpoint: async () => checkpoint,
      saveCheckpoint: async (value) => {
        checkpoint = value;
      },
      readHeader: f.port.readHeader,
      forget: f.port.forget,
      runtime: (session) => localRuntime(session),
    };
    const header = f.header();
    (await unlockVaultWithSeed(port, seed)).runtime.lock();
    expect(f.header()).toBe(header);
    expect(f.counts()).toEqual({ evaluations: 0, writes: 0 });
    expect(checkpoint).toEqual(linkedCheckpoint(enrolled));
    // FN1: a first-use pin hands over a first-use pin.
    expect(linkedCheckpoint({ ...enrolled, trust: "tofu" }).trust).toBe("tofu");
    const stranger = new Uint8Array(32).fill(4);
    await expect(unlockVaultWithSeed(port, stranger)).rejects.toThrow(
      "Vault recipient changed",
    );
    recipientId = (await createSeedRecipient(stranger, "agent")).id;
    await expect(unlockVaultWithSeed(port, stranger)).rejects.toBeInstanceOf(
      AccessRemovedError,
    );
    expect(f.forgotten).toEqual(["removed"]);
    recipientId = device.id;
    const intruder = await passkeyAdmin(prfOf(4), "intruder", did);
    f.setHeader(
      await record(
        f.key,
        await signedVault(
          f.key,
          contextOf(f.state),
          [f.admin.recipient, device, intruder.recipient],
          intruder,
          "change",
        ),
      ),
    );
    await expect(unlockVaultWithSeed(port, seed)).rejects.toBeInstanceOf(
      RelinkRequiredError,
    );
    f.setHeader(await record(f.key, enrolled));
    checkpoint = null;
    await expect(unlockVaultWithSeed(port, seed)).rejects.toThrow(
      "isn't pinned",
    );
    f.setHeader(null);
    await expect(unlockVaultWithSeed(port, seed)).rejects.toBeInstanceOf(
      VaultMissingError,
    );
  });
});

test("a key another account's vault uses opens nothing here", async () => {
  const f = await fixture();
  const key = await createVaultKey();
  const { state } = await passkeyVault(
    key,
    "did:plc:other",
    prfOf(7),
    "connected",
  );
  f.setHeader(await encryptedHeader(key, state, "did:plc:other"));
  f.setCheckpoint(null);
  await expect(unlockVault(f.port)).rejects.toBeInstanceOf(NotListedError);
});
