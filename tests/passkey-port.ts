import Dexie, { type Table } from "dexie";
import type { VaultAccessView } from "../src/app/runtime.ts";
import { synchronizedRuntime } from "../src/app/synchronized-runtime.ts";
import type {
  Checkpoint,
  UnlockPort,
  VerifiedVault,
} from "../src/app/unlock.ts";
import type { VaultAccess } from "../src/crypto/access.ts";
import { SyncFailure } from "../src/sync/records.ts";
import {
  VaultTransport,
  type VaultTransportRpc,
} from "../src/sync/vault-transport.ts";

/**
 * Where a browser keeps its pin, in the IndexedDB that
 * `Dexie.dependencies.indexedDB` names when a port opens: switching that
 * factory switches browsers.
 */
class PinDatabase extends Dexie {
  checkpoints!: Table<Checkpoint & { id: string }, string>;
  constructor() {
    super("seal-test-pins");
    this.version(1).stores({ checkpoints: "id" });
  }
}

export interface PasskeyPortOptions {
  did: string;
  credentialId: string;
  rpc: VaultTransportRpc;
  prf: () => Uint8Array;
  devices?: {
    list(): Promise<{ id: string; recipientId: string }[]>;
    revoke(id: string): Promise<void>;
  };
}

/** Who can open a vault, for the access list. */
export const accessView = (
  access: VaultAccess,
  owner: Omit<VaultAccessView, "recipients">,
): VaultAccessView => ({ ...owner, recipients: access.metadata.recipients });

/**
 * A passkey browser's unlock port, as an app builds one over NOTE: the pin
 * lives in this browser's IndexedDB, a newer statement a sync accepts moves
 * it forward and keeps the trust it earned, and every write goes through
 * `rpc`. It holds no offline cache.
 */
export function passkeyPort(options: PasskeyPortOptions): UnlockPort & {
  transport(key: Uint8Array, state: VerifiedVault): VaultTransport;
} {
  const { did, rpc } = options;
  const database = new PinDatabase();
  const transport = (key: Uint8Array, state: VerifiedVault) =>
    new VaultTransport(rpc, {
      key,
      did,
      ...state,
      async onPinned({ pinned }) {
        const pins = new PinDatabase();
        try {
          await pins.checkpoints
            .where({ id: did })
            .and(
              (saved) =>
                saved.vault === state.vault && saved.epoch === state.epoch,
            )
            .modify({ pinned });
        } finally {
          pins.close();
        }
      },
    });
  async function write<T>(
    key: Uint8Array,
    state: VerifiedVault,
    run: (writer: VaultTransport) => Promise<T>,
  ): Promise<T> {
    const writer = transport(key, state);
    try {
      return await run(writer);
    } finally {
      writer.stop();
    }
  }
  return {
    dispose: () => database.close(),
    current: () => ({ did, sessionVersion: 0 }),
    async checkpoint() {
      const saved = await database.checkpoints.get(did);
      if (!saved) return null;
      const { id: _, ...checkpoint } = saved;
      return checkpoint;
    },
    async saveCheckpoint(checkpoint) {
      await database.checkpoints.put({ id: did, ...checkpoint });
    },
    async readHeader() {
      const stored = await rpc.read();
      return stored && { header: stored.value, cid: stored.cid };
    },
    async publish(key, state, expectedCid) {
      await write(key, state, (writer) =>
        expectedCid === null
          ? writer.writeSnapshot([], null)
          : writer.resealRoot(expectedCid),
      );
    },
    async rekey(from, to, expectedCid, reencrypt) {
      const previous = await write(from.key, from.state, (reader) =>
        reader.readSnapshot(),
      );
      if (previous.cid !== expectedCid)
        throw new SyncFailure("conflict", "Vault changed during re-key");
      const rekeyed = await reencrypt(previous.entries);
      await write(to.key, to.state, (writer) =>
        writer.writeSnapshot(rekeyed, expectedCid),
      );
      return rekeyed;
    },
    async revokeDevices(recipientIds) {
      const { devices } = options;
      for (const device of (await devices?.list()) ?? [])
        if (
          "except" in recipientIds
            ? !recipientIds.except.includes(device.recipientId)
            : recipientIds.includes(device.recipientId)
        )
          await devices?.revoke(device.id);
    },
    async prepareStartOver(cid) {
      const stored = await rpc.read();
      if (stored?.cid !== cid)
        throw new SyncFailure("conflict", "Vault changed before a start-over");
      return {
        replaces: stored.value,
        async publish(key, state) {
          await write(key, state, (writer) => writer.writeSnapshot([], cid));
        },
      };
    },
    evaluatePrf: async () => ({
      credentialId: options.credentialId,
      prf: options.prf(),
    }),
    transport,
    runtime: (session, key, state) => {
      const adapter = transport(key, state);
      const runtime = synchronizedRuntime(session, async () => adapter);
      return {
        ...runtime,
        access: () =>
          accessView(adapter.currentAccess(), {
            did,
            vault: state.vault,
            self: state.ownRecipient.id,
            canChange: state.trust !== "tofu",
          }),
        lock() {
          adapter.stop();
          runtime.lock();
        },
      };
    },
  };
}
