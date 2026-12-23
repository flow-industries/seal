import type { VerifiedVault } from "../src/app/unlock.ts";
import {
  type AccessContext,
  type AccessSigner,
  acceptAccess,
  createAccess,
  passkeyAdmin,
  type StatementKind,
  type VaultRecipient,
} from "../src/crypto/access.ts";
import { CHUNK_BYTES, type JsonValue } from "../src/crypto/container.ts";
import type { AccessHeader } from "../src/crypto/slots.ts";
import { NoteError, VAULT_COLLECTION, vaultUri } from "../src/note/types.ts";
import { encodeSnapshot } from "../src/sync/vault-snapshot.ts";
import type {
  StoredVault,
  VaultRecord,
  VaultTransportRpc,
} from "../src/sync/vault-transport.ts";
import { sealedContainer } from "./container-fixture.ts";

/** A record over `header` and whatever `metadata` a key holder puts in its root, with one placeholder chunk. */
export async function recordOver(
  key: Uint8Array,
  context: AccessContext,
  header: AccessHeader,
  metadata: JsonValue,
): Promise<VaultRecord> {
  const { root } = await sealedContainer(
    key,
    context,
    encodeSnapshot([]),
    metadata,
  );
  return {
    $type: VAULT_COLLECTION,
    version: 2,
    ...header,
    root,
    blobs: [
      {
        $type: "blob",
        ref: { $link: "chunk" },
        mimeType: "application/octet-stream",
        size: CHUNK_BYTES,
      },
    ],
  };
}

/** The record `state` describes, as the transport publishes it, with one placeholder chunk. */
export const encryptedHeader = (
  key: Uint8Array,
  { vault, epoch, access }: Pick<VerifiedVault, "vault" | "epoch" | "access">,
  did: string,
): Promise<VaultRecord> =>
  recordOver(key, { did, vault, epoch }, access.header, access.metadata);

/** A verified state whose access `signer` signed, as the browser that signed it holds it; `ownRecipient` is the signer's. */
export async function signedVault(
  key: Uint8Array,
  context: AccessContext,
  recipients: readonly VaultRecipient[],
  signer: AccessSigner,
  kind: StatementKind = "create",
  sequence = 1,
): Promise<VerifiedVault> {
  const access = await createAccess(key, context, {
    kind,
    sequence,
    recipients,
    signer,
  });
  return {
    vault: context.vault,
    epoch: context.epoch,
    access,
    pinned: await acceptAccess(access.metadata, context, null),
    ownRecipient: {
      id: signer.recipient.id,
      boxPublicKey: signer.recipient.boxPublicKey,
    },
    trust: "created",
  };
}

/** A new vault created by the passkey with this PRF and credential. */
export async function passkeyVault(
  key: Uint8Array,
  did: string,
  prf: Uint8Array,
  credentialId: string,
  vault: string = crypto.randomUUID(),
) {
  const admin = await passkeyAdmin(prf, credentialId, did);
  const state = await signedVault(
    key,
    { did, vault, epoch: 1 },
    [admin.recipient],
    admin,
  );
  return { admin, state };
}

/**
 * NOTE's server over a PDS's one vault record and its blobs, in memory, as
 * the browser session sees them. `device` is the same vault written with a
 * device token: compare-and-swap, then access byte-identical to the record
 * it replaces.
 */
export function memoryPds(owner: string) {
  const uri = vaultUri(owner);
  let stored: StoredVault | null = null;
  let commits = 0;
  let conflicts = 0;
  let puts = 0;
  let downloads = 0;
  let beforePut: (() => Promise<void>) | null = null;
  const blobs = new Map<string, Uint8Array>();
  const violations: (string | null)[] = [];
  const writer = (device: boolean): VaultTransportRpc => ({
    read: async () => structuredClone(stored),
    async put(record, swapRecord) {
      puts++;
      const run = beforePut;
      if (run) await run();
      if ((stored?.cid ?? null) !== swapRecord) {
        conflicts++;
        throw new NoteError("CONFLICT", 409);
      }
      if (
        device &&
        (stored?.value.accessSalt !== record.accessSalt ||
          JSON.stringify(stored.value.access) !== JSON.stringify(record.access))
      ) {
        violations.push(swapRecord);
        throw new NoteError("ACCESS_CHANGE_FORBIDDEN", 403);
      }
      stored = {
        cid: `cid-${++commits}`,
        uri,
        value: structuredClone(record),
      };
      return { cid: stored.cid, uri };
    },
    async upload(bytes) {
      const cid = `blob-${blobs.size}`;
      blobs.set(cid, bytes.slice());
      return {
        blob: {
          $type: "blob",
          ref: { $link: cid },
          mimeType: "application/octet-stream",
          size: CHUNK_BYTES,
        },
      };
    },
    async download(cid) {
      downloads++;
      const bytes = blobs.get(cid);
      if (!bytes) throw new NoteError("PDS_UNAVAILABLE", 404);
      return bytes.slice();
    },
  });
  return {
    rpc: writer(false),
    device: writer(true),
    blobs,
    /** The CID each refused device write expected, for writes that touched access. */
    violations,
    get stored() {
      return stored;
    },
    get commits() {
      return commits;
    },
    get conflicts() {
      return conflicts;
    },
    get puts() {
      return puts;
    },
    get uploads() {
      return blobs.size;
    },
    get downloads() {
      return downloads;
    },
    /** Runs once before the next put is judged. */
    duringPut(run: () => Promise<void>) {
      beforePut = () => {
        beforePut = null;
        return run();
      };
    },
    /** Holds the next `count` puts until all of them arrived, so each read the same record. */
    holdPuts(count: number) {
      const { promise, resolve } = Promise.withResolvers<void>();
      let waiting = count;
      beforePut = () => {
        waiting--;
        if (waiting === 0) {
          beforePut = null;
          resolve();
        }
        return promise;
      };
    },
  };
}
