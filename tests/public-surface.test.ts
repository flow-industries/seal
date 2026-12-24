// biome-ignore-all lint/plugin: Adversarial public-surface qualification must inspect arbitrary encodings and deliberately mutate invalid fixtures.
import { describe, expect, test } from "bun:test";
import {
  type AccessMetadata,
  createSeedRecipient,
  passkeyAdmin,
} from "../src/crypto/access.ts";
import {
  CHUNK_BYTES,
  decryptContainerRoot,
  encryptContainerJournal,
  MAX_BASE_BYTES,
  MAX_CHUNKS,
} from "../src/crypto/container.ts";
import { ACCESS_SLOTS } from "../src/crypto/slots.ts";
import { blobCid } from "../src/note/vault.ts";
import { sealedContainer } from "./container-fixture.ts";
import {
  assertFreshPublication,
  assertJournalPublication,
  assertQualifiedSnapshot,
  assertSameBucketSurface,
  inspectVaultRecord,
  type PublicSnapshot,
} from "./public-surface-model.ts";
import { signedVault } from "./unlock-fixture.ts";

const did = "did:plc:publicsurfacequalification";
const key = crypto.getRandomValues(new Uint8Array(32));
async function fixture(
  noteCount: number,
  passkeys: number,
): Promise<PublicSnapshot> {
  const admins = await Promise.all(
    Array.from({ length: passkeys }, (_, index) =>
      passkeyAdmin(
        crypto.getRandomValues(new Uint8Array(32)),
        `credential-${index}`,
        did,
      ),
    ),
  );
  const [signer] = admins;
  if (!signer) throw new Error("A vault needs a passkey");
  const context = { did, vault: crypto.randomUUID(), epoch: 1 };
  const { access } = await signedVault(
    key,
    context,
    admins.map(({ recipient }) => recipient),
    signer,
  );
  const bytes = new TextEncoder().encode(
    JSON.stringify(
      Array.from({ length: noteCount }, (_, index) => ({
        path: `private-folder-${index}/private-note.md`,
        source: `# Private note ${index}`,
        attachments: index ? ["private-image.png"] : [],
      })),
    ),
  );
  const sealed = await sealedContainer(
    key,
    context,
    bytes,
    access.metadata,
    noteCount,
  );
  const cids = [await blobCid(sealed.chunk)];
  return {
    record: {
      $type: "industries.flow.note.vault",
      version: 3,
      ...access.header,
      root: sealed.root,
      blobs: cids.map((cid) => ({
        $type: "blob",
        ref: { $link: cid },
        mimeType: "application/octet-stream",
        size: CHUNK_BYTES,
      })),
    },
    listedBlobCids: cids,
    listedBlobSizes: cids.map(() => CHUNK_BYTES),
    reachableBlobSizes: cids.map(() => CHUNK_BYTES),
    noteCollections: ["industries.flow.note.vault"],
    noteRecordUris: [`at://${did}/industries.flow.note.vault/vault`],
    car: { roots: 1, blocks: [] },
  };
}

/** A root naming as many chunks as a vault can have, over a journal of nothing. */
async function largestRoot(
  context: { did: string; vault: string; epoch: number },
  metadata: AccessMetadata,
) {
  const digest = () =>
    Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString(
      "base64url",
    );
  const journal = await encryptContainerJournal(
    key,
    context,
    {
      generation: digest(),
      byteLength: MAX_BASE_BYTES,
      chunkCount: MAX_CHUNKS - 1,
      chunkHashes: Array.from({ length: MAX_CHUNKS - 1 }, digest),
    },
    { plaintext: new Uint8Array(), entries: 0, compactAt: 1024 },
    metadata,
  );
  const manifest = await decryptContainerRoot(key, { did }, journal.root);
  return { journal, manifest };
}

describe("public observation regression checks", () => {
  test("one and 100 notes with one and three credentials share the same public shape", async () => {
    const a = await fixture(1, 1);
    const b = await fixture(100, 3);
    assertSameBucketSurface(a, b);
    assertFreshPublication(a.record, b.record);
  });
  test("the largest record, with every slot taken and every chunk used, fits what hosts accept", async () => {
    const recipients = await Promise.all(
      Array.from({ length: ACCESS_SLOTS - 1 }, (_, index) =>
        createSeedRecipient(
          new Uint8Array(32).fill(index + 1),
          "device",
          "é".repeat(64),
        ),
      ),
    );
    const admin = await passkeyAdmin(key, "credential", did);
    const context = { did, vault: crypto.randomUUID(), epoch: 1 };
    const { access } = await signedVault(
      key,
      context,
      [admin.recipient, ...recipients],
      admin,
    );
    const metadata: AccessMetadata = {
      ...access.metadata,
      link: {
        recipient: admin.recipient.id,
        sealed: "A".repeat(1558),
        trust: "handed",
      },
    };
    const { journal, manifest } = await largestRoot(context, metadata);
    expect(manifest.metadata).toEqual(metadata);
    const record = {
      $type: "industries.flow.note.vault",
      version: 3,
      ...access.header,
      root: journal.root,
      blobs: Array.from({ length: MAX_CHUNKS }, (_, index) => ({
        $type: "blob",
        ref: { $link: `b${"a".repeat(55)}${String(index).padStart(3, "0")}` },
        mimeType: "application/octet-stream",
        size: CHUNK_BYTES,
      })),
    };
    // The reference PDS refuses a JSON body over 150 KiB, and the put adds about 400 bytes around the record.
    expect(JSON.stringify(record).length).toBeLessThan(150 * 1024 - 1024);
  });
  test("rejects extra fields, extra records, v1 collections, off-size blobs and duplicate chunks", async () => {
    const original = await fixture(1, 1);
    const mutations: ((snapshot: PublicSnapshot) => void)[] = [
      (s) => {
        (s.record as Record<string, unknown>).noteCount = 1;
      },
      (s) => {
        s.noteRecordUris.push(`at://${did}/industries.flow.note.vault/debug`);
      },
      (s) => {
        s.noteCollections.push("game.flow.note.item");
      },
      (s) => {
        s.reachableBlobSizes[0] = CHUNK_BYTES - 1;
      },
      (s) => {
        s.listedBlobSizes[0] = CHUNK_BYTES - 1;
      },
      (s) => {
        const r = s.record as { blobs: unknown[] };
        r.blobs.push(r.blobs[0]);
      },
      (s) => {
        const r = s.record as { access: unknown[] };
        r.access.pop();
      },
    ];
    for (const mutate of mutations) {
      const snapshot = structuredClone(original);
      mutate(snapshot);
      expect(() => assertQualifiedSnapshot(snapshot)).toThrow();
    }
  });
  test("rejects slot and chunk reuse even when sizes match", async () => {
    const before = await fixture(1, 1);
    const after = await fixture(1, 1);
    const reused = structuredClone(after.record) as { access: unknown[] };
    reused.access[0] = (before.record as { access: unknown[] }).access[0];
    expect(() => assertFreshPublication(before.record, reused)).toThrow();
    expect(() =>
      assertFreshPublication(before.record, before.record),
    ).toThrow();
    const wrongBucket = structuredClone(after.record) as { blobs: unknown[] };
    wrongBucket.blobs = [
      ...wrongBucket.blobs,
      ...wrongBucket.blobs,
      ...wrongBucket.blobs,
    ];
    expect(() => inspectVaultRecord(wrongBucket)).toThrow();
  });
  test("a journal publication changes only the last blob and the root", async () => {
    const base = await fixture(1, 1);
    const record = base.record as {
      blobs: { ref: { $link: string } }[];
      root: { nonce: string };
    };
    const journaled = structuredClone(record);
    const chunks = [
      ...record.blobs,
      ...record.blobs.map((blob, index) => ({
        ...blob,
        ref: { $link: `b${"a".repeat(63)}${index}` },
      })),
    ];
    record.blobs = chunks;
    journaled.blobs = [
      ...chunks.slice(0, -1),
      { ...chunks[1], ref: { $link: `b${"c".repeat(64)}` } },
    ];
    journaled.root = { ...record.root, nonce: "Z".repeat(16) };
    assertJournalPublication(record, journaled);
    expect(() => assertJournalPublication(record, record)).toThrow();
    const rewritten = structuredClone(journaled);
    rewritten.blobs[0] = { ...chunks[1], ref: { $link: `b${"d".repeat(64)}` } };
    expect(() => assertJournalPublication(record, rewritten)).toThrow();
  });
});
