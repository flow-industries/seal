/**
 * NOTE's server and the account's host with their insides exposed, for this
 * package's own tests. Plugins use `./index.ts`, whose types are the
 * supported surface. Synthetic keys only; nothing here is for production.
 */
import sodium from "libsodium-wrappers-sumo";
import { localRuntime } from "../app/local-runtime.ts";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import type { NoteRuntime } from "../app/runtime.ts";
import { synchronizedRuntime } from "../app/synchronized-runtime.ts";
import {
  addVaultRecipient,
  type CheckpointPolicy,
  savedCheckpoint,
  signedState,
  type UnlockPort,
  unlockVault,
} from "../app/unlock.ts";
import {
  nextSequence,
  passkeyAdmin,
  seedRecipientFromKeys,
  type VaultRecipient,
} from "../crypto/access.ts";
import { CHUNK_BYTES } from "../crypto/container.ts";
import {
  deviceAuthorizeMessage,
  normalizeUserCode,
  typedPairingCode,
} from "../crypto/link.ts";
import type { LinkPrompt } from "../device/client.ts";
import { type DeviceRequest, NoteError, vaultUri } from "../note/types.ts";
import { blobCid } from "../note/vault.ts";
import {
  readVerifiedVaultRoot,
  type StoredVault,
  type VaultRecord,
  VaultTransport,
  type VaultTransportRpc,
} from "../sync/vault-transport.ts";

/** The account every fake here serves. */
export const TEST_DID = "did:plc:devicee2e";
/** The NOTE origin to pass as `DeviceOptions.host`. */
export const TEST_HOST = "https://note.example";
/** The host that account's vault lives on. */
export const TEST_PDS = "https://pds.example";
/** The vault record's AT URI for `TEST_DID`, as the host answers it. */
export const TEST_VAULT_URI = vaultUri(TEST_DID);
const did = TEST_DID;
const refuse = (code: string, status: number) =>
  Response.json({ code }, { status });

interface LinkRequest {
  userCode: string;
  body: DeviceRequest;
  deviceId?: string;
  redeemed?: boolean;
}
/**
 * NOTE's server, the did:plc directory and the account's host, in memory
 * behind one `fetch`. A device's writes follow the server's rule:
 * compare-and-swap, then `accessSalt` and `access` byte-identical to the
 * record they replace.
 */
export function fakeNote(app: VaultApp = NOTE_APP) {
  const uri = vaultUri(did, app);
  let record: StoredVault | null = null;
  let commits = 0;
  let connected = true;
  const blobs = new Map<string, Uint8Array>();
  const requests = new Map<string, LinkRequest>();
  const tokens = new Map<string, string>();
  const refreshes = new Map<string, string>();
  const violations: string[] = [];
  const authorized: DeviceRequest[] = [];
  const reads: string[] = [];
  function put(value: VaultRecord, swapRecord: string | null, device: boolean) {
    if (value.$type !== app.collection) return refuse("INVALID_BODY", 400);
    if (swapRecord !== (record?.cid ?? null)) return refuse("CONFLICT", 409);
    if (
      device &&
      (!record ||
        record.value.accessSalt !== value.accessSalt ||
        JSON.stringify(record.value.access) !== JSON.stringify(value.access))
    ) {
      violations.push("device rewrote access");
      return refuse("ACCESS_CHANGE_FORBIDDEN", 403);
    }
    record = { uri, cid: `cid-${++commits}`, value: structuredClone(value) };
    return Response.json({ uri, cid: record.cid });
  }
  async function upload(bytes: Uint8Array) {
    if (bytes.length !== CHUNK_BYTES) return refuse("INVALID_BODY", 400);
    const cid = await blobCid(bytes);
    blobs.set(cid, bytes.slice());
    return Response.json({
      blob: {
        $type: "blob",
        ref: { $link: cid },
        mimeType: "application/octet-stream",
        size: CHUNK_BYTES,
      },
    });
  }
  async function answer(response: Response) {
    const body = await response.json();
    if (!response.ok) throw new NoteError(body.code, response.status);
    return body;
  }
  const browserRpc: VaultTransportRpc = {
    read: async () => structuredClone(record),
    put: async (value, swapRecord) => answer(put(value, swapRecord, false)),
    upload: async (bytes) => answer(await upload(bytes)),
    download: async (cid) => {
      const bytes = blobs.get(cid);
      if (!bytes) throw new NoteError("PDS_UNAVAILABLE", 404);
      return bytes.slice();
    },
  };
  function issue(deviceId: string) {
    const accessToken = `${app.tokens.access}${crypto.randomUUID()}`;
    const refreshToken = `${app.tokens.refresh}${crypto.randomUUID()}`;
    tokens.set(accessToken, deviceId);
    refreshes.set(refreshToken, deviceId);
    return Response.json({
      accessToken,
      refreshToken,
      expiresIn: 900,
      deviceId,
      did,
    });
  }
  async function authorize(body: DeviceRequest) {
    authorized.push(body);
    await sodium.ready;
    const decode = (value: string) =>
      sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
    if (
      !sodium.crypto_sign_verify_detached(
        decode(body.proof),
        deviceAuthorizeMessage(body),
        decode(body.signPublicKey),
      )
    )
      return refuse("PROOF_INVALID", 400);
    const deviceCode = `${app.tokens.deviceCode}${crypto.randomUUID()}`;
    const userCode = "BCDF-GHJK";
    requests.set(deviceCode, { userCode, body });
    return Response.json({ deviceCode, userCode, interval: 1, expiresIn: 600 });
  }
  function redeem(deviceCode: string) {
    const pending = requests.get(deviceCode);
    if (!pending || pending.redeemed) return refuse("INVALID_GRANT", 400);
    if (!pending.deviceId) return refuse("AUTHORIZATION_PENDING", 400);
    pending.redeemed = true;
    return issue(pending.deviceId);
  }
  function refresh(refreshToken: string) {
    const deviceId = refreshes.get(refreshToken);
    refreshes.delete(refreshToken);
    return deviceId ? issue(deviceId) : refuse("INVALID_GRANT", 400);
  }
  function revokeDevice(deviceId: string | undefined) {
    for (const issued of [tokens, refreshes])
      for (const [token, holder] of issued)
        if (holder === deviceId) issued.delete(token);
    return Response.json({});
  }
  function publicRead(url: URL) {
    reads.push(url.pathname);
    if (url.pathname === "/xrpc/com.atproto.repo.getRecord")
      return record && url.searchParams.get("collection") === app.collection
        ? Response.json(record)
        : Response.json({ error: "RecordNotFound" }, { status: 400 });
    const bytes = blobs.get(url.searchParams.get("cid") ?? "");
    return bytes
      ? new Response(bytes.slice())
      : Response.json({ error: "BlobNotFound" }, { status: 404 });
  }
  async function noteApi(path: string, init: RequestInit): Promise<Response> {
    if (path === "/api/devices/authorize")
      return authorize(JSON.parse(String(init.body)));
    if (path === "/api/devices/token")
      return redeem(JSON.parse(String(init.body)).deviceCode);
    if (path === "/api/devices/refresh")
      return refresh(JSON.parse(String(init.body)).refreshToken);
    const token = new Headers(init.headers).get("Authorization") ?? "";
    const deviceId = tokens.get(token.slice("Bearer ".length));
    if (!deviceId) return refuse("SIGN_IN_REQUIRED", 401);
    if (path === "/api/devices/revoke") return revokeDevice(deviceId);
    if (!connected) return refuse("RECONNECT_REQUIRED", 403);
    if (path === "/api/vault/record") {
      const { record: value, swapRecord } = JSON.parse(String(init.body));
      return put(value, swapRecord, true);
    }
    if (path === "/api/vault/blob")
      // SAFETY: the device client posts each chunk as raw bytes.
      return upload(new Uint8Array(init.body as ArrayBuffer));
    return refuse("NOT_FOUND", 404);
  }
  async function fetch(url: string, init: RequestInit): Promise<Response> {
    init.signal?.throwIfAborted();
    const target = new URL(url);
    if (target.origin === TEST_HOST) return noteApi(target.pathname, init);
    if (target.origin === TEST_PDS) return publicRead(target);
    if (url === `https://plc.directory/${did}`)
      return Response.json({
        id: did,
        service: [
          {
            id: "#atproto_pds",
            type: "AtprotoPersonalDataServer",
            serviceEndpoint: TEST_PDS,
          },
        ],
      });
    return refuse("NOT_FOUND", 404);
  }
  function waiting(userCode: string) {
    for (const pending of requests.values())
      if (
        normalizeUserCode(pending.userCode) === normalizeUserCode(userCode) &&
        !pending.deviceId
      )
        return pending;
    throw new NoteError("DEVICE_CODE_INVALID", 404);
  }
  return {
    app,
    fetch,
    browserRpc,
    violations,
    /** Everything NOTE received at `authorize`. */
    authorized,
    /** The path of every public read, in order. */
    reads,
    record: () => record,
    /** Every device is unlinked: their tokens stop and refreshes are refused. */
    revokeAll() {
      tokens.clear();
      refreshes.clear();
    },
    /** Withdraws or restores NOTE's permission to save for the account, as the person can at their host. */
    setConnected(value: boolean) {
      connected = value;
    },
    lookup: (userCode: string) => waiting(userCode).body,
    approve(userCode: string) {
      const deviceId = crypto.randomUUID();
      waiting(userCode).deviceId = deviceId;
      return deviceId;
    },
  };
}

export type FakeNote = ReturnType<typeof fakeNote>;

/** The approving browser: a passkey port that publishes through the browser session, as a passkey app does. Its new vault also lists `admins`. */
export async function adminBrowser(
  note: FakeNote,
  admins: readonly VaultRecipient[] = [],
) {
  const { app } = note;
  const key = new Uint8Array(32).fill(9);
  const prf = new Uint8Array(32).fill(7);
  const admin = await passkeyAdmin(prf, "connected", did);
  const state = await signedState(
    key,
    { did, vault: crypto.randomUUID(), epoch: 1 },
    {
      kind: "create",
      sequence: 1,
      recipients: [admin.recipient, ...admins],
      signer: admin,
    },
    "created",
  );
  const created = new VaultTransport(note.browserRpc, {
    app,
    key,
    did,
    ...state,
  });
  await created.writeSnapshot([], null);
  created.stop();
  let checkpoint: CheckpointPolicy | null = savedCheckpoint(state);
  const port: UnlockPort = {
    app,
    current: () => ({ did, sessionVersion: 1 }),
    checkpoint: async () => checkpoint,
    saveCheckpoint: async (value) => {
      checkpoint = value;
    },
    readHeader: async () => {
      const current = note.record();
      return current ? { header: current.value, cid: current.cid } : null;
    },
    publish: async (publishedKey, published, expectedCid) => {
      const reader = new VaultTransport(note.browserRpc, {
        app,
        key: publishedKey,
        did,
        ...published,
        pinned: null,
      });
      const previous = await reader.readSnapshot();
      reader.stop();
      if (previous?.cid !== expectedCid)
        throw new Error("Vault changed during recovery");
      const writer = new VaultTransport(note.browserRpc, {
        app,
        key: publishedKey,
        did,
        ...published,
      });
      await writer.writeSnapshot(previous.entries, expectedCid);
      writer.stop();
    },
    evaluatePrf: async () => ({
      credentialId: "connected",
      prf: prf.slice(),
    }),
    runtime: (session) => localRuntime(session),
  };
  return { note, key, port, state, admin };
}
export type AdminBrowser = Awaited<ReturnType<typeof adminBrowser>>;

/**
 * Approves the device showing `prompt` from the admin's browser, as the
 * link page does: it looks the request up, types the pairing code, and
 * publishes the change that lists the device with its handoff.
 */
export async function approveLink(admin: AdminBrowser, prompt: LinkPrompt) {
  const pending = admin.note.lookup(prompt.userCode);
  await addVaultRecipient(admin.port, {
    recipient: await seedRecipientFromKeys(
      "device",
      pending.boxPublicKey,
      pending.signPublicKey,
      pending.label,
    ),
    link: {
      secret: typedPairingCode(prompt.pairingCode),
      commitment: pending.commitment,
      approve: async () => admin.note.approve(prompt.userCode),
      revoke: async () => {},
    },
    confirm: async () => {},
  });
}

/**
 * The admin's own notepad over the same vault, syncing with the fake host,
 * so a test can write passkey-signed notes for a device to read, and read
 * back what the device wrote. Call `lock()` when done.
 */
export async function openAdminVault(
  admin: AdminBrowser,
): Promise<NoteRuntime & Required<Pick<NoteRuntime, "sync" | "files">>> {
  let runtime: ReturnType<typeof synchronizedRuntime> | undefined;
  await unlockVault({
    ...admin.port,
    runtime(session, key, state) {
      runtime = synchronizedRuntime(
        session,
        async () =>
          new VaultTransport(admin.note.browserRpc, {
            app: admin.note.app,
            key,
            did,
            ...state,
          }),
      );
      return runtime;
    },
  });
  if (!runtime) throw new Error("Vault locked");
  return runtime;
}

/**
 * The admin re-signs access listing every admin but no device or agent, and
 * republishes the vault's notes under it, so each linked device loses its
 * slot: its next open throws `AccessRemovedError` and a running one locks
 * on its next sync. A real removal also re-keys the vault and revokes the
 * device's tokens; call `note.revokeAll()` for the second.
 */
export async function dropDevices(admin: AdminBrowser): Promise<void> {
  const current = admin.note.record();
  if (!current) throw new Error("Missing vault");
  const { manifest, metadata } = await readVerifiedVaultRoot(
    admin.key,
    did,
    current.value,
  );
  const { app } = admin.note;
  const reader = new VaultTransport(admin.note.browserRpc, {
    app,
    key: admin.key,
    did,
    ...admin.state,
  });
  const snapshot = await reader.readSnapshot();
  reader.stop();
  if (!snapshot) throw new Error("Missing vault");
  const state = await signedState(
    admin.key,
    { did, vault: manifest.vault, epoch: manifest.epoch },
    {
      kind: "change",
      sequence: nextSequence(metadata, null),
      recipients: metadata.recipients.filter(
        (recipient) => recipient.role === "admin",
      ),
      signer: admin.admin,
    },
    "created",
  );
  const writer = new VaultTransport(admin.note.browserRpc, {
    app,
    key: admin.key,
    did,
    ...state,
  });
  await writer.writeSnapshot(snapshot.entries, snapshot.cid);
  writer.stop();
  await admin.port.saveCheckpoint(savedCheckpoint(state));
}

/** A credential or checkpoint store in memory, as a plugin's keychain would hold it. */
export function memoryStore<T>() {
  let value: T | null = null;
  return {
    read: async () => (value === null ? null : structuredClone(value)),
    write: async (next: T) => {
      value = structuredClone(next);
    },
  };
}
