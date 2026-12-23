import { expect, setSystemTime, spyOn, test } from "bun:test";
import { deviceVaultRpc, pollDeviceTokens, revokeOwnDevice } from "./device.ts";
import {
  type DeviceCredentialStore,
  type DeviceCredentials,
  NoteError,
  type NoteFetch,
} from "./types.ts";
import { blobCid } from "./vault.ts";

const did = "did:plc:device";
const host = "https://note.example";
const pds = "https://pds.example";
const codeOf = (run: Promise<unknown>) =>
  run.then(
    () => null,
    (error) => (error instanceof NoteError ? error.code : error),
  );
interface ServerState {
  /** The access tokens it takes. */
  valid: Set<string>;
  /** What it answers a refresh with, when it refuses. */
  refusal: Response | null;
  down: boolean;
}
/** A linked device, NOTE's server knowing `valid` tokens, and the account's host. */
function linked(expiresIn = 900_000, renewedDid = did) {
  let stored: DeviceCredentials = {
    accessToken: "fnd_0",
    refreshToken: "fndr_0",
    accessExpiresAt: Date.now() + expiresIn,
    deviceId: "device",
    did,
  };
  let refreshes = 0;
  const state: ServerState = {
    valid: new Set(["fnd_0"]),
    refusal: null,
    down: false,
  };
  const store: DeviceCredentialStore = {
    read: async () => ({ ...stored }),
    write: async (next) => {
      stored = next;
    },
  };
  const seen: string[] = [];
  const fetch: NoteFetch = async (url, init) => {
    const { origin, pathname } = new URL(url);
    if (origin === "https://plc.directory")
      return Response.json({
        id: did,
        service: [
          {
            id: "#atproto_pds",
            type: "AtprotoPersonalDataServer",
            serviceEndpoint: pds,
          },
        ],
      });
    const token = new Headers(init.headers).get("Authorization");
    if (origin === pds) {
      expect(token).toBeNull();
      return Response.json({ error: "RecordNotFound" }, { status: 400 });
    }
    seen.push(pathname);
    if (state.down) throw new TypeError("fetch failed");
    if (pathname === "/api/devices/refresh") {
      if (state.refusal) return state.refusal.clone();
      const count = ++refreshes;
      state.valid = new Set([`fnd_${count}`]);
      return Response.json({
        accessToken: `fnd_${count}`,
        refreshToken: `fndr_${count}`,
        expiresIn: 900,
        deviceId: "device",
        did: renewedDid,
      });
    }
    if (!token || !state.valid.has(token.slice("Bearer ".length)))
      return Response.json({ code: "SIGN_IN_REQUIRED" }, { status: 401 });
    expect(new Headers(init.headers).get("X-Note-Did")).toBe(did);
    if (pathname === "/api/devices/revoke") return Response.json({ ok: true });
    if (!(init.body instanceof Uint8Array)) throw new Error("Expected bytes");
    return Response.json({
      blob: {
        $type: "blob",
        ref: { $link: await blobCid(init.body) },
        mimeType: "application/octet-stream",
        size: init.body.length,
      },
    });
  };
  return {
    rpc: deviceVaultRpc({ host, fetch }, did, store),
    options: { host, fetch },
    store,
    state,
    seen,
    credentials: () => stored,
  };
}
const denied = () => Response.json({ code: "INVALID_GRANT" }, { status: 400 });

test("a read keeps the token fresh, and requests at once share one refresh", async () => {
  const device = linked(30_000);
  await Promise.all([device.rpc.read(), device.rpc.read(), device.rpc.read()]);
  expect(device.seen).toEqual(["/api/devices/refresh"]);
  expect(device.credentials()).toMatchObject({
    accessToken: "fnd_1",
    refreshToken: "fndr_1",
  });
  await device.rpc.read();
  expect(device.seen).toHaveLength(1);
});

test("a read goes on while NOTE's server can't be asked, but not once the device is unlinked", async () => {
  const device = linked(0);
  device.state.down = true;
  expect(await device.rpc.read()).toBeNull();
  device.state.down = false;
  device.state.refusal = denied();
  expect(await codeOf(device.rpc.read())).toBe("INVALID_GRANT");
});

test("a refresh that never answers is given up, through a client that can't cancel, and the read goes on", async () => {
  const device = linked(0);
  const answering = device.options.fetch;
  const fetch: NoteFetch = (url, init) =>
    url.endsWith("/refresh") ? new Promise(() => {}) : answering(url, init);
  const timeout = AbortSignal.timeout.bind(AbortSignal);
  const limits: number[] = [];
  const quick = spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    limits.push(ms);
    return timeout(limits.length === 1 ? 10 : ms);
  });
  try {
    const rpc = deviceVaultRpc({ host, fetch }, did, device.store);
    expect(await rpc.read()).toBeNull();
    expect(limits[0]).toBe(20_000);
    expect(device.credentials().refreshToken).toBe("fndr_0");
  } finally {
    quick.mockRestore();
  }
});

test("polling outlasts lost requests, outages and rate limits, but not a refusal", async () => {
  const answers = [
    () => Promise.reject(new TypeError("fetch failed")),
    async () => new Response("<html>", { status: 502 }),
    async () => Response.json({ code: "RATE_LIMITED" }, { status: 429 }),
    async () =>
      Response.json({ code: "AUTHORIZATION_PENDING" }, { status: 400 }),
    async () => denied(),
  ];
  let polls = 0;
  const fetch: NoteFetch = () => {
    const answer = answers[polls++];
    if (!answer) throw new Error("Polled after a refusal");
    return answer();
  };
  expect(
    await codeOf(
      pollDeviceTokens(
        { host, fetch },
        { deviceCode: "fndc_0", interval: 0.001, expiresIn: 600 },
      ),
    ),
  ).toBe("INVALID_GRANT");
  expect(polls).toBe(5);
});

test("a write refused for its token is sent once more with a fresh one", async () => {
  const device = linked();
  device.state.valid.clear();
  const chunk = new Uint8Array(4 * 1024 * 1024).fill(8);
  expect((await device.rpc.upload(chunk)).blob.ref.$link).toBe(
    await blobCid(chunk),
  );
  expect(device.seen).toEqual([
    "/api/vault/blob",
    "/api/devices/refresh",
    "/api/vault/blob",
  ]);
});

test("an unlinked device's token is marked spent, so its next open asks again", async () => {
  const device = linked();
  device.state.valid.clear();
  device.state.refusal = denied();
  expect(await codeOf(device.rpc.upload(new Uint8Array(1)))).toBe(
    "INVALID_GRANT",
  );
  expect(device.credentials().accessExpiresAt).toBe(0);
  expect(await codeOf(device.rpc.read())).toBe("INVALID_GRANT");
});

test("a refresh another holder of the store already made is taken, not repeated", async () => {
  const device = linked();
  const before = device.credentials();
  setSystemTime(new Date(Date.now() + 3_600_000));
  try {
    let reads = 0;
    const store: DeviceCredentialStore = {
      write: device.store.write,
      read: async () =>
        ++reads === 1
          ? before
          : {
              ...before,
              accessToken: "fnd_theirs",
              refreshToken: "fndr_theirs",
              accessExpiresAt: Date.now() + 900_000,
            },
    };
    await deviceVaultRpc(device.options, did, store).read();
    expect(device.seen).toEqual([]);
  } finally {
    setSystemTime();
  }
});

test("a refresh that answers for another account is refused and never kept", async () => {
  const device = linked(0, "did:plc:someoneelse");
  expect(await codeOf(device.rpc.read())).toBe("INVALID_GRANT");
  expect(device.credentials().did).toBe(did);
  expect(device.credentials().accessToken).toBe("fnd_0");
});

test("unlinking itself succeeds when the device was already unlinked", async () => {
  const device = linked();
  await revokeOwnDevice(device.options, device.store);
  device.state.valid.clear();
  device.state.refusal = denied();
  await revokeOwnDevice(device.options, device.store);
  device.state.down = true;
  expect(await codeOf(revokeOwnDevice(device.options, device.store))).toBe(
    "CONNECTION_LOST",
  );
});
