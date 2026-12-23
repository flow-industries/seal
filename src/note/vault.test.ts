import { describe, expect, test } from "bun:test";
import { encryptedHeader, passkeyVault } from "../../tests/unlock-fixture.ts";
import { CHUNK_BYTES } from "../crypto/container.ts";
import { browserApi } from "./browser.ts";
import { NoteError, type NoteFetch, vaultUri } from "./types.ts";
import { blobCid } from "./vault.ts";

const did = "did:plc:writer";
const caught = (run: Promise<unknown>): Promise<NoteError> =>
  run.then(
    () => {
      throw new Error("Expected a refusal");
    },
    (error) => {
      if (error instanceof NoteError) return error;
      throw error;
    },
  );
/** NOTE's server answering in turn from `answers`, and every request it got. */
function server(...answers: ((init: RequestInit) => Promise<Response>)[]) {
  const seen: { url: string; init: RequestInit }[] = [];
  const fetch: NoteFetch = async (url, init) => {
    seen.push({ url, init });
    const answer = answers[seen.length - 1];
    if (!answer) throw new TypeError("fetch failed");
    return answer(init);
  };
  return { api: browserApi(did, fetch), seen };
}
const refused =
  (code: string, status: number, extra = {}, headers = {}) =>
  async () =>
    Response.json({ code, ...extra }, { status, headers });
const bodyOf = (init: RequestInit) => {
  if (!(init.body instanceof Uint8Array)) throw new Error("Expected bytes");
  return init.body;
};
const stores = async (init: RequestInit) =>
  Response.json({
    blob: {
      $type: "blob",
      ref: { $link: await blobCid(bodyOf(init)) },
      mimeType: "application/octet-stream",
      size: CHUNK_BYTES,
    },
  });

test("a file's name is its CIDv1: raw codec, SHA-256, lowercase base32", async () => {
  expect(await blobCid(new Uint8Array())).toBe(
    "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
  );
  expect(await blobCid(new TextEncoder().encode("hello world"))).toBe(
    "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e",
  );
});

describe("the browser's requests", () => {
  test("each names the account, stays on this origin and never follows a redirect", async () => {
    const { api, seen } = server(async () => Response.json({ devices: [] }));
    expect(await api.list()).toEqual([]);
    expect(seen[0]).toMatchObject({
      url: "/api/devices/list",
      init: {
        method: "POST",
        headers: { "X-Note-Did": did },
        credentials: "same-origin",
        redirect: "error",
      },
    });
  });

  test("a save sends the record and the version it replaces", async () => {
    const key = new Uint8Array(32).fill(1);
    const { state } = await passkeyVault(
      key,
      did,
      new Uint8Array(32).fill(2),
      "credential",
    );
    const record = await encryptedHeader(key, state, did);
    const { api, seen } = server(
      async () => Response.json({ uri: vaultUri(did), cid: "cid-2" }),
      refused("CONFLICT", 409),
    );
    expect(await api.writer.put(record, "cid-1")).toMatchObject({
      cid: "cid-2",
    });
    expect(seen[0]?.init.method).toBe("PUT");
    expect(JSON.parse(String(seen[0]?.init.body))).toEqual({
      record,
      swapRecord: "cid-1",
    });
    expect((await caught(api.writer.put(record, "cid-1"))).code).toBe(
      "CONFLICT",
    );
  });

  test("an upload is accepted only under the name its bytes have", async () => {
    const chunk = new Uint8Array(CHUNK_BYTES).fill(4);
    const { api } = server(stores, () =>
      stores({ body: new Uint8Array(CHUNK_BYTES) }),
    );
    expect((await api.writer.upload(chunk)).blob.ref.$link).toBe(
      await blobCid(chunk),
    );
    expect((await caught(api.writer.upload(chunk))).code).toBe(
      "INVALID_RESPONSE",
    );
  });

  test("a refusal keeps its code, reason, words and wait; a proxy's page is UNAVAILABLE", async () => {
    const { api } = server(
      refused(
        "PROVIDER_LIMIT",
        413,
        { reason: "size", message: "Blob is too big" },
        { "Retry-After": "7" },
      ),
      refused("PROVIDER_LIMIT", 429, { reason: "new" }, { "Retry-After": "x" }),
      refused("RATE_LIMITED", 429, {}, { "Retry-After": "999999" }),
      async () => new Response("<html>", { status: 502 }),
    );
    expect(await caught(api.list())).toMatchObject({
      code: "PROVIDER_LIMIT",
      status: 413,
      reason: "size",
      detail: "Blob is too big",
      retryAfter: 7,
    });
    const unknown = await caught(api.list());
    expect(unknown.code).toBe("PROVIDER_LIMIT");
    expect([unknown.reason, unknown.retryAfter]).toEqual([
      undefined,
      undefined,
    ]);
    expect((await caught(api.list())).retryAfter).toBe(3600);
    expect(await caught(api.list())).toMatchObject({
      code: "UNAVAILABLE",
      status: 502,
    });
    expect(await caught(api.list())).toMatchObject({
      code: "CONNECTION_LOST",
      status: 0,
    });
  });

  test("deleting names the record it saw, or keeps the record", async () => {
    const ok = async () => Response.json({ ok: true });
    const { api, seen } = server(ok, ok, refused("CONFLICT", 409));
    await api.deleteData({ swapRecord: "cid-1" });
    await api.deleteData({ keepRecord: true });
    expect(seen.map(({ init }) => JSON.parse(String(init.body)))).toEqual([
      { swapRecord: "cid-1" },
      { keepRecord: true },
    ]);
    expect((await caught(api.deleteData({ swapRecord: null }))).code).toBe(
      "CONFLICT",
    );
  });

  test("unlinking a device that is already gone succeeds; any other refusal doesn't", async () => {
    const { api } = server(
      refused("DEVICE_NOT_FOUND", 404),
      refused("SIGN_IN_REQUIRED", 401),
    );
    await api.revoke("gone");
    expect((await caught(api.revoke("kept"))).code).toBe("SIGN_IN_REQUIRED");
  });
});

describe("trying the host", () => {
  test("a guessed type is tried again with other bytes, at most three times", async () => {
    const retyped = refused("BLOB_RETYPED", 422);
    const lucky = server(retyped, stores);
    await lucky.api.probeHost();
    const [first, second] = lucky.seen.map(({ init }) => bodyOf(init));
    expect(first?.length).toBe(CHUNK_BYTES);
    expect(first).not.toEqual(second);

    const unlucky = server(retyped, retyped, retyped, stores);
    expect((await caught(unlucky.api.probeHost())).code).toBe("BLOB_RETYPED");
    expect(unlucky.seen).toHaveLength(3);
  });

  test("a host that takes no file this large says so at once", async () => {
    const { api, seen } = server(
      refused("PROVIDER_LIMIT", 413, { reason: "size" }),
    );
    expect((await caught(api.probeHost())).reason).toBe("size");
    expect(seen).toHaveLength(1);
  });
});
