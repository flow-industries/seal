import { describe, expect, test } from "bun:test";
import outdated from "../../tests/fixtures/outdated-vault.json";
import { encryptedHeader, passkeyVault } from "../../tests/unlock-fixture.ts";
import { VaultOutdatedError } from "../app/runtime.ts";
import { CHUNK_BYTES, type JsonValue } from "../crypto/container.ts";
import { type PdsOptions, publicVault, resolvePds } from "./pds.ts";
import { NoteError, type NoteFetch, vaultUri } from "./types.ts";

const did = "did:plc:reader";
const pds = "https://pds.example";
const identity = (endpoint: JsonValue = pds, id = did) => ({
  id,
  service: [
    { id: "#other", type: "Other", serviceEndpoint: "https://no.example" },
    {
      id: "#atproto_pds",
      type: "AtprotoPersonalDataServer",
      serviceEndpoint: endpoint,
    },
  ],
});
const failure = (run: Promise<unknown>) =>
  run.then(
    () => null,
    (error) =>
      error instanceof NoteError ? [error.code, error.status] : error,
  );
/** Answers each path with a fresh response, and keeps every request it saw. */
function web(answers: Record<string, () => Response>) {
  const seen: { url: string; init: RequestInit }[] = [];
  const fetch: NoteFetch = async (url, init) => {
    seen.push({ url, init });
    const { origin, pathname } = new URL(url);
    const answer = answers[`${origin}${pathname}`];
    if (!answer) throw new TypeError("fetch failed");
    return answer();
  };
  return { fetch, seen };
}
const getRecord = `${pds}/xrpc/com.atproto.repo.getRecord`;
const getBlob = `${pds}/xrpc/com.atproto.sync.getBlob`;
const directory = `https://plc.directory/${did}`;
const vault = (answers: Record<string, () => Response>, options?: PdsOptions) =>
  publicVault(did, {
    fetch: web({ [directory]: () => Response.json(identity()), ...answers })
      .fetch,
    ...options,
  });

/** A vault record in the shape every host stores. */
async function vaultRecord() {
  const key = new Uint8Array(32).fill(1);
  const { state } = await passkeyVault(
    key,
    did,
    new Uint8Array(32).fill(2),
    "credential",
  );
  return encryptedHeader(key, state, did);
}

describe("finding the account's host", () => {
  test("a did:plc account comes from the directory, a did:web account from its own domain, with no credentials", async () => {
    const other = "did:web:person.example";
    const { fetch, seen } = web({
      [directory]: () => Response.json(identity()),
      "https://person.example/.well-known/did.json": () =>
        Response.json({
          id: other,
          service: [
            {
              id: `${other}#atproto_pds`,
              type: "AtprotoPersonalDataServer",
              serviceEndpoint: `${pds}/`,
            },
          ],
        }),
    });
    expect(await resolvePds(did, { fetch })).toBe(pds);
    expect(await resolvePds(other, { fetch })).toBe(pds);
    expect(seen).toHaveLength(2);
    for (const { init } of seen)
      expect(init).toMatchObject({
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
  });

  test("an identity NOTE can't ask about is refused before any request", async () => {
    const { fetch, seen } = web({});
    for (const value of [
      "did:key:zabc",
      "did:plc:../x",
      "did:web:localhost",
      "did:web:10.0.0.1",
      "did:web:person.example:8443",
      "did:web:person.example%2Fpath",
      "person.example",
    ])
      expect([value, await failure(resolvePds(value, { fetch }))]).toEqual([
        value,
        ["INVALID_RESPONSE", 502],
      ]);
    expect(seen).toEqual([]);
  });

  test("only a bare https origin named by the account's own document is a host", async () => {
    const resolved = (document: JsonValue) =>
      failure(
        resolvePds(did, {
          fetch: web({ [directory]: () => Response.json(document) }).fetch,
        }),
      );
    for (const endpoint of [
      "http://pds.example",
      "http://localhost:3000",
      "http://127.0.0.1:3000",
      "https://user:secret@pds.example",
      "https://pds.example/path",
      "https://pds.example/?x=1",
      "javascript:alert(1)",
      { uri: pds },
    ])
      expect([endpoint, await resolved(identity(endpoint))]).toEqual([
        endpoint,
        ["PDS_UNAVAILABLE", 502],
      ]);
    expect(await resolved(identity(pds, "did:plc:someoneelse"))).toEqual([
      "PDS_UNAVAILABLE",
      502,
    ]);
    expect(await resolved({ id: did })).toEqual(["PDS_UNAVAILABLE", 502]);
    expect(await resolved({ id: 5 })).toEqual(["INVALID_RESPONSE", 502]);
  });

  test("a directory on this machine may name a host on this machine", async () => {
    const plcUrl = "http://localhost:2582";
    const { fetch } = web({
      [`${plcUrl}/${did}`]: () =>
        Response.json(identity("http://localhost:2583")),
    });
    expect(await resolvePds(did, { fetch, plcUrl })).toBe(
      "http://localhost:2583",
    );
  });
});

describe("reading the vault from the account's host", () => {
  test("only RecordNotFound means there is no vault; no other refusal may start a new one", async () => {
    const read = (body: JsonValue, status: number) =>
      failure(
        vault({ [getRecord]: () => Response.json(body, { status }) }).read(),
      );
    expect(await read({ error: "RecordNotFound" }, 400)).toBeNull();
    expect(
      await vault({
        [getRecord]: () =>
          Response.json({ error: "RecordNotFound" }, { status: 400 }),
      }).read(),
    ).toBeNull();
    for (const [error, status] of [
      ["InvalidRequest", 400],
      ["RepoNotFound", 400],
      ["RepoDeactivated", 400],
      ["NotFound", 404],
      ["RateLimitExceeded", 429],
      ["InternalServerError", 500],
    ] as const)
      expect([error, await read({ error }, status)]).toEqual([
        error,
        ["PDS_UNAVAILABLE", status],
      ]);
    expect(
      await failure(
        vault({
          [getRecord]: () => new Response("Not found", { status: 404 }),
        }).read(),
      ),
    ).toEqual(["PDS_UNAVAILABLE", 404]);
    expect(await failure(vault({}).read())).toEqual(["CONNECTION_LOST", 0]);
  });

  test("a record that isn't this account's vault, or isn't one at all, is refused", async () => {
    const value = await vaultRecord();
    const read = (body: JsonValue) =>
      vault({ [getRecord]: () => Response.json(body) }).read();
    const stored = { uri: vaultUri(did), cid: "cid-1", value };
    expect(await read(stored)).toEqual(stored);
    for (const body of [
      { ...stored, uri: vaultUri("did:plc:someoneelse") },
      { ...stored, uri: `at://${did}/industries.flow.note.vault/other` },
      { ...stored, value: { ...value, version: 1 } },
      { ...stored, value: { ...value, access: [] } },
      { ...stored, value: null },
      {},
    ])
      expect(await failure(read(body))).toEqual(["INVALID_RESPONSE", 502]);
  });

  test("a vault from before X-Wing slots is named by its CID, so it can be replaced, and only for this account", async () => {
    const { record: value } = outdated;
    const read = (uri: string) =>
      vault({
        [getRecord]: () => Response.json({ uri, cid: "cid-old", value }),
      }).read();
    const error = await read(vaultUri(did)).catch((cause) => cause);
    expect(error).toBeInstanceOf(VaultOutdatedError);
    expect(error).toMatchObject({ cid: "cid-old" });
    expect(await failure(read(vaultUri("did:plc:someoneelse")))).toEqual([
      "INVALID_RESPONSE",
      502,
    ]);
  });

  test("a file is one whole chunk or nothing", async () => {
    const download = (response: () => Response) =>
      vault({ [getBlob]: response }).download("cid");
    const chunk = new Uint8Array(CHUNK_BYTES).fill(3);
    expect(await download(() => new Response(chunk))).toEqual(chunk);
    expect(
      await failure(download(() => new Response(chunk.subarray(1)))),
    ).toEqual(["INVALID_RESPONSE", 502]);
    expect(
      await failure(download(() => new Response(null, { status: 404 }))),
    ).toEqual(["PDS_UNAVAILABLE", 404]);
  });

  test("the host is looked up once, and again after it refused or couldn't be reached", async () => {
    let moved = false;
    const next = "https://next.example";
    const missing = () =>
      Response.json({ error: "RecordNotFound" }, { status: 400 });
    const { fetch, seen } = web({
      [directory]: () => Response.json(identity(moved ? next : pds)),
      [getBlob]: () =>
        moved
          ? Response.json({ error: "RepoDeactivated" }, { status: 400 })
          : new Response(new Uint8Array(CHUNK_BYTES)),
      [`${next}/xrpc/com.atproto.repo.getRecord`]: missing,
    });
    const reader = publicVault(did, { fetch });
    const lookups = () => seen.filter(({ url }) => url === directory).length;
    await reader.download("a");
    await reader.download("b");
    expect(lookups()).toBe(1);
    moved = true;
    await failure(reader.download("c"));
    expect(await reader.read()).toBeNull();
    expect(lookups()).toBe(2);
  });

  test("giving up is the caller's own reason, never a lost connection", async () => {
    const stop = new AbortController();
    stop.abort(new Error("Vault locked"));
    await expect(vault({}).read(stop.signal)).rejects.toThrow("Vault locked");
  });
});
