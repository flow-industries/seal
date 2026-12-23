import type { z } from "zod";
import {
  type VaultWriter,
  vaultUploadSchema,
  vaultWriteSchema,
} from "../sync/vault-transport.ts";
import { type Answer, answered } from "./http.ts";
import { NoteError, type NoteFetch, type RequestFields } from "./types.ts";

const SAVE_TIMEOUT_MS = 60_000;
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

/** One request to NOTE's server as this holder, with its refusals thrown as `NoteError`. */
export type NoteRequest = (
  path: `/api/${string}`,
  init: { method: "POST" | "PUT"; type: string; body: BodyInit },
  signal?: AbortSignal,
) => Promise<Answer>;
export const defaultFetch: NoteFetch = (url, init) =>
  globalThis.fetch(url, init);

/** A JSON request and its answer, read with `schema`. */
export async function postJson<T>(
  request: NoteRequest,
  path: `/api/${string}`,
  body: RequestFields,
  schema: z.ZodType<T>,
  signal?: AbortSignal,
): Promise<T> {
  return answered(
    await request(
      path,
      { method: "POST", type: "application/json", body: JSON.stringify(body) },
      signal,
    ),
    schema,
  );
}

/** The name every host must give a file: the version, the raw codec, and the SHA-256 of its bytes, in lowercase base32. */
export async function blobCid(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(bytes));
  const named = Uint8Array.of(1, 0x55, 0x12, 0x20, ...new Uint8Array(digest));
  let bits = 0;
  let buffer = 0;
  let text = "b";
  for (const byte of named) {
    buffer = (buffer << 8) | byte;
    for (bits += 8; bits >= 5; bits -= 5)
      text += BASE32[(buffer >> (bits - 5)) & 31];
    buffer &= 31;
  }
  return bits ? text + BASE32[(buffer << (5 - bits)) & 31] : text;
}
/** The two writes NOTE's server makes for a vault, both ciphertext only. */
export function vaultWriter(request: NoteRequest): VaultWriter {
  return {
    async upload(bytes) {
      const uploaded = answered(
        await request(
          "/api/vault/blob",
          { method: "POST", type: "application/octet-stream", body: bytes },
          AbortSignal.timeout(SAVE_TIMEOUT_MS),
        ),
        vaultUploadSchema,
      );
      // A host that stored other bytes would leave a record nobody can open.
      if (uploaded.blob.ref.$link !== (await blobCid(bytes)))
        throw new NoteError("INVALID_RESPONSE", 502);
      return uploaded;
    },
    async put(record, swapRecord) {
      return answered(
        await request(
          "/api/vault/record",
          {
            method: "PUT",
            type: "application/json",
            body: JSON.stringify({ record, swapRecord }),
          },
          AbortSignal.timeout(SAVE_TIMEOUT_MS),
        ),
        vaultWriteSchema,
      );
    },
  };
}
