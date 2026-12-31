import { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import { VaultOutdatedError } from "../app/runtime.ts";
import { CHUNK_BYTES } from "../crypto/container.ts";
import {
  type StoredVault,
  type VaultReader,
  vaultSchemas,
} from "../sync/vault-transport.ts";
import { type Answer, answered, parsed, send, within } from "./http.ts";
import { NoteError, type NoteFetch, VAULT_RKEY, vaultUri } from "./types.ts";

const PLC_DIRECTORY = "https://plc.directory";
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface PdsOptions {
  fetch?: NoteFetch;
  /**
   * The did:plc directory to resolve accounts from. Only a directory on this
   * machine may name a server on this machine, for tests and development.
   */
  plcUrl?: string;
}

/** An `https:` origin, or `http:` on this machine when `local`; undefined for anything else. */
export function bareOrigin(value: string, local: boolean): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  const scheme =
    url.protocol === "https:" ||
    (local && url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
  return scheme &&
    !url.username &&
    !url.password &&
    url.pathname === "/" &&
    !url.search &&
    !url.hash
    ? url.origin
    : undefined;
}

const documentSchema = z.object({
  id: z.string(),
  service: z
    .array(
      z.object({ id: z.string(), type: z.string(), serviceEndpoint: z.json() }),
    )
    .max(64)
    .optional(),
});
function documentUrl(did: string, plcUrl: string): string {
  if (/^did:plc:[a-z0-9]+$/.test(did)) return `${plcUrl}/${did}`;
  const host = /^did:web:([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/.exec(did)?.[1];
  // A last label with a letter in it rules out an IP address.
  if (host && /\.[a-z0-9-]*[a-z][a-z0-9-]*$/.test(host))
    return `https://${host}/.well-known/did.json`;
  throw new NoteError("INVALID_RESPONSE", 502);
}
const PUBLIC_READ: RequestInit = {
  credentials: "omit",
  referrerPolicy: "no-referrer",
  cache: "no-store",
};
const fetcherOf = ({ fetch }: PdsOptions): NoteFetch =>
  fetch ?? ((url, init) => globalThis.fetch(url, init));

/** The server that hosts `did`'s account, from its own public identity document. */
export async function resolvePds(
  did: string,
  options: PdsOptions = {},
  signal?: AbortSignal,
): Promise<string> {
  const plcUrl = options.plcUrl ?? PLC_DIRECTORY;
  const answer = await send(fetcherOf(options), documentUrl(did, plcUrl), {
    ...PUBLIC_READ,
    signal,
  });
  if (!answer.response.ok)
    throw new NoteError("PDS_UNAVAILABLE", answer.response.status);
  const document = answered(answer, documentSchema);
  const service = document.service?.find(
    ({ id, type }) =>
      (id === "#atproto_pds" || id === `${did}#atproto_pds`) &&
      type === "AtprotoPersonalDataServer",
  );
  const endpoint = z.string().safeParse(service?.serviceEndpoint).data;
  const origin =
    endpoint &&
    bareOrigin(endpoint, LOOPBACK_HOSTS.has(new URL(plcUrl).hostname));
  if (document.id !== did || !origin)
    throw new NoteError("PDS_UNAVAILABLE", 502);
  return origin;
}

const READ_TIMEOUT_MS = 20_000;
const DOWNLOAD_TIMEOUT_MS = 60_000;
const xrpcError = z.object({ error: z.string() });
/**
 * Reads one account's vault straight from the server that hosts it, with no
 * credentials: the record and its blobs are public, and only their
 * ciphertext. The host is resolved once and again after it refuses or can't
 * be reached, since an account can move.
 */
export function publicVault(
  did: string,
  options: PdsOptions & { app?: VaultApp } = {},
): VaultReader {
  const app = options.app ?? NOTE_APP;
  const uri = vaultUri(did, app);
  const schemas = vaultSchemas(app);
  const fetcher = fetcherOf(options);
  let host: Promise<string> | undefined;
  async function query(
    method: string,
    params: Record<string, string>,
    signal: AbortSignal,
  ): Promise<Answer> {
    host ??= resolvePds(did, options, signal);
    try {
      const url = `${await host}/xrpc/${method}?${new URLSearchParams(params)}`;
      const answer = await send(fetcher, url, { ...PUBLIC_READ, signal });
      if (!answer.response.ok) host = undefined;
      return answer;
    } catch (error) {
      host = undefined;
      throw error;
    }
  }
  return {
    async read(signal): Promise<StoredVault | null> {
      const answer = await query(
        "com.atproto.repo.getRecord",
        { repo: did, collection: app.collection, rkey: VAULT_RKEY },
        within(READ_TIMEOUT_MS, signal),
      );
      if (answer.response.ok) {
        const outdated = parsed(answer.bytes, schemas.outdated);
        if (outdated?.uri === uri)
          throw new VaultOutdatedError(outdated.cid, app);
        const stored = answered(answer, schemas.stored);
        if (stored.uri !== uri) throw new NoteError("INVALID_RESPONSE", 502);
        return stored;
      }
      // Only this answer means there is no vault; any other refusal, such as a missing or paused account, must not start a new one.
      if (parsed(answer.bytes, xrpcError)?.error === "RecordNotFound")
        return null;
      throw new NoteError("PDS_UNAVAILABLE", answer.response.status);
    },
    async download(cid, signal) {
      const { response, bytes } = await query(
        "com.atproto.sync.getBlob",
        { did, cid },
        within(DOWNLOAD_TIMEOUT_MS, signal),
      );
      if (!response.ok) throw new NoteError("PDS_UNAVAILABLE", response.status);
      if (bytes.length !== CHUNK_BYTES)
        throw new NoteError("INVALID_RESPONSE", 502);
      return bytes;
    },
  };
}
