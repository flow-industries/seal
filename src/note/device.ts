import type { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import type { VaultTransportRpc } from "../sync/vault-transport.ts";
import { type Answer, answered, refusal, send, within } from "./http.ts";
import { type PdsOptions, publicVault } from "./pds.ts";
import {
  type DeviceAuthorization,
  type DeviceCredentialStore,
  type DeviceCredentials,
  type DeviceRequest,
  deviceAuthorizationSchema,
  deviceTokensSchemaOf,
  NoteError,
  type RequestFields,
} from "./types.ts";
import { defaultFetch, type NoteRequest, vaultWriter } from "./vault.ts";

/** A minute early, so no request leaves with a token that lapses on the way. */
const REFRESH_MARGIN_MS = 60_000;
const SLOW_DOWN_STEP_MS = 5000;
/** Well inside the minute in which the server still answers a refresh whose first answer was lost. */
const GRANT_TIMEOUT_MS = 20_000;

export interface DeviceClientOptions extends PdsOptions {
  /** Whose server `host` is; NOTE's unless set. */
  app?: VaultApp;
  /** The origin of the app's server, already checked. */
  host: string;
}
async function grant<T>(
  { host, fetch = defaultFetch }: DeviceClientOptions,
  path: "authorize" | "token" | "refresh",
  body: RequestFields,
  schema: z.ZodType<T>,
  signal?: AbortSignal,
): Promise<T> {
  const answer = await send(fetch, `${host}/api/devices/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
    signal: within(GRANT_TIMEOUT_MS, signal),
  });
  if (!answer.response.ok) throw refusal(answer);
  return answered(answer, schema);
}
function credentialsOf({
  expiresIn,
  ...tokens
}: z.infer<ReturnType<typeof deviceTokensSchemaOf>>): DeviceCredentials {
  return { ...tokens, accessExpiresAt: Date.now() + expiresIn * 1000 };
}

/** Resolves after `ms`, or rejects as soon as `signal` aborts. */
export function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const abort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", abort, { once: true });
  });
}

/** Starts linking a device or agent. */
export const authorizeDevice = (
  options: DeviceClientOptions,
  request: DeviceRequest,
  signal?: AbortSignal,
): Promise<DeviceAuthorization> =>
  grant(options, "authorize", request, deviceAuthorizationSchema, signal);

/** A request that got no verdict: the connection dropped, or a server was briefly down or overloaded. */
export const interrupted = (
  // biome-ignore lint/plugin: Caught failures are classified here by status.
  error: unknown,
): error is NoteError =>
  error instanceof NoteError &&
  (error.status === 0 || error.status === 429 || error.status >= 500);

/** Polls at the server's pace until the person approves, through interruptions; `EXPIRED_TOKEN` once the code lapses. */
export async function pollDeviceTokens(
  options: DeviceClientOptions,
  authorization: Pick<
    DeviceAuthorization,
    "deviceCode" | "interval" | "expiresIn"
  >,
  signal?: AbortSignal,
): Promise<DeviceCredentials> {
  const tokens = deviceTokensSchemaOf(options.app ?? NOTE_APP);
  const deadline = Date.now() + authorization.expiresIn * 1000;
  let interval = authorization.interval * 1000;
  let pause = interval;
  for (;;) {
    await wait(pause, signal);
    try {
      return credentialsOf(
        await grant(
          options,
          "token",
          { deviceCode: authorization.deviceCode },
          tokens,
          signal,
        ),
      );
    } catch (error) {
      if (!(error instanceof NoteError)) throw error;
      if (error.code === "SLOW_DOWN") interval += SLOW_DOWN_STEP_MS;
      else if (error.code !== "AUTHORIZATION_PENDING" && !interrupted(error))
        throw error;
      pause = Math.max(interval, (error.retryAfter ?? 0) * 1000);
      if (Date.now() + pause >= deadline)
        throw new NoteError("EXPIRED_TOKEN", 400);
    }
  }
}

/** The device's own requests, on tokens refreshed through `store`. */
function deviceRequests(
  options: DeviceClientOptions,
  store: DeviceCredentialStore,
) {
  const app = options.app ?? NOTE_APP;
  const issued = deviceTokensSchemaOf(app);
  let refreshing: Promise<DeviceCredentials> | null = null;
  /** Marks an unlinked device's token as spent, so the next open asks again and learns it was unlinked, rather than trust the token's clock. */
  async function spent(credentials: DeviceCredentials) {
    await store.write({ ...credentials, accessExpiresAt: 0 });
  }
  async function refreshed(stale: DeviceCredentials) {
    try {
      return credentialsOf(
        await grant(
          options,
          "refresh",
          { refreshToken: stale.refreshToken },
          issued,
        ),
      );
    } catch (error) {
      if (error instanceof NoteError && error.code === "INVALID_GRANT")
        await spent(stale);
      throw error;
    }
  }
  /** Single-flight, and re-read first: a second rotation of a rotated token would be taken for theft and unlink the device. */
  function rotate(stale: DeviceCredentials) {
    refreshing ??= (async () => {
      const latest = await store.read();
      if (latest && latest.refreshToken !== stale.refreshToken) return latest;
      const next = await refreshed(stale);
      if (next.did !== stale.did) throw new NoteError("INVALID_GRANT", 400);
      await store.write(next);
      return next;
    })().finally(() => {
      refreshing = null;
    });
    return refreshing;
  }
  async function credentials(rejected?: string) {
    if (refreshing) return refreshing;
    const current = await store.read();
    if (!current) throw new NoteError("INVALID_GRANT", 400);
    // A bearer token sent to another app's server is a token that server can use.
    if (!current.accessToken.startsWith(app.tokens.access))
      throw new Error(`These credentials aren't ${app.name}'s.`);
    return current.accessToken !== rejected &&
      current.accessExpiresAt - REFRESH_MARGIN_MS > Date.now()
      ? current
      : rotate(current);
  }
  const request: NoteRequest = async (path, { method, type, body }, signal) => {
    const post = ({ accessToken, did }: DeviceCredentials) =>
      send(options.fetch ?? defaultFetch, `${options.host}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": type,
          "X-Note-Did": did,
        },
        body,
        credentials: "omit",
        signal,
      });
    const current = await credentials();
    let answer: Answer = await post(current);
    // A 401 is answered before anything is written, so one retry with a fresh token is safe.
    if (answer.response.status === 401) {
      const renewed = await credentials(current.accessToken);
      answer = await post(renewed);
      if (answer.response.status === 401) {
        await spent(renewed);
        throw new NoteError("INVALID_GRANT", 401);
      }
    }
    if (!answer.response.ok) throw refusal(answer);
    return answer;
  };
  return { request, credentials };
}

/**
 * The vault for a linked device: read from the person's own server, written
 * through NOTE's with the device's token. Reads need no token, but each one
 * still keeps it fresh, so an unlinked device stops within one token's life
 * even while it only reads; a server that can't be asked doesn't stop it.
 */
export function deviceVaultRpc(
  options: DeviceClientOptions,
  did: string,
  store: DeviceCredentialStore,
): VaultTransportRpc {
  const { request, credentials } = deviceRequests(options, store);
  const reader = publicVault(did, options);
  return {
    ...reader,
    ...vaultWriter(request),
    async read(signal) {
      try {
        await credentials();
      } catch (error) {
        if (!(error instanceof NoteError) || error.code === "INVALID_GRANT")
          throw error;
      }
      return reader.read(signal);
    },
  };
}

/** Unlinks this device at NOTE's server; its slot in the notepad stays until someone removes it in Access. */
export async function revokeOwnDevice(
  options: DeviceClientOptions,
  store: DeviceCredentialStore,
): Promise<void> {
  const { request } = deviceRequests(options, store);
  try {
    await request("/api/devices/revoke", {
      method: "POST",
      type: "application/json",
      body: "{}",
    });
  } catch (error) {
    if (!(error instanceof NoteError && error.code === "INVALID_GRANT"))
      throw error;
  }
}
