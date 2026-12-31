import { z } from "zod";
import { NOTE_APP, type VaultApp } from "../app/profile.ts";
import { encoded32, encodedBoxKey } from "../crypto/slots.ts";

/** Where NOTE runs, unless a caller names its own. */
export const NOTE_HOST = NOTE_APP.host;
/** The one record a vault lives in, on the person's own server. */
export const VAULT_COLLECTION = NOTE_APP.collection;
export const VAULT_RKEY = "vault";
export const vaultUri = (did: string, app: VaultApp = NOTE_APP) =>
  `at://${did}/${app.collection}/${VAULT_RKEY}`;

/** What a JSON request may carry besides a vault record. */
export type RequestFields = Readonly<Record<string, string | null | true>>;
/** How a request reaches a server, for a host with its own HTTP client. */
export type NoteFetch = (url: string, init: RequestInit) => Promise<Response>;

/** Why the person's server refused a write: how large it is, how full the account is, or how often it writes. */
export type ProviderLimit = "size" | "quota" | "rate";
/**
 * Every refusal NOTE's server answers with. A newer server may send one that
 * is missing here, so `NoteError.code` stays a string.
 */
export type NoteErrorCode =
  | "INVALID_BODY"
  | "SIGN_IN_REQUIRED"
  | "ORIGIN_DENIED"
  | "ACCESS_CHANGE_FORBIDDEN"
  | "RECONNECT_REQUIRED"
  | "NOT_FOUND"
  | "METHOD_NOT_ALLOWED"
  | "UPLOAD_INCOMPLETE"
  | "ACCOUNT_CHANGED"
  | "CONFLICT"
  | "TOO_LARGE"
  | "PROVIDER_LIMIT"
  | "BLOB_RETYPED"
  | "UPLOAD_BUSY"
  | "RATE_LIMITED"
  | "PDS_UNAVAILABLE"
  | "UNAVAILABLE"
  | "PROOF_INVALID"
  | "AUTHORIZATION_PENDING"
  | "SLOW_DOWN"
  | "EXPIRED_TOKEN"
  | "INVALID_GRANT"
  | "DEVICE_CODE_INVALID"
  | "DEVICE_NOT_FOUND"
  | "RECIPIENT_MISMATCH"
  | "DEVICE_LIMIT";
/**
 * A refused or failed request, to NOTE's server or the person's own.
 * `CONNECTION_LOST`, with status 0, is this client's: no complete answer
 * arrived, so a write may or may not have landed. `INVALID_RESPONSE` is an
 * answer this client can't read.
 */
export class NoteError extends Error {
  readonly code: string;
  readonly status: number;
  /** Set on `PROVIDER_LIMIT`. */
  readonly reason?: ProviderLimit;
  /** The person's server's own words, as plain text. */
  readonly detail?: string;
  /** Whole seconds the server asked to wait, at most an hour. */
  readonly retryAfter?: number;
  constructor(
    code: string,
    status: number,
    extra: {
      reason?: ProviderLimit;
      detail?: string;
      retryAfter?: number;
    } = {},
  ) {
    super(code);
    this.name = "NoteError";
    this.code = code;
    this.status = status;
    if (extra.reason) this.reason = extra.reason;
    if (extra.detail) this.detail = extra.detail;
    if (extra.retryAfter !== undefined) this.retryAfter = extra.retryAfter;
  }
}

export const DEVICE_ACCESS_PREFIX = NOTE_APP.tokens.access;
export const DEVICE_REFRESH_PREFIX = NOTE_APP.tokens.refresh;
export const deviceKindSchema = z.enum(["device", "agent"]);
export type DeviceKind = z.infer<typeof deviceKindSchema>;
/** What a device submits to start linking; every binary field is unpadded base64url. */
export type DeviceRequest = {
  kind: DeviceKind;
  label: string;
  boxPublicKey: string;
  signPublicKey: string;
  /** The slow-hash commitment to the secret the person types and both keys (`linkCommitment`). The server never sees the secret. */
  commitment: string;
  /** An Ed25519 signature by `signPublicKey` over `deviceAuthorizeMessage`. */
  proof: string;
};
export const deviceAuthorizationSchema = z.object({
  deviceCode: z.string().min(1).max(512),
  userCode: z.string().min(1).max(64),
  interval: z.number().int().positive(),
  expiresIn: z.number().int().positive(),
});
export type DeviceAuthorization = z.infer<typeof deviceAuthorizationSchema>;
/** The tokens one app's server issues; another app's are refused. */
export const deviceTokensSchemaOf = ({ tokens }: Pick<VaultApp, "tokens">) =>
  z.object({
    accessToken: z.string().startsWith(tokens.access),
    refreshToken: z.string().startsWith(tokens.refresh),
    expiresIn: z.number().positive(),
    deviceId: z.string().min(1),
    did: z.string().startsWith("did:"),
  });
export const deviceTokensSchema = deviceTokensSchemaOf(NOTE_APP);
/** The credentials a device keeps; `accessExpiresAt` is epoch milliseconds on its own clock. */
export interface DeviceCredentials {
  accessToken: string;
  refreshToken: string;
  accessExpiresAt: number;
  deviceId: string;
  did: string;
}
/**
 * Where a device keeps its credentials. Every refresh rotates the refresh
 * token, so `write` must persist before the next request, and only one client
 * may use a store at a time: a second one rotating the same token is a replay
 * and can unlink the device. The tokens are bearer secrets: keep them in the
 * OS keychain, never beside synced files.
 */
export interface DeviceCredentialStore {
  read(): Promise<DeviceCredentials | null>;
  write(credentials: DeviceCredentials): Promise<void>;
}

const instant = z.iso.datetime({ offset: true });
/** Where a request came from: country and a /24 or /48 network. */
const requesterSchema = z.object({
  country: z.string().max(16).nullable(),
  network: z.string().max(64).nullable(),
});
export type Requester = z.infer<typeof requesterSchema>;
/** A pending request as the link page shows it before the person approves. */
export const pendingDeviceSchema = z.object({
  kind: deviceKindSchema,
  label: z.string().min(1).max(64),
  recipientId: encoded32,
  boxPublicKey: encodedBoxKey,
  signPublicKey: encoded32,
  commitment: encoded32,
  requestedAt: instant,
  requestedFrom: requesterSchema,
  /** The device's own claim, never evidence. */
  reportedUserAgent: z.string().max(1024).nullable(),
  expiresAt: instant,
});
export type PendingDevice = z.infer<typeof pendingDeviceSchema>;
/** A linked device as Access lists it. */
export const linkedDeviceSchema = z.object({
  id: z.string().min(1).max(64),
  kind: deviceKindSchema,
  label: z.string().max(64),
  recipientId: z.string().min(1).max(64),
  createdAt: instant,
  lastUsedAt: instant.nullable(),
});
export type LinkedDevice = z.infer<typeof linkedDeviceSchema>;
