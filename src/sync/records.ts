import type { EntryAuthor } from "../crypto/authorship.ts";
import type { Envelope } from "../crypto/index.ts";
export interface BlobRef {
  $type: "blob";
  ref: { $link: string };
  mimeType: "application/octet-stream";
  size: number;
}
export interface EncryptedRecord {
  $type: "game.flow.note.item" | "game.flow.note.tombstone";
  id: string;
  revision: string;
  envelope: Envelope;
  blobs: BlobRef[];
  chunkHashes?: string[];
  author?: EntryAuthor;
}
export interface RemoteRecord {
  cid: string;
  record: EncryptedRecord;
}
/**
 * Why a sync stopped. `connection`: no complete answer came back, or NOTE
 * stopped receiving the request, so a write may or may not have landed.
 * `busy`: too many uploads in flight for this account or device, which clears
 * in seconds. `reconnect`: NOTE may no longer save for this account until the
 * person signs in again. `host-size`: the account's host refuses files as
 * large as a notepad's; `quota`: the account there is full.
 */
export class SyncFailure extends Error {
  readonly reason:
    | "conflict"
    | "quota"
    | "rate-limited"
    | "too-large"
    | "reconnect"
    | "host-size"
    | "connection"
    | "busy"
    | "offline";
  /** Seconds the server asked to wait, when it said. */
  readonly retryAfter?: number;
  /** The host's own words for a refusal, as plain text. */
  readonly detail?: string;
  constructor(
    reason: SyncFailure["reason"],
    message: string,
    extra: { retryAfter?: number; detail?: string; cause?: Error } = {},
  ) {
    super(message, extra.cause && { cause: extra.cause });
    this.reason = reason;
    if (extra.retryAfter !== undefined) this.retryAfter = extra.retryAfter;
    if (extra.detail) this.detail = extra.detail;
  }
}
