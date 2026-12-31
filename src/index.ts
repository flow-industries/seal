/**
 * The device client: link a plugin or agent to a vault through the browser,
 * then open it as a local session that reads from the account's host and
 * saves through its app's server: NOTE's, or that of the `VaultApp` it names.
 * `@flow-industries/seal/testing` runs a link without a server; the
 * `internal/*` subpaths are the app's, with no stability promise.
 */
export { NOTE_APP, PLOT_APP, type VaultApp } from "./app/profile.ts";
export {
  AccessRemovedError,
  type NoteView,
  parseSyncBackoff,
  RESTORED_NEWER,
  RelinkRequiredError,
  type StrandedEdits,
  SYNC_BLOCKED,
  SYNC_BUSY,
  SYNC_CONNECTION_FAILED,
  SYNC_HOST_SIZE,
  SYNC_LOCKED,
  SYNC_OLDER_COPY,
  SYNC_PENDING,
  SYNC_QUOTA_REACHED,
  SYNC_RATE_LIMITED,
  SYNC_RECONNECT_REQUIRED,
  SYNC_TOO_LARGE,
  SYNC_UNDECIDED,
  SYNCED,
  type SyncListener,
  type SyncReport,
  type SyncStatus,
  UnlockError,
  VaultMissingError,
  VaultOutdatedError,
  VaultRolledBackError,
} from "./app/runtime.ts";
export type { EntryRunner, RevisionOrigin } from "./crypto/authorship.ts";
export {
  createDeviceSeed,
  type DeviceAttachment,
  type DeviceAttachmentWrite,
  type DeviceCheckpoint,
  type DeviceCheckpointStore,
  type DeviceNote,
  type DeviceOptions,
  type DeviceVault,
  deleteDeviceStorage,
  handedCheckpoint,
  INVALID_NOTE_HOST,
  LINK_EXPIRED,
  LINK_UNVERIFIED,
  LINK_WINDOW_MS,
  type LinkOptions,
  type LinkPrompt,
  linkDevice,
  NoteChangedError,
  openDeviceVault,
  PUBLISH_WAIT_MS,
  unlinkDevice,
  type WriteOptions,
} from "./device/client.ts";
export {
  type DeviceCredentialStore,
  type DeviceCredentials,
  type DeviceKind,
  NOTE_HOST,
  NoteError,
  type NoteErrorCode,
  type NoteFetch,
} from "./note/types.ts";
export {
  type TransientFailure,
  transientFailure,
} from "./sync/vault-transport.ts";
export type {
  FileMerge,
  MergeFile,
  MoveOptions,
  RevisionBase,
  TrustLoss,
} from "./vault/session.ts";
export type { ComposeRequest } from "./writing/composer.ts";
