/**
 * NOTE's server, the account's host and an approving passkey browser, all in memory, so a
 * plugin or agent can run a whole device link, then sync against a vault,
 * without a server. Synthetic keys only; nothing here is for production.
 * The types below are the kit's whole supported surface.
 */
import type { VaultApp } from "../app/profile.ts";
import type { LinkPrompt } from "../device/client.ts";
import type { VaultFiles } from "../vault/files.ts";
import * as kit from "./kit.ts";

export { TEST_DID, TEST_HOST, TEST_VAULT_URI } from "./kit.ts";

/**
 * NOTE's server and the account's host behind it. A device's writes follow
 * the server's rule: compare-and-swap, with access byte-identical to the
 * record they replace.
 */
export interface FakeNote {
  /** Answers as both, and as the did:plc directory: pass it as `DeviceOptions.fetch`, with `TEST_HOST` as the host. */
  fetch(url: string, init: RequestInit): Promise<Response>;
  /** Every rule a device broke, such as rewriting access; empty while each one behaves. */
  readonly violations: readonly string[];
  /** Every device is unlinked: their tokens stop and refreshes are refused. */
  revokeAll(): void;
  /** Withdraws or restores NOTE's permission to save for the account; while withdrawn, devices still read. */
  setConnected(value: boolean): void;
}
/** A passkey's browser, which created a vault on `note` and approves devices for it. */
export interface AdminBrowser {
  readonly note: FakeNote;
}
/** A note in the admin's notepad. */
export interface AdminNote {
  id: string;
  path: string;
  source: string;
  kind: "md" | "mdx";
  revision?: string;
  digest?: string;
}
/** The admin's own notepad over the vault, syncing with the fake host. */
export interface AdminNotepad {
  read(): Promise<{ notes: AdminNote[]; folders: string[] }>;
  /** Saves as the passkey typed it: the admin signs it, so its MDX runs on the devices that passkey linked. */
  save(note: AdminNote): Promise<void>;
  /** The vault as opaque files, for an app that stores no notes. */
  readonly files: VaultFiles;
  sync(): Promise<void>;
  lock(): void;
}
/** A credential or checkpoint store in memory, as a plugin's keychain would hold it. */
export interface MemoryStore<T> {
  read(): Promise<T | null>;
  write(value: T): Promise<void>;
}

const fakes = new WeakMap<FakeNote, kit.FakeNote>();
const browsers = new WeakMap<AdminBrowser, kit.AdminBrowser>();
function browserOf(admin: AdminBrowser): kit.AdminBrowser {
  const browser = browsers.get(admin);
  if (!browser) throw new Error("Not an admin browser from adminBrowser()");
  return browser;
}

/** A fresh server and host, holding no vault until `adminBrowser` creates one. `app` names another app than NOTE; give the device the same one. */
export function fakeNote(app?: VaultApp): FakeNote {
  const note = kit.fakeNote(app);
  const handle: FakeNote = {
    fetch: note.fetch,
    violations: note.violations,
    revokeAll: note.revokeAll,
    setConnected: note.setConnected,
  };
  fakes.set(handle, note);
  return handle;
}

/** A passkey's browser that creates a new vault on `note`. */
export async function adminBrowser(note: FakeNote): Promise<AdminBrowser> {
  const fake = fakes.get(note);
  if (!fake) throw new Error("Not a fake from fakeNote()");
  const handle: AdminBrowser = { note };
  browsers.set(handle, await kit.adminBrowser(fake));
  return handle;
}

/**
 * Approves the device showing `prompt`, as the link page does: it looks the
 * request up, types the pairing code, and publishes the change that lists
 * the device with its handoff.
 */
export function approveLink(
  admin: AdminBrowser,
  prompt: LinkPrompt,
): Promise<void> {
  return kit.approveLink(browserOf(admin), prompt);
}

/** Opens the admin's notepad, to write notes for a device to read and read back what it wrote. Call `lock()` when done. */
export async function openAdminVault(
  admin: AdminBrowser,
): Promise<AdminNotepad> {
  const runtime = await kit.openAdminVault(browserOf(admin));
  return {
    files: runtime.files,
    read: () => runtime.read(),
    async save(note) {
      await runtime.save(note);
    },
    async sync() {
      await runtime.sync();
    },
    lock: () => runtime.lock(),
  };
}

/**
 * Re-signs access with the admins alone, keeping the notes, so every linked
 * device loses its slot: its next open throws `AccessRemovedError` and a
 * running one locks on its next sync. Call `note.revokeAll()` as well to
 * revoke the devices' tokens, as a real removal does.
 */
export function dropDevices(admin: AdminBrowser): Promise<void> {
  return kit.dropDevices(browserOf(admin));
}

export function memoryStore<T>(): MemoryStore<T> {
  return kit.memoryStore<T>();
}
