import {
  type AssetSummary,
  ChangedElsewhereError,
  type RevisionBase,
  type VaultSession,
} from "./session.ts";
import { StaleWriteError } from "./storage.ts";

/**
 * A write named no revision of an existing item that it may replace, so it
 * can't tell the person's edit from a stale copy: read the item again and
 * reapply the edit.
 */
export class NoteChangedError extends Error {
  constructor() {
    super("This note changed. Read it again.");
  }
}
/** A compare-and-swap write that lost its race reads, to the caller, as any other changed item. */
export async function swapped<T>(current: boolean, write: () => Promise<T>) {
  try {
    return await write();
  } catch (error) {
    if (
      error instanceof ChangedElsewhereError ||
      (current && error instanceof StaleWriteError)
    )
      throw new NoteChangedError();
    throw error;
  }
}

/** A file as a list shows it: everything but its bytes. */
export type VaultFile = AssetSummary;
/** A file to save: one that exists names the revision its bytes were made on, and a new one names none. */
export interface VaultFileWrite {
  id: string;
  path: string;
  bytes: Uint8Array;
  /** Defaults to the type the bytes show, else the file's earlier type. */
  mime?: string;
  revision?: string;
  digest?: string;
}
/**
 * The vault as opaque files, for an app that stores no notes. They are the
 * items a notepad calls attachments: nothing here reads their bytes as text,
 * rewrites a link or runs code, and each call refuses a note or a folder.
 *
 * Every write is compare-and-swap. It throws `NoteChangedError` unless its
 * base names the stored revision, and also when another write or a sync lands
 * while it commits, even one that touched another file: read again and retry.
 */
export interface VaultFiles {
  /** Every file outside the trash. */
  list(): Promise<VaultFile[]>;
  /** Every file in the trash, which a linked device's `remove` fills too. */
  listTrash(): Promise<VaultFile[]>;
  /** The bytes of a file outside the trash, as a copy the caller may zero. */
  read(id: string): Promise<Uint8Array>;
  /**
   * Creates the file, or replaces its bytes and path, and resolves with its new
   * revision. A path another file holds is refused, and so is one ending in
   * `.md` or `.mdx`, which only notes have.
   */
  save(file: VaultFileWrite): Promise<RevisionBase>;
  /** Moves the file and keeps its bytes. The path it already has writes nothing. */
  rename(id: string, path: string, base: RevisionBase): Promise<RevisionBase>;
  /** Moves the file to the trash, where its bytes stay in the vault. */
  remove(id: string, base: RevisionBase): Promise<void>;
  /** Takes the file out of the trash under a new id, which it resolves with, back in its folder. */
  restore(id: string, base: RevisionBase): Promise<string>;
  /** Deletes the file for good, from the trash or not: its bytes leave the vault with the next sync. */
  erase(id: string, base: RevisionBase): Promise<void>;
}

export function vaultFiles(session: VaultSession): VaultFiles {
  return {
    list: () => session.listAssets(),
    listTrash: () => session.listAssets(true),
    read: (id) => session.openAsset(id),
    save: ({ id, path, bytes, mime, revision, digest }) =>
      swapped(true, async () => {
        const base =
          revision && digest ? { revision, digest, current: true } : undefined;
        if (!(await session.places(id, base))) throw new NoteChangedError();
        return session.saveAsset(id, path, bytes, base, mime);
      }),
    rename: (id, path, base) =>
      swapped(true, () => session.moveAsset(id, path, base)),
    remove: (id, base) =>
      swapped(true, async () => {
        await session.assertAsset(id, base);
        await session.remove(id, undefined, base);
      }),
    restore: (id, base) =>
      swapped(true, async () => {
        await session.assertAsset(id, base);
        return session.restore(id, undefined, true);
      }),
    erase: (id, base) =>
      swapped(true, async () => {
        await session.assertAsset(id, base);
        await session.permanentRemove(id, base);
      }),
  };
}
