import { markedName, newId, type VaultItem } from "../vault/model.ts";
export function conflictName(item: VaultItem, label = "conflict"): string {
  return markedName(item, `${label} ${newId().slice(0, 8)}`);
}
/** Beside `local` in its folder while that folder is one of the live `folders`, else at the top level. */
function besideIn(local: VaultItem, folders: ReadonlySet<string>) {
  return local.parent !== null && folders.has(local.parent)
    ? local.parent
    : null;
}
/**
 * The copy that keeps `local` when another writer's revision takes its
 * item's place: a new item named after it and placed beside it (`besideIn`),
 * so its relative links and imports still resolve.
 */
export function conflictCopy(
  local: VaultItem,
  folders: ReadonlySet<string>,
): VaultItem {
  return {
    ...local,
    id: newId(),
    parent: besideIn(local, folders),
    name: conflictName(local),
  };
}
/** `conflictCopy` for an edit whose item another writer deleted. */
export function draftAfterTombstone(
  local: VaultItem,
  folders: ReadonlySet<string>,
): VaultItem {
  return {
    ...local,
    id: newId(),
    parent: besideIn(local, folders),
    name: conflictName(local, "recovered draft"),
    permanent: false,
    trashed: false,
  };
}
