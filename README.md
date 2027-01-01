# @flow-industries/seal

The end-to-end encrypted vault core behind [NOTE](https://note.flow.industries) and PLOT: the encrypted container and journal format, access slots and signed access statements, pins and their provenance, the vault session and its carry rules, the sync transport, and the device client that links a plugin or an agent to a vault.

Notes, paths and attachments are encrypted on the device. The vault lives as one encrypted record and its files on the server that hosts the person's AT Protocol account (their PDS). Every client reads it straight from there, with no credentials, since only ciphertext is public; NOTE's server makes the writes for the account. This package holds no UI, editor or renderer: an app supplies those.

This page says NOTE where either app is meant. [Another app's vault](#another-apps-vault) lists what differs between them.

## Link a device

```sh
bun add @flow-industries/seal
```

A device links once through a browser, where the person approves it with a passkey that already opens the vault. After that it opens the vault with its own seed and saves with a device token NOTE issued, without a passkey.

```ts
import {
  createDeviceSeed,
  linkDevice,
  openDeviceVault,
} from "@flow-industries/seal";

const seed = createDeviceSeed(); // keep it in the OS keychain, never in the vault folder
const options = {
  credentials, // a DeviceCredentialStore: NOTE's device tokens, kept like the seed
  checkpoints, // where the device keeps the pin it accepted
};

await linkDevice(seed, {
  ...options,
  label: "Laptop",
  onPrompt({ linkPage, userCode, pairingCode }) {
    // Open or show linkPage, built here from the host and the user code. The person types pairingCode there.
  },
});

const vault = await openDeviceVault(seed, options);
if (!(await vault.sync()).read) throw new Error("Couldn't reach the vault"); // don't plan against a local copy alone
const [note] = (await vault.read()).notes;
if (note) {
  const saved = await vault.saveNote({ ...note, source: `${note.source}\nmore` });
  await vault.saveNote({ ...note, ...saved, source: `${note.source}\nmore, again` });
}
await vault.stop();
```

`host` in the options names a NOTE server other than `https://note.flow.industries`. `fetch` hands the device your own HTTP client; it has to reach NOTE, `https://plc.directory` and whichever server hosts the account.

`sync()` resolves once every save that resolved before the call is on the PDS: when a sync is already running, it waits for one more run after it. If anything stays queued, for example because the PDS refused the run (offline, quota, rate limit), the status listener hears something other than `SYNCED`. It resolves with `{ read, unreadable }`: `read` says whether that sync read the vault from the PDS and applied it, and `unreadable` counts items the vault holds that this device can't read, such as a newer client's. Those are missing from `read()` but weren't deleted. Until one has, `read()` shows only what this device holds locally, which a fresh or offline device may not have filled yet, so don't plan moves or deletions against it.

The device also looks for changes on its own every 30 seconds, and saves its edits at most every 90 seconds, because a PDS counts uploads per day across every app that uses it. `sync()` always saves at once; call it after an edit that shouldn't wait.

- `SYNC_CONNECTION_FAILED`: the PDS or NOTE couldn't be reached, or answered with an outage. The next attempt follows on the same cadence, or after the wait the server named. A write cut off this way may still have landed, and the next sync reads what did.
- `SYNC_BUSY`: NOTE has too many uploads in flight. One more sync follows after its `Retry-After`, held to 1–60 seconds (5 when it sent none); automatic syncs wait for it, and `sync()` goes at once.
- `SYNC_OLDER_COPY`: the account's host took this device's newer items and then returned the same older copy again. Saves stop, and edits stay on this device, until it returns another record or the vault is opened again.
- `SYNC_UNDECIDED`: the host holds a version of some items that this device can't place. See below.
- `SYNC_RECONNECT_REQUIRED`: NOTE may no longer save for this account. The device keeps reading, and its edits stay local until the person signs in to NOTE again.
- `SYNC_QUOTA_REACHED`, `SYNC_RATE_LIMITED`, `SYNC_TOO_LARGE` and `SYNC_HOST_SIZE`: the save was refused, and automatic syncs back off, from one minute up to thirty. `parseSyncBackoff` reads the refusal and when it is tried again, and `refusalDetail()` gives the PDS's own words when it sent any.

A device call that throws, such as `openDeviceVault` when the connection fails, throws a `NoteError` with the server's code. `transientFailure(error)` reads it as a `TransientFailure`, `"connection"` or `"busy"`, or undefined for anything else, so you can word those two without showing the code. What a person has to act on is an `UnlockError` with a message written for them: `VaultMissingError` when the PDS says there is no vault, `AccessRemovedError` when the device was removed, `RelinkRequiredError` when it must be linked again.

`saveNote` resolves with the revision the saved content now has; pass it to the next save as `revision` and `digest`. A save on a revision the device can't place throws `NoteChangedError`: read the note again and reapply the edit. Moving an older view the person didn't edit only renames the note and keeps the newer text.

By default, a base the device can still place on an older revision counts as an edit of that revision. So an edited save made on a view that is no longer current replaces whatever landed since, including another device's edit that a sync brought in after you read; the newer text survives only in local history. To push changes planned from an earlier read, use compare-and-swap. Pass `{ current: true }` to `saveNote` or `saveAttachment`, or pass the base as the last argument of `rename(id, path, base)` or `remove(id, base)`. Each then throws `NoteChangedError` unless the base names the stored revision itself. It also throws when a sync lands while the write is committing, even one that brought in an unrelated note, so the expected handling is the same either way: read again and retry.

Attachments follow the same rules. `listAttachments()` lists them without their bytes (`id`, `path`, `mime`, `size`, `revision`, `digest`), `readAttachment(id)` returns one's bytes, and `saveAttachment({ id, path, bytes, revision, digest })` resolves with the new revision. `rename` and `remove` take a note or an attachment. Moving a note rewrites the links to it; moving an attachment leaves them as written, so save the notes that link to it. If your editor already rewrote links for the new names, push the rewritten notes as they are and tell the move which notes to leave alone: `repairLinks` in the options of `rename(id, path, base, options)` or `saveNote(note, options)` takes `true` (the default, repair every linking note), `false` (repair none), or a function that receives each linking note's path and returns whether to repair it. Repairing a note the editor already fixed would re-target its links wherever names swap or chain. Obsidian, with "Automatically update internal links" on, rewrites only the `.md` notes it indexes, so for a move it made pass `(path) => !path.endsWith(".md")`, and NOTE still repairs `.mdx` notes; for a move it didn't see, keep the default. A `rename` to the path the item already has writes nothing and resolves with its current revision, so it is safe to call as an idempotent "be here" step.

### When a note is deleted for good

Every device that takes the deletion replaces its copy with it, and the text leaves the vault. Only an edit that never reached the host is kept, as a new note named `recovered draft` beside the old place, or in the trash if the person had trashed the note. The same goes for a version the host lost, described next. Earlier versions stay in each device's local history, encrypted, until its budget pushes them out.

### When the account's host goes back

A host restored from a backup returns an older record. A device never takes older text over its own:

- **It knows the revision.** The device published or read exactly that revision before, or the record lacks an item it knows the host held. It publishes its own version again, unchanged and with its original signature. `restoredAt()` then says when, for a line such as `RESTORED_NEWER`; the status is `SYNCED`. Until that save lands, the status isn't. A device that holds only part of the newer history puts back its part, and the others put back theirs.
- **It can't place the revision.** It may be an older one the device never saw, or another device's edit made after the host went back. The device replaces neither. Those items (`undecided()`) wait with their edits under `SYNC_UNDECIDED`, and everything else syncs. They continue once the host moves on, or once the person chooses `keepBoth()`, which saves the host's version as a copy beside this device's.
- **Another device already wrote past it.** That revision wins the item, and this device's version is kept beside it as a conflict copy. The device remembers, across restarts, which of its versions the host lost, so this also holds when the other device goes on writing while an item waits.

Until the host has such a version again, it counts as unsent: a re-key by someone else leaves it in `stranded`, like any other edit.

The device client hands out only the session's own operations: read, save, rename, trash, merge or extract, and sync. It never exposes raw entries, keys or a signer. It signs only what the device itself wrote: moving, trashing or merging another admin's code writes it unsigned and reports a `TrustLoss`.

Each seed keeps its own local database, named after its recipient id, so two linked devices on one origin, such as two vaults in one desktop app, never share an outbox. Passkey and recovery sessions keep their `flow-note:<did>:<vault>` names, and another app's databases start with its own prefix. To unlink a device from its own side, call `unlinkDevice(options)`: its tokens stop at once, and it stays in the vault's access list until the person removes it in NOTE. When a device is unlinked, `await vault.stop()` and then `deleteDeviceStorage(seed)`: `stop()` resolves only once no write is in flight and sync has stopped, so nothing races the deletion; edits not yet synced go with it, and no other seed's or passkey's database is touched. To keep the databases in an IndexedDB of your own, pass `indexedDB: { factory, keyRange }` in the device options and to `deleteDeviceStorage`. Pass it the same `app` too, if you set one.

### Merge an attachment changed in two places

When this device and another writer change one attachment at once, sync keeps both: the host's version stays, and this device's is saved beside it as a conflict copy. An app that understands its files can join them instead, with `mergeFile` in the device options:

```ts
const vault = await openDeviceVault(seed, {
  ...options,
  mergeFile: ({ path, base, mine, theirs }) =>
    base && path.endsWith(".json") ? mergeJson(base, mine, theirs) : null,
});
```

It returns the bytes to save in place of both, or null to keep them as two files. These count as null too: a throw, anything but a `Uint8Array`, more than 32,000,000 bytes (no device could read the file back), and no answer within 10 seconds. The merged bytes are saved on top of the host's version with the next sync.

- `base` is the host's last revision that this device's edit includes, so a three-way merge can tell an addition from a deletion. It is null when both sides created the file, for an edit saved before the app had a `mergeFile`, and when the answer to a save was lost and `theirs` may be built on it. Without it an addition and a deletion look alike, so return null if that matters. While an edit waits to sync, the device keeps that revision's bytes beside it, encrypted, so a waiting edit takes up to twice its space.
- After it returns null, both files stay and `theirs` becomes the next `base`, although this device's file may never have had what `theirs` added.
- It runs inside a sync, which waits for it, and may run again when another write lands meanwhile, so it should be quick and change nothing itself. `stop()` waits for it too. The 10 seconds can't cut short code that never yields.
- It is asked only when both versions have the same path and neither is in the trash or deleted.
- It is never asked about a revision written after this device saw the host go back. **This has a limit.** If the host goes back and another device saves before this one next syncs, this device can't tell: what the host lost looks as if the other device deleted it, and a three-way merge deletes it here too, with no copy. An app that can't accept that should keep earlier versions of its own, or return null when `theirs` lacks more than it expects.
- **A merged file usually has no signature.** A linked device's merge never has one, and it drops the one the file had, so the file shows an unknown writer. A passkey's session signs a merge only when passkeys it trusts signed both sides. That signature then covers bytes your hook produced and nobody typed, so don't merge files that hold code unless you mean that.
- A revision you read before the merge is no longer the stored one, so a compare-and-swap save on it throws `NoteChangedError`: read the file again.

### Test without a server

`@flow-industries/seal/testing` runs a whole link in memory: `fakeNote()` is NOTE's server and the PDS behind one `fetch` (`fakeNote(PLOT_APP)` is another app's), `adminBrowser(note)` is a passkey's browser with a new vault, `approveLink(admin, prompt)` approves a device as the link page does, `openAdminVault(admin)` opens the passkey's own notepad to write and read notes, or opaque files through its `files`, `dropDevices(admin)` re-signs access without any device, and `memoryStore()` stands in for the keychain. Pass `TEST_HOST` as the host and `note.fetch` as `fetch`; `note.violations` lists any rule a device broke, `note.revokeAll()` revokes every device's tokens, and `note.setConnected(false)` withdraws NOTE's permission to save. The kit's own types (`FakeNote`, `AdminBrowser`, `AdminNotepad`, `AdminNote`, `MemoryStore`) are its whole surface and follow semver. It uses synthetic keys and is never part of the device entry.

### Runtime requirements

- **IndexedDB.** The local database is IndexedDB through Dexie, which reads the global `indexedDB` once, when it is imported. Under Node, load `fake-indexeddb/auto` before this package: make it the first import of the entry you bundle. Or hand the device an IndexedDB of its own with `indexedDB: { factory, keyRange }` in its options.
- **`fake-indexeddb` is memory only.** Edits not yet synced die with the process. Before exiting, `await vault.sync()` after your last save, check that the last status you heard is `SYNCED`, then `await vault.stop()`. `stop()` never uploads by itself, since it is also how an unlinked device shuts down and must work offline. Electron and browsers keep a real IndexedDB on disk.
- **Bundle size.** The device entry bundles to about 1.6 MB for Node, with no editor, renderer or UI code (`bun run size`).

## Another app's vault

A `VaultApp` says whose vault it is: the app's name in messages, its server, the collection of its record, the prefix of its local databases, the prefixes of its device tokens and the format of its recovery files. `NOTE_APP` and `PLOT_APP` are the two there are. Everything that differs takes one as `app` and means `NOTE_APP` without it. It is always passed and never set, so one process can hold vaults of both.

```ts
import { linkDevice, openDeviceVault, PLOT_APP } from "@flow-industries/seal";

const options = { app: PLOT_APP, credentials, checkpoints };
await linkDevice(seed, { ...options, label: "Agent", onPrompt });
const vault = await openDeviceVault(seed, options);
```

Pass the same `app` to `unlinkDevice` and `deleteDeviceStorage`. A client given another app's record, device tokens or recovery file refuses it.

### Why the apps share the `flow-note/…` strings

Those strings name the format, not an app, so both apps seal and sign under the same ones. That is sound because the inputs beside them never match:

- **Passkeys.** The browser gives each domain its own passkeys, and a passkey's PRF answer belongs to that domain, so one person's passkeys derive unrelated keys in the two apps.
- **Vaults.** Every vault has a random id and a random key, and each sealed item and signed statement names the account and the vault it belongs to. A container names only the account outside its encryption, and there the random key keeps vaults apart. Nothing from one vault opens or verifies in another, whichever app it is.
- **Recovery files.** Each one holds a random seed for one vault and carries its app's format; the other app refuses it.
- **Device seeds.** This one is up to you: make a fresh seed with `createDeviceSeed()` for each app. One seed linked to both would show the same public keys in both vaults and tie the two together.

**Link requests are the exception.** A device's request to be linked names neither the app nor the account, because the device doesn't know the account yet. So a hostile server of one app could pass a request on to the other app's server and show the person the other app's code. If they then approved it on the other app's own page, that server would hold a device token there. It could damage that vault's contents, but it could read nothing, because the key is sealed to the device and not to the server. Anyone can try the same with a device of their own, so separate strings wouldn't prevent it; what protects the person is approving only a link they started, on the page of the app they started it in.

### Opaque files

PLOT keeps no notes. It stores each chart as one file, and `VaultFiles` is what a passkey's session offers for that, as `runtime.files`:

| Call | Does |
| --- | --- |
| `list()`, `listTrash()` | the files, or those in the trash, without their bytes: `id`, `path`, `mime`, `size`, `revision`, `digest` |
| `read(id)` | one file's bytes |
| `save({ id, path, bytes, mime?, revision?, digest? })` | creates a file, or replaces one; resolves with its new revision |
| `rename(id, path, base)` | moves a file and keeps its bytes |
| `remove(id, base)`, `restore(id, base)` | into the trash, and out of it under a new id |
| `erase(id, base)` | deletes a file for good |

They are the items a linked device reaches with `listAttachments`, `readAttachment` and `saveAttachment`, so both see the same files. No call reads the bytes as text, rewrites a link or runs Markdown or MDX code, and each refuses a note or a folder. A path can't end in `.md` or `.mdx`, which only notes have.

Every write is compare-and-swap. An existing file needs the `revision` and `digest` the edit was made on, and the write throws `NoteChangedError` when that is no longer the stored revision. `mergeFile` works here as on a device; pass it in the `services` of the unlock port.

An app that hears of a change to the vault, for example from its server, calls `runtime.syncWhenDue()`. It reads at once and saves only when a save is due. `sync()` always saves, so two open writers that called it on each other's changes would never stop.

## Modules

Only two entry points are supported, and only they follow semver: the root, `@flow-industries/seal`, which is the device client, and `@flow-industries/seal/testing`. Everything under `@flow-industries/seal/internal/*` is there for NOTE and PLOT alone. It mirrors the source tree and may change in any release, a patch included, so don't build on it:

| Subpath | Holds |
| --- | --- |
| `crypto/index`, `crypto/container` | item envelopes, recovery files, the padded container and its journal |
| `crypto/sealed-box` | boxes sealed to one recipient with X-Wing |
| `crypto/slots`, `crypto/access` | access slots, recipients, signed access statements and pins |
| `crypto/authorship`, `crypto/link` | entry signatures and run policy, device linking |
| `note/*` | NOTE's server as a browser and a device use it, and public reads from the PDS |
| `sync/*` | snapshots and journals, the vault transport, the sync engine, re-keying |
| `vault/*` | the local database, the vault session and its carry rules, opaque files, links and paths |
| `app/*` | app profiles, unlock (passkey, recovery and seed), runtimes, recipient names |
| `links/*`, `writing/*`, `markdown/*` | link rewriting on rename, metadata and tags, merge and extract, the note dialect |

For example, `import { createSession } from "@flow-industries/seal/internal/vault/session"`. A session's host lends it a preview planner and a search index through `SessionServices`; without them `assetsForNote` and `search` refuse.

## Security model

- **Encryption.** Each item is sealed under the vault key with XChaCha20-Poly1305, bound to its account, vault, epoch, id and revision. The container encrypts each publication with AES-256-GCM in whole 4 MiB chunks, so a PDS reader sees when the vault changed and its size class, not its contents.
- **Access.** The vault key sits in fixed access slots sealed to each recipient: a passkey (through its PRF), a linked device or agent seed, or a recovery file. Only an admin, a passkey or the recovery file, can sign a statement that changes who has access.
- **Quantum computers.** Slots and the link handoff are sealed with X-Wing, which combines X25519 with ML-KEM-768, so a copy of a vault kept today stays closed to a quantum computer later, and to a flaw in either one. The ciphers and hashes are 256-bit and symmetric. Signatures (access, authorship, device proof) are still Ed25519. Forging one later opens nothing already written. But whoever could forge an admin’s signature, had access once, and has the host’s help could move the vault to a key of their own and read what is written after that.
- **Pins.** Every client pins the admin set it last accepted and refuses any statement that set didn't sign. A linked device never trusts on first use: it starts from the pin its approving admin sealed to it, under a key derived from the pairing code.
- **Linking.** The device sends NOTE's server only its public keys, an Argon2id commitment to a fresh pairing code of eight Crockford base32 characters (shown as `XXXX XXXX`, and never one a user code types as, since the server issues those), and a signature proving it holds its key. The server never sees the code. The device refuses a link that takes longer than ten minutes on its own clock, and builds the link page itself from the user code rather than open an address the server chose.
- **NOTE's server.** It never receives a key, a seed or plaintext. It refuses a device's write that changes an access slot, and nothing it signs or issues is ever key material.
- **Authorship.** Every revision is signed by whoever wrote it. Code in a note runs only when an admin the session trusts signed its exact revision. A write never signs code it didn't type: moving, trashing or merging another admin's code writes it unsigned and reports a `TrustLoss`.
- **Custody.** A device seed and its device tokens are bearer secrets. Keep them outside the vault folder, in the OS keychain or Electron `safeStorage`.
- **Limit.** Authenticated encryption proves integrity, not freshness. A fresh device can't tell a replay of an older authenticated state within the same epoch. A device that already opened the vault can (see above), but a host that goes back past a change to who has access still locks it.

## Frozen formats

Production vaults depend on these bytes, so they never change in place:

- the vault record (`industries.flow.note.vault`, or `industries.flow.plot.vault` for PLOT) and item records;
- the container and journal framing and their chunk size;
- every `flow-note/…` domain-separation string, salt derivation and signing message;
- recipient-id derivation and the number of access slots;
- both apps' profiles, `NOTE_APP` and `PLOT_APP`: changing a collection, prefix or recovery format strands what was stored under it.

A new format gets a new version, and its reader ships before any writer. `tests/golden-vault.test.ts` opens a vault kept byte for byte since the current format began, and the container tests carry further golden vectors. A change that breaks any of them is a format change, never a test to update.

0.6.0 was such a change: access slots moved to X-Wing and the vault record to `version: 3`. Nothing reads a `version: 2` record any more. Reading one throws `VaultOutdatedError`, which names the record so that a new vault can replace it. A device that pinned the current format throws `VaultRolledBackError` instead, since its host went back.

The link code (the device secret, with its goldens in the same files) is not a vault format: no vault stores it, and a handoff sealed under it is read only within its link's ten-minute window. Its format may change only in a new minor version that says so, as 0.2.0 did when it went from twelve digits to eight symbols, and 0.3.0 when it replaced `LinkPrompt.verificationUri` with `linkPage`, which the device builds itself. Outside such a version, a broken link-code golden means the change is wrong, like any other.

## Development

Use Bun 1.4.2 and `bun x bun@1.4.2 install --frozen-lockfile`.

```sh
bun run lint        # Biome, extending @flow-industries/lint
bun run typecheck
bun test            # the unit and golden tests
bun run test:node   # a device links, saves, syncs and reads back under Node
bun run test:package  # builds dist and loads every module through the package exports
bun run size        # bundles the device entry and checks what it reaches
```

## Releasing

Change `version` in `package.json` and merge it. The push to `main` runs `.github/workflows/publish.yml`, which publishes that exact version through npm trusted publishing. There is no npm token. Never publish by hand.

The one exception is 0.1.0. It was published once by hand, to create the package on npm, because npm attaches a trusted publisher only to a package that already exists. Every later version publishes from `publish.yml`.
