# AGENTS.md

This file provides guidance to agents working with code in this repository.

`@flow-industries/seal` is the end-to-end encrypted vault core behind NOTE (note.flow.industries) and PLOT (plot.flow.industries): the container and journal format, access slots and signed access statements, pins, the vault session and its carry rules, the sync transport, the client for NOTE's server and the account's own, and the device client. It has no DOM, editor, renderer or UI. Read `README.md` for the security model.

## Layout

`src/index.ts` is the device client's entry and `src/testing/` the in-memory NOTE kit: these two are the only supported API, held by semver. Every module is also reachable as `@flow-industries/seal/internal/<path>` for NOTE and PLOT alone, with no semver promise; `src/` mirrors the tree they consume. A session's preview planner, search index and file merge are injected (`SessionServices`), never imported: nothing under `src/` may reach Babel, MDX, CodeMirror, React or a worker. `bun run size` fails if the device bundle does.

Imports are relative with a `.ts` extension; `tsc` rewrites them to `.js` in `dist/`.

## Two apps

`src/app/profile.ts` holds everything that differs between NOTE's vaults and PLOT's. Code that needs it takes a `VaultApp` as an option that defaults to `NOTE_APP`, and hands it on to whatever it calls. Never keep the current app in module state: one process may hold vaults of both. Never write a collection, database prefix, token prefix or host as a literal elsewhere, and never let a NOTE vault's bytes, database names or messages change for PLOT's sake; `src/app/profile.test.ts` pins them.

`src/vault/files.ts` is the only door an app without notes uses. Keep it free of links, Markdown and MDX.

## Frozen formats

Every byte a vault stores is frozen: the record and item schemas, container and journal framing, every `flow-note/…` domain-separation string, salt derivation, signing message, recipient-id derivation and the slot count. Production vaults depend on them. Both apps share the `flow-note/…` strings, which name the format; don't add an app's name to one (README, "Why the apps share the `flow-note/…` strings"). Never edit one in place; a new format gets a new version, and its reader ships before any writer. `tests/golden-vault.test.ts` and its fixture hold a vault kept since the current format began (0.6.0, record `version: 3`), and the container tests carry further golden vectors. 0.6.0 dropped the reader for `version: 2` because no vault needed it; a version with vaults in use keeps its reader. If a change breaks one of them, the change is wrong, not the test.

The link code (the device secret) is the one golden that isn't a vault format: no vault stores it, and its handoff is read only within the link's ten-minute window. It may change only in a new minor version that says so (0.2.0 moved it from twelve digits to eight symbols that never take a user code's shape). Outside such a version, a broken link-code golden means the change is wrong, as with every other golden.

## Security rules

- Never serialize keys, seeds, PRF output, recovery material or plaintext into logs, errors, URLs or telemetry.
- A write never signs code it didn't type, and the device client never exposes raw entries, keys or a signer.
- A device never trusts on first use: it starts from the pin its approving admin handed it.
- Nothing public becomes key material: no OAuth or device token, DID or other identifier. No request to a server carries a key, a seed or plaintext.
- The vault is read from the account's own server without credentials. Only an explicit `RecordNotFound` means there is no vault; every other failure throws, so an outage never starts a new one.
- Only a passkey or recovery admin signs a change to who has access.

## Code style

No comments that say what code does. Doc comments for public APIs and sparse comments explaining why are fine. No emoji in logs.

## Before a PR

Use Bun 1.4.2 (`bun x bun@1.4.2 install --frozen-lockfile`). Run `bun run lint`, `bun run typecheck`, `bun test`, `bun run test:node`, `bun run test:package` and `bun run size`. All of them run in CI.

## Publishing

The package publishes to npm automatically when `version` in `package.json` changes on `main`: `.github/workflows/publish.yml` publishes that exact version through npm trusted publishing (GitHub OIDC, no token). Never run `npm publish` by hand, and never rename `publish.yml`, which the trusted publisher on npmjs.com names. A merge without a version change publishes nothing. The one exception was 0.1.0, published once by hand to create the package, because npm attaches a trusted publisher only to a package that already exists; don't take it as precedent.

The publish job runs in the GitHub environment `npm`, which the trusted publisher on npmjs.com names. Its deployment branches must be limited to `main` in the repo's settings, or anyone who can push a branch can dispatch `publish.yml` from it and publish. That rule lives only in GitHub's settings, not in this repo: if the environment is ever recreated, restrict it again before the next version bump merges.
