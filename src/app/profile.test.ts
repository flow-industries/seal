import { afterEach, beforeEach, expect, test } from "bun:test";
import Dexie from "dexie";
import { IDBFactory, IDBKeyRange } from "fake-indexeddb";
import { createRecoverySeed } from "../crypto/index.ts";
import {
  createDeviceSeed,
  type DeviceCheckpoint,
  type DeviceOptions,
  type DeviceVault,
  deleteDeviceStorage,
  type LinkPrompt,
  linkDevice,
  NoteChangedError,
  openDeviceVault,
} from "../device/client.ts";
import { publicVault } from "../note/pds.ts";
import type { DeviceCredentials } from "../note/types.ts";
import {
  type AdminBrowser,
  adminBrowser,
  approveLink,
  type FakeNote,
  fakeNote,
  memoryStore,
  openAdminVault,
  TEST_DID,
  TEST_HOST,
} from "../testing/kit.ts";
import { databaseName, vaultDatabaseNames } from "../vault/storage.ts";
import { NOTE_APP, PLOT_APP, type VaultApp } from "./profile.ts";
import { recoveryFileName } from "./recipients.ts";
import { VaultMissingError } from "./runtime.ts";
import { recoveryRecipient, unlockVault } from "./unlock.ts";

const text = (value: string) => new TextEncoder().encode(value);
const chart = "charts/system.json";
const open: { stop(): void | Promise<void> }[] = [];
Dexie.dependencies.IDBKeyRange = IDBKeyRange;
beforeEach(() => {
  Dexie.dependencies.indexedDB = new IDBFactory();
});
afterEach(async () => {
  for (const vault of open.splice(0)) await vault.stop();
});

async function linked(
  admin: AdminBrowser,
  app: VaultApp,
  mergeFile?: DeviceOptions["mergeFile"],
) {
  const seed = createDeviceSeed();
  const options: DeviceOptions = {
    app,
    mergeFile,
    host: TEST_HOST,
    fetch: admin.note.fetch,
    credentials: memoryStore<DeviceCredentials>(),
    checkpoints: memoryStore<DeviceCheckpoint>(),
  };
  const shown = Promise.withResolvers<LinkPrompt>();
  const linking = linkDevice(seed, {
    ...options,
    label: "Agent",
    onPrompt: shown.resolve,
  });
  await approveLink(admin, await shown.promise);
  await linking;
  const vault: DeviceVault = await openDeviceVault(seed, options);
  open.push(vault);
  return { seed, options, vault };
}
async function passkey(admin: AdminBrowser) {
  const runtime = await openAdminVault(admin);
  open.push({ stop: () => runtime.lock() });
  // The sync that opening starts would otherwise land inside a later write, which then rightly loses its race.
  await runtime.sync();
  return runtime;
}

test("PLOT keeps its own vault, which a passkey and a linked agent share", async () => {
  const note = fakeNote(PLOT_APP);
  const admin = await adminBrowser(note);
  const { vault, options, seed } = await linked(admin, PLOT_APP);
  const id = crypto.randomUUID();
  await vault.saveAttachment({ id, path: chart, bytes: text("{}") });
  await vault.sync();

  expect(note.record()).toMatchObject({
    uri: `at://${TEST_DID}/industries.flow.plot.vault/vault`,
    value: { $type: "industries.flow.plot.vault", version: 3 },
  });
  const credentials = await options.credentials.read();
  expect(credentials?.accessToken).toStartWith("fpd_");
  expect(credentials?.refreshToken).toStartWith("fpdr_");

  const runtime = await passkey(admin);
  await runtime.sync();
  const [file] = await runtime.files.list();
  expect(file).toMatchObject({ id, path: chart });
  expect(await runtime.files.read(id)).toEqual(text("{}"));

  const names = await Dexie.getDatabaseNames();
  expect(names).not.toBeEmpty();
  for (const name of names) expect(name).toStartWith("flow-plot:");
  expect(await vaultDatabaseNames()).toEqual([]);
  expect((await vaultDatabaseNames({ app: PLOT_APP })).sort()).toEqual(
    names.sort(),
  );
  await vault.stop();
  await deleteDeviceStorage(seed, { app: PLOT_APP });
  expect(await vaultDatabaseNames({ app: PLOT_APP })).toHaveLength(1);
  expect(note.violations).toEqual([]);
}, 30_000);

test("a linked agent merges its edit with one a person saved meanwhile", async () => {
  const admin = await adminBrowser(fakeNote(PLOT_APP));
  const { vault } = await linked(admin, PLOT_APP, ({ mine, theirs }) =>
    Uint8Array.from([...theirs, ...mine]),
  );
  const id = crypto.randomUUID();
  const base = await vault.saveAttachment({ id, path: chart, bytes: text("") });
  await vault.sync();
  const runtime = await passkey(admin);
  await runtime.sync();
  const [file] = await runtime.files.list();
  await runtime.files.save({
    ...file,
    id,
    path: chart,
    bytes: text("person "),
  });
  await runtime.sync();
  await vault.saveAttachment(
    { id, path: chart, bytes: text("agent"), ...base },
    { current: true },
  );
  await vault.sync();
  await runtime.sync();
  const [merged] = await vault.listAttachments();
  expect(await runtime.files.list()).toMatchObject([
    { id, path: chart, digest: merged?.digest },
  ]);
  expect(await runtime.files.read(id)).toEqual(text("person agent"));
}, 30_000);

test("a merge that never answers keeps both files, and the device still stops", async () => {
  const admin = await adminBrowser(fakeNote(PLOT_APP));
  const asked = Promise.withResolvers<void>();
  const { vault, seed, options } = await linked(admin, PLOT_APP, () => {
    asked.resolve();
    return new Promise(() => {});
  });
  const id = crypto.randomUUID();
  const base = await vault.saveAttachment({ id, path: chart, bytes: text("") });
  await vault.sync();
  const runtime = await passkey(admin);
  const [file] = await runtime.files.list();
  await runtime.files.save({ ...file, id, path: chart, bytes: text("person") });
  await runtime.sync();
  await vault.saveAttachment({
    id,
    path: chart,
    bytes: text("agent"),
    ...base,
  });
  const syncing = vault.sync();
  await asked.promise;
  await vault.stop();
  await syncing;
  // Stopping ended the sync, so the device's edit waits for the next one.
  const reopened = await openDeviceVault(seed, {
    ...options,
    mergeFile: undefined,
  });
  open.push(reopened);
  await reopened.sync();
  const kept = await Promise.all(
    (await reopened.listAttachments()).map(async (attachment) =>
      new TextDecoder().decode(await reopened.readAttachment(attachment.id)),
    ),
  );
  expect(kept.sort()).toEqual(["agent", "person"]);
}, 30_000);

/** One account's host answering for both apps with the record of `note`. */
const relabelled =
  (note: FakeNote, asked: VaultApp, held: VaultApp, uri = held.collection) =>
  async (url: string, init: RequestInit) => {
    const answer = await note.fetch(
      url.replace(asked.collection, held.collection),
      init,
    );
    if (!url.includes("getRecord")) return answer;
    const body = await answer.json();
    return Response.json({
      ...body,
      uri: `at://${TEST_DID}/${uri}/vault`,
    });
  };

for (const [app, other] of [
  [NOTE_APP, PLOT_APP],
  [PLOT_APP, NOTE_APP],
] as const) {
  test(`${app.name} refuses ${other.name}'s record, tokens and recovery file`, async () => {
    const note = fakeNote(other);
    const admin = await adminBrowser(note);
    // The account has the other app's vault and none of this one's.
    expect(await publicVault(TEST_DID, { app, fetch: note.fetch }).read()).toBe(
      null,
    );
    for (const uri of [other.collection, app.collection])
      await expect(
        publicVault(TEST_DID, {
          app,
          fetch: relabelled(note, app, other, uri),
        }).read(),
      ).rejects.toMatchObject({ code: "INVALID_RESPONSE" });
    await expect(unlockVault({ ...admin.port, app })).rejects.toThrow();

    const { seed, options } = await linked(admin, other);
    const requests: string[] = [];
    await expect(
      openDeviceVault(seed, {
        ...options,
        app,
        fetch: (url, init) => {
          requests.push(url);
          return note.fetch(url, init);
        },
      }),
    ).rejects.toThrow(`These credentials aren't ${app.name}'s.`);
    expect(requests).toEqual([]);
    const credentials = memoryStore<DeviceCredentials>();
    await expect(
      linkDevice(createDeviceSeed(), {
        ...options,
        credentials,
        app,
        label: "Agent",
        onPrompt: (prompt) => void approveLink(admin, prompt),
      }),
    ).rejects.toThrow();
    expect(await credentials.read()).toBe(null);

    const vault = crypto.randomUUID();
    const { file } = await createRecoverySeed(TEST_DID, vault, other);
    expect(file.format).toBe(other.recoveryFormat);
    await recoveryRecipient(file, TEST_DID, vault, other);
    await expect(recoveryRecipient(file, TEST_DID, vault, app)).rejects.toThrow(
      "Recovery belongs to another vault",
    );
    for (const recovery of [
      { recovery: file, sessionOnly: true },
      { startOver: { cid: "cid", recovery: file } },
    ])
      await expect(
        unlockVault({ ...admin.port, app }, recovery),
      ).rejects.toThrow();
  }, 30_000);
}

test("an app's setup refuses another app's recovery file before it writes anything", async () => {
  const { port } = await adminBrowser(fakeNote(PLOT_APP));
  const { file } = await createRecoverySeed(TEST_DID, crypto.randomUUID());
  let published = 0;
  await expect(
    unlockVault(
      {
        ...port,
        checkpoint: async () => null,
        readHeader: async () => null,
        publish: async () => {
          published++;
        },
      },
      { setup: file },
    ),
  ).rejects.toThrow("Recovery belongs to another vault");
  expect(published).toBe(0);
});

test("without a profile everything is NOTE's", async () => {
  expect(databaseName("did:plc:a", "v", 1)).toBe("flow-note:did:plc:a:v");
  expect(databaseName("did:plc:a", "v", 2, "n")).toBe(
    "flow-note:did:plc:a:v:2#n",
  );
  expect(databaseName("did:plc:a", "v", 2, "n", PLOT_APP)).toBe(
    "flow-plot:did:plc:a:v:2#n",
  );
  const day = new Date("2026-12-31T00:00:00Z");
  expect(recoveryFileName("abcdef", day)).toBe(
    "NOTE-recovery-2026-12-31-abcd.json",
  );
  expect(recoveryFileName("abcdef", day, PLOT_APP)).toBe(
    "PLOT-recovery-2026-12-31-abcd.json",
  );
  expect(new VaultMissingError(false).message).toBe(
    "Your account has no notepad yet. Set one up in NOTE first.",
  );
  expect(new VaultMissingError(false, PLOT_APP).message).toContain("in PLOT");
  expect((await createRecoverySeed("did:plc:a", "v")).file.format).toBe(
    "flow-note-recovery",
  );
});

test("NoteChangedError meets a stale write to a file", async () => {
  const runtime = await passkey(await adminBrowser(fakeNote(PLOT_APP)));
  const { files } = runtime;
  const id = crypto.randomUUID();
  const first = await files.save({ id, path: chart, bytes: text("1") });
  const second = await files.save({
    id,
    path: chart,
    bytes: text("2"),
    ...first,
  });
  const stale = [
    () => files.save({ id, path: chart, bytes: text("3"), ...first }),
    () => files.save({ id, path: chart, bytes: text("3") }),
    () => files.rename(id, "charts/other.json", first),
    () => files.remove(id, first),
    () => files.erase(id, first),
  ];
  for (const write of await Promise.allSettled(stale.map((write) => write())))
    expect(write).toMatchObject({
      status: "rejected",
      reason: expect.any(NoteChangedError),
    });
  expect(await files.read(id)).toEqual(text("2"));

  const moved = await files.rename(id, "charts/other.json", second);
  expect(await files.rename(id, "charts/other.json", moved)).toEqual(moved);
  await files.remove(id, moved);
  expect(await files.list()).toEqual([]);
  await expect(files.read(id)).rejects.toThrow();
  const [trashed] = await files.listTrash();
  expect(trashed).toMatchObject({ id, path: "charts/other.json", size: 1 });
  if (!trashed) throw new Error("Missing trashed file");
  const back = await files.restore(id, trashed);
  expect(await files.listTrash()).toEqual([]);
  const [restored] = await files.list();
  expect(restored).toMatchObject({ id: back, path: "charts/other.json" });
  if (!restored) throw new Error("Missing restored file");
  await files.erase(back, restored);
  expect([...(await files.list()), ...(await files.listTrash())]).toEqual([]);
});

test("files refuse notes and folders, and leave the links to a moved file as written", async () => {
  const runtime = await passkey(await adminBrowser(fakeNote()));
  const { files } = runtime;
  const id = crypto.randomUUID();
  const source = "[chart](charts/system.json)";
  const base = await files.save({ id, path: chart, bytes: text("1") });
  await runtime.save({ id: "note", path: "Note.md", source, kind: "md" });
  const [note] = await runtime.list();
  if (!note?.revision || !note.digest) throw new Error("Missing note");
  const ref = { revision: note.revision, digest: note.digest };
  for (const write of [
    () => files.rename("note", "Moved.json", ref),
    () => files.remove("note", ref),
    () => files.erase("note", ref),
    () => files.read("note"),
    () => files.save({ id: "note", path: "a.json", bytes: text("1"), ...ref }),
    () => files.save({ id: "new", path: "a.md", bytes: text("1") }),
  ])
    await expect(write()).rejects.toThrow();
  await files.rename(id, "charts/moved.json", base);
  expect(await runtime.list()).toMatchObject([{ id: "note", source }]);
});
