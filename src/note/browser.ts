import { z } from "zod";
import { CHUNK_BYTES } from "../crypto/container.ts";
import type { VaultWriter } from "../sync/vault-transport.ts";
import { refusal, send } from "./http.ts";
import {
  type LinkedDevice,
  linkedDeviceSchema,
  NoteError,
  type NoteFetch,
  type PendingDevice,
  pendingDeviceSchema,
} from "./types.ts";
import {
  defaultFetch,
  type NoteRequest,
  postJson,
  vaultWriter,
} from "./vault.ts";

/** How long a device list may take before Access says it couldn't refresh, rather than show a stale list as current. */
export const LIST_TIMEOUT_MS = 10_000;
const PROBE_ATTEMPTS = 3;

/** What an access change needs of the server: the linked devices, and unlinking them. */
export interface DeviceApi {
  list(): Promise<LinkedDevice[]>;
  /** Unlinking a device that is already gone counts as unlinking it. */
  revoke(deviceId: string): Promise<void>;
}
export interface BrowserApi extends DeviceApi {
  writer: VaultWriter;
  /** The request behind the code a device shows. */
  lookup(userCode: string): Promise<PendingDevice>;
  /** Approves only the recipient `lookup` showed; resolves with the device id. Call it only inside `addVaultRecipient`, after a fresh unlock. */
  approve(userCode: string, recipientId: string): Promise<string>;
  /** Unlinks every device listed with this recipient id. */
  revokeRecipient(recipientId: string): Promise<void>;
  /**
   * Whether the account's host takes the files a notepad is stored in, tried
   * with one file of noise that no record ever names, so the host drops it.
   * Refusals are thrown: `PROVIDER_LIMIT` means it doesn't.
   */
  probeHost(): Promise<void>;
  /**
   * Deletes the vault record at `swapRecord` on the person's own server, then
   * everything NOTE holds for the account, and signs it out everywhere; it can
   * be repeated until it answers. With `keepRecord` the encrypted record
   * stays: for when NOTE may no longer write there, or that server is gone.
   */
  deleteData(
    what: { swapRecord: string | null } | { keepRecord: true },
  ): Promise<void>;
}

/** NOTE's server for the signed-in browser. Every request names the account it is meant for, so a session that changed hands is refused. */
export function browserApi(
  did: string,
  fetcher: NoteFetch = defaultFetch,
): BrowserApi {
  const request: NoteRequest = async (path, { method, type, body }, signal) => {
    const answer = await send(fetcher, path, {
      method,
      headers: { "Content-Type": type, "X-Note-Did": did },
      body,
      credentials: "same-origin",
      redirect: "error",
      signal,
    });
    if (!answer.response.ok) throw refusal(answer);
    return answer;
  };
  const writer = vaultWriter(request);
  const list = async () =>
    (
      await postJson(
        request,
        "/api/devices/list",
        {},
        z.object({ devices: z.array(linkedDeviceSchema).max(256) }),
        AbortSignal.timeout(LIST_TIMEOUT_MS),
      )
    ).devices;
  async function revoke(deviceId: string) {
    try {
      await postJson(
        request,
        "/api/devices/revoke",
        { deviceId },
        z.object({ ok: z.literal(true) }),
      );
    } catch (error) {
      if (!(error instanceof NoteError && error.code === "DEVICE_NOT_FOUND"))
        throw error;
    }
  }
  return {
    writer,
    list,
    revoke,
    lookup: (userCode) =>
      postJson(
        request,
        "/api/devices/lookup",
        { userCode },
        pendingDeviceSchema,
      ),
    approve: async (userCode, recipientId) =>
      (
        await postJson(
          request,
          "/api/devices/approve",
          { userCode, recipientId },
          z.object({ id: z.string().min(1).max(64) }),
        )
      ).id,
    async revokeRecipient(recipientId) {
      for (const device of await list())
        if (device.recipientId === recipientId) await revoke(device.id);
    },
    async deleteData(what) {
      await postJson(
        request,
        "/api/data/delete",
        { ...what },
        z.object({ ok: z.literal(true) }),
      );
    },
    async probeHost() {
      for (let attempt = 1; ; attempt++) {
        const noise = new Uint8Array(CHUNK_BYTES);
        for (let offset = 0; offset < CHUNK_BYTES; offset += 65_536)
          crypto.getRandomValues(noise.subarray(offset, offset + 65_536));
        try {
          await writer.upload(noise);
          return;
        } catch (error) {
          if (
            !(error instanceof NoteError && error.code === "BLOB_RETYPED") ||
            attempt === PROBE_ATTEMPTS
          )
            throw error;
        }
      }
    },
  };
}
