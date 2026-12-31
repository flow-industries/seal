import { type SyncResult, VaultSyncEngine } from "../sync/vault-engine.ts";
import {
  VaultAccessError,
  type VaultSnapshotTransport,
} from "../sync/vault-snapshot.ts";
import type { VaultSession } from "../vault/session.ts";
import { localRuntime } from "./local-runtime.ts";
import {
  LOCK_FLUSH_TIMEOUT_MS,
  type NoteRuntime,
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
  type SyncBackoffStatus,
  type SyncListener,
  type SyncRefusal,
  type SyncReport,
  type SyncStatus,
  syncBackoffStatus,
  waitAtMost,
} from "./runtime.ts";

/** How often an open notepad looks for changes made elsewhere. */
export const SYNC_INTERVAL_MS = 30_000;
/**
 * The least time between two saves while the person writes: the account's host
 * counts uploads per day, across every app that uses it. Hiding the page and
 * `sync()` save at once; `lock()` saves nothing, so an app that locks by
 * choice calls `sync()` first.
 */
export const SAVE_INTERVAL_MS = 90_000;
/** The wait after each consecutive refusal; the last one repeats. */
export const SYNC_BACKOFF_MS = [60_000, 120_000, 300_000, 900_000, 1_800_000];
/**
 * How long sync waits after NOTE answers that too many uploads are in
 * flight: its `Retry-After`, kept within a second and a minute, or 5 seconds
 * when it gave none. A busy answer clears as soon as an upload ends, so it
 * never climbs `SYNC_BACKOFF_MS`.
 */
export function busyRetryMs(retryAfter: number | undefined): number {
  const seconds =
    retryAfter !== undefined && Number.isFinite(retryAfter) ? retryAfter : 5;
  return Math.min(60, Math.max(1, seconds)) * 1000;
}

const refusals = new Map<SyncResult["blocked"], SyncRefusal>([
  ["quota", SYNC_QUOTA_REACHED],
  ["rate-limited", SYNC_RATE_LIMITED],
  ["too-large", SYNC_TOO_LARGE],
  ["host-size", SYNC_HOST_SIZE],
]);

function syncStatus(
  blocked: SyncResult["blocked"],
  undecided: number,
  pending: number,
) {
  if (blocked === "reconnect") return SYNC_RECONNECT_REQUIRED;
  if (blocked === "connection") return SYNC_CONNECTION_FAILED;
  if (blocked === "older-copy") return SYNC_OLDER_COPY;
  if (blocked) return SYNC_BLOCKED;
  if (undecided) return SYNC_UNDECIDED;
  return pending ? SYNC_PENDING : SYNCED;
}

/**
 * Nothing is flushed or ingested until `connect` hands over a transport; a
 * rejected `connect` leaves sync pending and is asked again on the next sync.
 * After access loss the key is wiped within `flushLimit` ms, saved or not.
 * A quota, rate-limit or size refusal stops automatic syncs, and so every upload,
 * for `SYNC_BACKOFF_MS`; `sync()` and a local edit after the wait end it early,
 * and a delete ends a size refusal's wait at once. Each busy answer gets one
 * retry after `busyRetryMs`, and automatic syncs wait for it, so a server that
 * stays busy is retried at that pace; any other failure retries when the next
 * save is due.
 */
export function synchronizedRuntime(
  session: VaultSession,
  connect: () => Promise<VaultSnapshotTransport>,
  flushLimit = LOCK_FLUSH_TIMEOUT_MS,
): NoteRuntime &
  Required<
    Pick<
      NoteRuntime,
      | "files"
      | "subscribe"
      | "subscribeTrustLoss"
      | "sync"
      | "syncWhenDue"
      | "unreadable"
      | "refusalDetail"
      | "restoredAt"
      | "undecided"
      | "keepBoth"
    >
  > & {
    /** Resolves once no sync is running; after `lock()`, none starts again. */
    settled(): Promise<void>;
  } {
  const local = localRuntime(session);
  let engine: VaultSyncEngine | null = null;
  const listeners = new Set<SyncListener>();
  let stopped = false;
  let running: Promise<SyncReport> | null = null;
  let followUp: Promise<SyncReport> | null = null;
  let dueFollowUp = false;
  let lastStatus: SyncStatus | undefined;
  let saveDueAt = 0;
  /**
   * What stopped the last save, so the syncs that only read until the next
   * one don't hide it. A missing permission outlasts saves that got no
   * verdict too: only the host taking or refusing one says it changed.
   */
  let saveBlocked: SyncResult["blocked"];
  let refusalDetail: string | undefined;
  let restoredAt: number | undefined;
  let busyRetry: ReturnType<typeof setTimeout> | undefined;
  let backoff: {
    step: number;
    until: number;
    refusal: SyncRefusal;
    status: SyncBackoffStatus;
  } | null = null;
  /** Tells every listener; one that throws or rejects is the caller's bug, and can't fail the sync or silence the others. */
  const publish = (status: SyncStatus) => {
    if (stopped) return;
    lastStatus = status;
    for (const listener of listeners)
      try {
        void Promise.resolve(listener(status)).catch(() => {});
      } catch {}
  };
  const reportOf = (read: boolean): SyncReport => ({
    read,
    unreadable: engine?.unreadable() ?? 0,
  });
  async function coordinate(save: boolean): Promise<SyncReport> {
    if (!engine) {
      const transport = await connect();
      if (stopped) {
        transport.stop?.();
        return reportOf(false);
      }
      engine = new VaultSyncEngine(session, transport);
    }
    const result = await engine.sync(save);
    if (result.blocked === "offline" && result.retryAfter)
      saveDueAt = Date.now() + result.retryAfter * 1000;
    else if (result.uploaded) saveDueAt = Date.now() + SAVE_INTERVAL_MS;
    if (result.restored) restoredAt = Date.now();
    const report = reportOf(result.read);
    if (stopped) return report;
    const verdict = !["connection", "offline", "busy"].includes(
      result.blocked ?? "",
    );
    if (save && (verdict || saveBlocked !== "reconnect")) {
      saveBlocked = result.blocked;
      refusalDetail = result.detail;
    }
    if (result.blocked === "busy") {
      busyRetry = setTimeout(() => {
        busyRetry = undefined;
        void synchronize();
      }, busyRetryMs(result.retryAfter));
      publish(SYNC_BUSY);
      return report;
    }
    const refusal = refusals.get(result.blocked);
    if (refusal) {
      const step = backoff
        ? Math.min(backoff.step + 1, SYNC_BACKOFF_MS.length - 1)
        : 0;
      const until =
        Date.now() +
        Math.max(SYNC_BACKOFF_MS[step], (result.retryAfter ?? 0) * 1000);
      backoff = {
        step,
        until,
        refusal,
        status: syncBackoffStatus(refusal, until),
      };
      saveDueAt = until;
      publish(backoff.status);
      return report;
    }
    if (!result.blocked && save) backoff = null;
    const pending = (await session.database.outbox.count()) + result.behind;
    const waiting = pending ? saveBlocked : undefined;
    publish(
      syncStatus(
        waiting === "reconnect" ? waiting : (result.blocked ?? waiting),
        engine.undecided().length,
        pending,
      ),
    );
    return report;
  }
  function synchronize(save = true): Promise<SyncReport> {
    if (stopped) return Promise.resolve(reportOf(false));
    if (running) return running;
    clearTimeout(busyRetry);
    busyRetry = undefined;
    running = coordinate(save)
      .catch(async (error) => {
        if (error instanceof VaultAccessError) await lockOut();
        else if (lastStatus !== SYNC_RECONNECT_REQUIRED) publish(SYNC_PENDING);
        return reportOf(false);
      })
      .finally(() => {
        running = null;
      });
    return running;
  }
  /** A sync already running may only be reading, or may have captured the outbox before the latest edits, so this saves once more after it, shared by every caller meanwhile. */
  function saveAfterRunning(): Promise<SyncReport> {
    const next = () => {
      followUp = null;
      return synchronize();
    };
    followUp ??= (running ?? Promise.resolve()).then(next, next);
    return followUp;
  }
  function synchronizeWhenDue(leaving = false) {
    if (busyRetry !== undefined) return;
    if (backoff && Date.now() < backoff.until) publish(backoff.status);
    else if (leaving && running) void saveAfterRunning();
    else void synchronize(leaving || Date.now() >= saveDueAt);
  }
  /** A running sync may have read before the change the caller heard of, so one more follows it, unless one that started since already does. */
  function syncWhenDue() {
    if (!running) return synchronizeWhenDue();
    if (dueFollowUp) return;
    dueFollowUp = true;
    const next = () => {
      dueFollowUp = false;
      if (!running && !followUp) synchronizeWhenDue();
    };
    void running.then(next, next);
  }
  const unsubscribe = session.database.subscribe("outbox", () => {
    void (running ?? Promise.resolve())
      .then(async () => {
        if (stopped) return;
        if (backoff && Date.now() >= backoff.until) backoff = null;
        const pending = await session.database.outbox.count();
        if (
          !stopped &&
          !running &&
          pending &&
          (!lastStatus || lastStatus === SYNCED)
        )
          publish(SYNC_PENDING);
      })
      .catch(() => {});
  });
  const interval = setInterval(() => synchronizeWhenDue(), SYNC_INTERVAL_MS);
  void synchronize();
  const flushOnHide = () => {
    if (document.visibilityState === "hidden") synchronizeWhenDue(true);
  };
  // biome-ignore lint/plugin: Browser lifecycle capability is absent during unit tests.
  if (typeof document !== "undefined")
    document.addEventListener("visibilitychange", flushOnHide);
  function halt() {
    stopped = true;
    unsubscribe();
    clearInterval(interval);
    clearTimeout(busyRetry);
    // biome-ignore lint/plugin: Browser lifecycle capability is absent during unit tests.
    if (typeof document !== "undefined")
      document.removeEventListener("visibilitychange", flushOnHide);
    listeners.clear();
    engine?.stop();
  }
  function stop() {
    halt();
    local.lock();
  }
  /** Sync stops before anyone hears of the loss; the key outlives it only until each listener's local saves settle, or `flushLimit`. */
  async function lockOut() {
    const notified = [...listeners];
    lastStatus = SYNC_LOCKED;
    halt();
    await waitAtMost(
      Promise.allSettled(
        notified.map(async (listener) => listener(SYNC_LOCKED)),
      ),
      flushLimit,
    );
    local.lock();
  }
  /**
   * Syncs and saves now, whatever `SAVE_INTERVAL_MS` says, and reports the
   * run that holds the caller's latest edits (`saveAfterRunning`).
   */
  function syncNow(): Promise<SyncReport> {
    backoff = null;
    return running ? saveAfterRunning() : synchronize();
  }
  return {
    ...local,
    async permanentRemove(id) {
      await local.permanentRemove(id);
      // A delete is what a size refusal asks for, so it needn't wait. Typing does, because each attempt reads the whole vault.
      void (running ?? Promise.resolve()).then(() => {
        if (backoff?.refusal !== SYNC_TOO_LARGE) return;
        backoff = null;
        void synchronize();
      });
    },
    subscribe(listener) {
      if (lastStatus) listener(lastStatus);
      if (stopped) return () => {};
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    sync: syncNow,
    syncWhenDue,
    unreadable: () => engine?.unreadable() ?? 0,
    refusalDetail: () => refusalDetail,
    restoredAt: () => restoredAt,
    undecided: () => engine?.undecided() ?? [],
    async keepBoth() {
      await engine?.keepBoth();
      return syncNow();
    },
    lock: stop,
    async settled() {
      await running;
    },
  };
}
