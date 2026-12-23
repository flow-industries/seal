import { z } from "zod";
import { NoteError, type NoteFetch } from "./types.ts";

const RETRY_AFTER_MAX_SECONDS = 3600;
const refusalSchema = z.object({
  code: z.string().max(64),
  message: z.string().max(1024).optional().catch(undefined),
  reason: z.enum(["size", "quota", "rate"]).optional().catch(undefined),
});

export interface Answer {
  response: Response;
  bytes: Uint8Array<ArrayBuffer>;
}
/** Throws when the caller gave up; a request that only ran out of time is a lost connection instead. */
function throwIfCancelled(signal: AbortSignal | null | undefined) {
  if (
    signal?.aborted &&
    !(signal.reason instanceof Error && signal.reason.name === "TimeoutError")
  )
    throw signal.reason;
}
/** `signal`, cut off after `ms`. */
export const within = (ms: number, signal?: AbortSignal) =>
  signal
    ? AbortSignal.any([signal, AbortSignal.timeout(ms)])
    : AbortSignal.timeout(ms);
/** `work`, given up as soon as `signal` aborts, for a host whose HTTP client can't be cancelled. */
function unlessAborted<T>(
  work: Promise<T>,
  signal: AbortSignal | null | undefined,
): Promise<T> {
  if (!signal) return work;
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
    work
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", abort));
  });
}
/** Reads the whole answer, so a connection that drops before its last byte fails here too. */
export async function send(
  fetcher: NoteFetch,
  url: string,
  init: RequestInit,
): Promise<Answer> {
  throwIfCancelled(init.signal);
  let response: Response | undefined;
  try {
    response = await unlessAborted(fetcher(url, init), init.signal);
    const body = await unlessAborted(response.arrayBuffer(), init.signal);
    return { response, bytes: new Uint8Array(body) };
  } catch {
    throwIfCancelled(init.signal);
    // An error status still says what went wrong when its body is cut off.
    if (response && !response.ok) return { response, bytes: new Uint8Array() };
    throw new NoteError("CONNECTION_LOST", 0);
  }
}
/** `bytes` as JSON of `schema`'s shape, or undefined. */
export function parsed<T>(
  bytes: Uint8Array,
  schema: z.ZodType<T>,
): T | undefined {
  try {
    return schema.safeParse(JSON.parse(new TextDecoder().decode(bytes))).data;
  } catch {
    return undefined;
  }
}
/** A successful answer's body; anything unreadable is `INVALID_RESPONSE`. */
export function answered<T>({ bytes }: Answer, schema: z.ZodType<T>): T {
  const value = parsed(bytes, schema);
  if (value === undefined) throw new NoteError("INVALID_RESPONSE", 502);
  return value;
}
/** Whole seconds only, which is all NOTE's server sends; anything else is no hint. */
export function retryAfterOf(response: Response): number | undefined {
  const header = response.headers.get("Retry-After");
  return header && /^\d+$/.test(header)
    ? Math.min(Number(header), RETRY_AFTER_MAX_SECONDS)
    : undefined;
}
/** NOTE's server's refusal, or `fallback` when the answer isn't one of its own, such as a proxy's error page. */
export function refusal(
  { response, bytes }: Answer,
  fallback = "UNAVAILABLE",
): NoteError {
  const body = parsed(bytes, refusalSchema);
  return new NoteError(body?.code ?? fallback, response.status, {
    reason: body?.reason,
    detail: body?.message,
    retryAfter: retryAfterOf(response),
  });
}
