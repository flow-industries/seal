import type { VaultRecipient } from "../crypto/access.ts";
import { NOTE_APP, type VaultApp } from "./profile.ts";

export const kindNames = {
  passkey: "Passkey",
  recovery: "Recovery file",
  device: "Device",
  agent: "Agent",
} as const;
/** Why a browser whose pin was trusted on first use can't change access, and what it can do instead. */
export const UNTRUSTED_BROWSER =
  "This browser trusted your notepad the first time it opened it, so it can’t change who has access. It can still read and write.";
/** The same, where the person isn't looking at Access, which holds the way out. */
export const UNTRUSTED_BROWSER_ELSEWHERE = `${UNTRUSTED_BROWSER} To change who has access from here, reset your notepad to just this passkey under Access.`;
export function recipientName(recipient: VaultRecipient, self?: string) {
  if (recipient.id === self) return "This passkey";
  const name = recipient.label ?? kindNames[recipient.kind];
  return recipient.kind === "agent" && recipient.label
    ? `${name} (agent)`
    : name;
}
/** The day and the first characters of the recipient id, so one passkey's or lost file's entry can be told from the others. */
const stamp = (recipientId: string, day: Date) =>
  [day.toISOString().slice(0, 10), recipientId.slice(0, 4)] as const;
export function passkeyLabel(recipientId: string, day = new Date()) {
  const [date, short] = stamp(recipientId, day);
  return `Passkey ${date} · ${short}`;
}
export function recoveryLabel(recipientId: string, day = new Date()) {
  const [date, short] = stamp(recipientId, day);
  return `Recovery file ${date} · ${short}`;
}
export function recoveryFileName(
  recipientId: string,
  day = new Date(),
  app: VaultApp = NOTE_APP,
) {
  const [date, short] = stamp(recipientId, day);
  return `${app.name}-recovery-${date}-${short}.json`;
}
