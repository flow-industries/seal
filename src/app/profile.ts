/**
 * What makes a vault one app's rather than another's: where its record,
 * local databases and device tokens live, and the name its messages use.
 * Everything that differs between apps takes one and means `NOTE_APP` without
 * it. It is always passed, never set, so one process can hold vaults of two
 * apps.
 *
 * The `flow-note/…` strings under the encryption name the format, not an app,
 * so every app shares them. No key can cross over: a passkey answers with
 * another secret on each app's domain, every vault has a random id and key,
 * and every sealed or signed value names its account and vault. Two things
 * would undo that, and the code refuses the one it can see: a recovery file
 * made for another app (`recoveryFormat`). The other is the caller's: a device
 * uses a fresh seed for each app.
 */
export interface VaultApp {
  /** The name people know the app by. */
  readonly name: string;
  /** The origin of its server and link page, unless a caller names its own. */
  readonly host: string;
  /** The collection of its one record, on the person's own server. */
  readonly collection: string;
  /** What its local databases' names start with, before the first colon. */
  readonly databasePrefix: string;
  /** What each secret its server mints for a device starts with. */
  readonly tokens: {
    readonly access: string;
    readonly refresh: string;
    readonly deviceCode: string;
  };
  /** The `format` its recovery files carry. */
  readonly recoveryFormat: string;
}

export const NOTE_APP = {
  name: "NOTE",
  host: "https://note.flow.industries",
  collection: "industries.flow.note.vault",
  databasePrefix: "flow-note",
  tokens: { access: "fnd_", refresh: "fndr_", deviceCode: "fndc_" },
  recoveryFormat: "flow-note-recovery",
} as const satisfies VaultApp;

export const PLOT_APP = {
  name: "PLOT",
  host: "https://plot.flow.industries",
  collection: "industries.flow.plot.vault",
  databasePrefix: "flow-plot",
  tokens: { access: "fpd_", refresh: "fpdr_", deviceCode: "fpdc_" },
  recoveryFormat: "flow-plot-recovery",
} as const satisfies VaultApp;
