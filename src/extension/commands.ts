/**
 * `/sec`: save and list vault secrets from inside pi.
 *
 *   /sec                                   wizard (↑↓ Enter Esc)
 *   /sec list                              names, env, weak flag, surrogates
 *   /sec save NAME                         masked dialog
 *   /sec save NAME --from-env SRC          value of $SRC in pi's environment
 *   /sec help
 *
 * Two rules shape everything here:
 *
 *  1. A value is never a command argument. pi keeps the typed line in the
 *     editor's ↑ history and on screen, and no hook can take it back out, so a
 *     value arrives only through the masked dialog or from an environment
 *     variable of the pi process. `/sec save NAME VALUE` is refused outright,
 *     and nothing is saved.
 *
 *  2. The CLI is the only writer. A save spawns `secretman add` with the value
 *     on stdin (never argv), so the vault, its lock and its validation are the
 *     ones every other agent and terminal on this machine use.
 *
 * Extension commands never fire `input` and never become a message, so the
 * model sees none of this; what the user sees is a notification.
 */

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import type { AutocompleteItem } from "@earendil-works/pi-tui";
import { NAME_RE, NAME_RULE } from "../core/record.js";
import type { HookDeps, SecretRecord } from "../core/types.js";
import { promptMaskedSecret } from "./masked-input.js";
import { ensureBinShim } from "./tools.js";

const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Env names worth offering first in the wizard. Names only: a value is never listed. */
const CREDENTIAL_ENV = /KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PAT\b|_PAT_/i;

const SUBCOMMANDS: readonly AutocompleteItem[] = [
  { value: "save", label: "save", description: "save a secret: masked dialog, or --from-env VAR" },
  { value: "list", label: "list", description: "names, env and surrogates (never values)" },
  { value: "help", label: "help", description: "usage" },
];

export const HELP = [
  "/sec                                    wizard (↑↓ move, Enter select, Esc back)",
  "/sec list                               names, env, weak flag and surrogates",
  "/sec save NAME                          type or paste the value in a masked dialog",
  "/sec save NAME --from-env SRC           import the value of $SRC from pi's environment",
  "",
  "A value is never accepted on the command line. Saved secrets live in the secretman",
  "vault, so `secretman run --env NAME -- CMD` works from any terminal or agent.",
].join("\n");

const REFUSE_INLINE =
  "/sec save does not accept a value on the command line, and nothing was saved. " +
  "The line you typed is still in this session's ↑ history; treat that value as exposed on this screen. " +
  "Use `/sec save NAME` for a masked dialog, or `/sec save NAME --from-env VAR`.";

// ---------------------------------------------------------------------------
// The CLI, as a child process
// ---------------------------------------------------------------------------

export interface CliResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/**
 * Run the `secretman` shim against this vault. `stdin` is the only way a value
 * travels; the CLI's messages never contain one, so stderr can be shown as-is.
 */
export function runSecretman(deps: HookDeps, args: readonly string[], stdin?: string): Promise<CliResult> {
  const shim = join(ensureBinShim(deps.paths), "secretman");
  return new Promise((resolve) => {
    const child = spawn(shim, [...args], {
      env: { ...process.env, SECRETMAN_HOME: deps.paths.dir },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
    child.on("error", (err) => resolve({ code: 1, stdout, stderr: `cannot start secretman (${(err as NodeJS.ErrnoException).code ?? "error"})` }));
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
    child.stdin.on("error", () => {
      /* the child exited before reading; its exit code reports why */
    });
    child.stdin.end(stdin ?? "");
  });
}

function field(stdout: string, key: string): string | undefined {
  return new RegExp(`^${key}: (.*)$`, "m").exec(stdout)?.[1];
}

function cliError(result: CliResult): string {
  const text = result.stderr.trim().replace(/^secretman:\s*/, "");
  return text.length > 0 ? text : `secretman exited with ${result.code}`;
}

export interface Saved {
  readonly name: string;
  readonly surrogate: string;
  readonly weak: boolean;
}

/** `init` when there is no vault yet, then `add` with the value on stdin. */
export async function saveSecret(
  deps: HookDeps,
  name: string,
  value: string,
  env: string | undefined,
): Promise<{ ok: true; saved: Saved; created: boolean } | { ok: false; error: string }> {
  let created = false;
  if (!existsSync(deps.paths.vaultFile)) {
    const init = await runSecretman(deps, ["init"]);
    if (init.code !== 0 && !existsSync(deps.paths.vaultFile)) return { ok: false, error: cliError(init) };
    created = init.code === 0;
  }
  const args = ["add", name, ...(env === undefined ? [] : ["--env", env])];
  const result = await runSecretman(deps, args, value);
  if (result.code !== 0) return { ok: false, error: cliError(result) };
  const surrogate = field(result.stdout, "surrogate");
  if (surrogate === undefined) return { ok: false, error: "secretman add printed no surrogate" };
  return { ok: true, created, saved: { name, surrogate, weak: field(result.stdout, "weak") === "yes" } };
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

export type SaveRequest =
  | { readonly ok: true; readonly name: string; readonly fromEnv?: string }
  | { readonly ok: false; readonly error: string };

/** `NAME [--from-env SRC]`, the flag also as `--from-env=SRC`. */
export function parseSave(tokens: readonly string[]): SaveRequest {
  const positionals: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i]!;
    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }
    const eq = token.indexOf("=");
    const flag = eq === -1 ? token.slice(2) : token.slice(2, eq);
    if (flag !== "from-env") {
      // Never echo the token: `--value=...` would carry exactly what must not be shown.
      return { ok: false, error: "Unknown option. /sec save takes --from-env SRC only." };
    }
    const value = eq === -1 ? tokens[++i] : token.slice(eq + 1);
    if (value === undefined || value.length === 0) return { ok: false, error: `--${flag} needs a variable name.` };
    if (!ENV_RE.test(value)) return { ok: false, error: `--${flag} takes an environment variable name.` };
    if (flags.has(flag)) return { ok: false, error: `--${flag} given twice.` };
    flags.set(flag, value);
  }
  // A second positional is a value typed on the command line: refuse before
  // looking at anything else, so the error is about the real problem.
  if (positionals.length > 1) return { ok: false, error: REFUSE_INLINE };
  if (positionals.length === 0) return { ok: false, error: "Usage: /sec save NAME [--from-env SRC]" };
  const name = positionals[0]!;
  if (!NAME_RE.test(name)) {
    return { ok: false, error: `Invalid name: ${NAME_RULE}.` };
  }
  const fromEnv = flags.get("from-env");
  // Stored uppercase by the vault; uppercased here too so every message shows the stored name.
  return { ok: true, name: name.toUpperCase(), ...(fromEnv ? { fromEnv } : {}) };
}

function tokenize(args: string): string[] {
  return args.trim().split(/\s+/).filter((token) => token.length > 0);
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

/** Tombstones carry a `@` name and exist only to stay masked. */
function activeRecords(deps: HookDeps): SecretRecord[] {
  return deps
    .vault()
    .snapshot()
    .records.filter((record) => !record.name.startsWith("@"));
}

export function formatList(records: readonly SecretRecord[]): string {
  if (records.length === 0) return "No secrets in the vault. Save one with /sec save NAME.";
  const width = Math.max(4, ...records.map((record) => record.name.length));
  const envWidth = Math.max(3, ...records.map((record) => (record.usage.env ?? "-").length));
  const row = (name: string, env: string, weak: string, surrogate: string): string =>
    `${name.padEnd(width)}  ${env.padEnd(envWidth)}  ${weak.padEnd(4)}  ${surrogate}`;
  return [
    row("NAME", "ENV", "WEAK", "SURROGATE"),
    ...records.map((record) =>
      row(record.name, record.usage.env ?? "-", record.substitute.weak ? "yes" : "no", record.substitute.surrogate),
    ),
  ].join("\n");
}

// ---------------------------------------------------------------------------
// Save flows
// ---------------------------------------------------------------------------

function canPrompt(ctx: ExtensionCommandContext): boolean {
  return ctx.hasUI && ctx.mode === "tui";
}

function reportSaved(ctx: ExtensionCommandContext, deps: HookDeps, outcome: Awaited<ReturnType<typeof saveSecret>>): Saved | null {
  if (!outcome.ok) {
    ctx.ui.notify(`secretman: not saved: ${outcome.error}`, "error");
    return null;
  }
  const { saved } = outcome;
  const lines = [
    ...(outcome.created ? [`Created the vault at ${deps.paths.dir}.`] : []),
    `Saved ${saved.name} → ${saved.surrogate}${saved.weak ? " (weak: matched as a whole word only)" : ""}`,
    `Use the surrogate in this chat; anywhere else: secretman run --env ${saved.name} -- CMD`,
  ];
  ctx.ui.notify(lines.join("\n"), "info");
  return saved;
}

/**
 * The variable `secretman run --env NAME` delivers the value as. Not a choice
 * offered in `/sec`: imported from `$SRC`, it goes back out as `$SRC`; typed
 * in, nothing is stored and `run` uses NAME uppercased.
 */
function runEnvFor(fromEnv: string | undefined): string | undefined {
  return fromEnv;
}

async function valueFor(
  ctx: ExtensionCommandContext,
  name: string,
  fromEnv: string | undefined,
): Promise<{ ok: true; value: string } | { ok: false; error: string } | { ok: false; cancelled: true }> {
  if (fromEnv !== undefined) {
    const value = process.env[fromEnv];
    if (value === undefined || value.length === 0) {
      return { ok: false, error: `$${fromEnv} is not set (or is empty) in pi's environment.` };
    }
    return { ok: true, value };
  }
  if (!canPrompt(ctx)) {
    return { ok: false, error: "The masked dialog needs the interactive TUI. Use --from-env VAR, or `secretman add` in a terminal." };
  }
  const value = await promptMaskedSecret(ctx, `Value for ${name}`);
  return value === undefined ? { ok: false, cancelled: true } : { ok: true, value };
}

async function saveFromArgs(ctx: ExtensionCommandContext, deps: HookDeps, tokens: readonly string[]): Promise<void> {
  const request = parseSave(tokens);
  if (!request.ok) {
    ctx.ui.notify(`secretman: ${request.error}`, "error");
    return;
  }
  const value = await valueFor(ctx, request.name, request.fromEnv);
  if (!value.ok) {
    if ("cancelled" in value) ctx.ui.notify("secretman: cancelled, nothing saved.", "info");
    else ctx.ui.notify(`secretman: not saved: ${value.error}`, "error");
    return;
  }
  reportSaved(ctx, deps, await saveSecret(deps, request.name, value.value, runEnvFor(request.fromEnv)));
}

// ---------------------------------------------------------------------------
// Wizard
// ---------------------------------------------------------------------------

const MENU_SAVE = "Save a new secret";
const MENU_LIST = "List secrets (Enter inserts a surrogate into the prompt)";
const MENU_HELP = "Help";
const SOURCE_TYPE = "Type or paste it (masked)";
const SOURCE_ENV = "Import from an environment variable";
const ENV_OTHER = "Other variable…";

/** Name, with re-asks on an invalid or taken name. `undefined` = back. */
async function askName(ctx: ExtensionCommandContext, deps: HookDeps): Promise<string | undefined> {
  const taken = new Set(activeRecords(deps).map((record) => record.name.toUpperCase()));
  for (;;) {
    const raw = await ctx.ui.input("Secret name (letters, digits, _ -; saved uppercase)", "AWS_KEY");
    if (raw === undefined) return undefined;
    const name = raw.trim().toUpperCase();
    if (!NAME_RE.test(name)) {
      ctx.ui.notify(`Invalid name: ${NAME_RULE}.`, "warning");
    } else if (taken.has(name)) {
      ctx.ui.notify(`"${name}" already exists. Pick another name.`, "warning");
    } else {
      return name;
    }
  }
}

async function askEnvSource(ctx: ExtensionCommandContext): Promise<string | undefined> {
  const names = Object.keys(process.env)
    .filter((key) => ENV_RE.test(key) && CREDENTIAL_ENV.test(key) && (process.env[key] ?? "").length > 0)
    .sort();
  let picked: string | undefined = ENV_OTHER;
  if (names.length > 0) {
    picked = await ctx.ui.select("Import which variable? (names only, values are never shown)", [...names, ENV_OTHER]);
    if (picked === undefined) return undefined;
  }
  if (picked !== ENV_OTHER) return picked;
  for (;;) {
    const raw = await ctx.ui.input("Environment variable name", "AWS_SECRET_ACCESS_KEY");
    if (raw === undefined) return undefined;
    const name = raw.trim();
    if (ENV_RE.test(name)) return name;
    ctx.ui.notify("Not an environment variable name.", "warning");
  }
}

async function wizardSave(ctx: ExtensionCommandContext, deps: HookDeps): Promise<void> {
  const name = await askName(ctx, deps);
  if (name === undefined) return;

  const source = await ctx.ui.select(`Where does the value of ${name} come from?`, [SOURCE_TYPE, SOURCE_ENV]);
  if (source === undefined) return;
  const fromEnv = source === SOURCE_ENV ? await askEnvSource(ctx) : undefined;
  if (source === SOURCE_ENV && fromEnv === undefined) return;

  const value = await valueFor(ctx, name, fromEnv);
  if (!value.ok) {
    if ("cancelled" in value) ctx.ui.notify("secretman: cancelled, nothing saved.", "info");
    else ctx.ui.notify(`secretman: not saved: ${value.error}`, "error");
    return;
  }

  const saved = reportSaved(ctx, deps, await saveSecret(deps, name, value.value, runEnvFor(fromEnv)));
  if (saved === null) return;
  const next = await ctx.ui.select(`Saved ${name}.`, ["Insert the surrogate into the prompt", "Done"]);
  if (next === "Insert the surrogate into the prompt") ctx.ui.pasteToEditor(saved.surrogate);
}

async function wizardList(ctx: ExtensionCommandContext, deps: HookDeps): Promise<boolean> {
  const records = activeRecords(deps);
  if (records.length === 0) {
    ctx.ui.notify("No secrets in the vault yet.", "info");
    return false;
  }
  const labels = records.map(
    (record) => `${record.name}  ${record.usage.env ?? "-"}  ${record.substitute.surrogate}${record.substitute.weak ? "  (weak)" : ""}`,
  );
  const picked = await ctx.ui.select("Secrets: Enter inserts the surrogate, Esc goes back", labels);
  if (picked === undefined) return false;
  const record = records[labels.indexOf(picked)];
  if (record === undefined) return false;
  ctx.ui.pasteToEditor(record.substitute.surrogate);
  return true;
}

async function wizard(ctx: ExtensionCommandContext, deps: HookDeps): Promise<void> {
  for (;;) {
    const choice = await ctx.ui.select("secretman", [MENU_SAVE, MENU_LIST, MENU_HELP]);
    if (choice === undefined) return;
    if (choice === MENU_SAVE) return wizardSave(ctx, deps);
    if (choice === MENU_LIST && (await wizardList(ctx, deps))) return;
    if (choice === MENU_HELP) ctx.ui.notify(HELP, "info");
  }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

export function completions(prefix: string): AutocompleteItem[] | null {
  const tokens = prefix.split(/\s+/);
  if (tokens.length <= 1) {
    const items = SUBCOMMANDS.filter((item) => item.value.startsWith(tokens[0] ?? ""));
    return items.length > 0 ? [...items] : null;
  }
  if (tokens[0] !== "save" || tokens.length < 3) return null;
  const last = tokens[tokens.length - 1]!;
  const before = tokens.slice(0, -1).join(" ");
  if (tokens[tokens.length - 2] === "--from-env") {
    // Variable NAMES only: a completion list is rendered on screen.
    const items = Object.keys(process.env)
      .filter((key) => ENV_RE.test(key) && key.startsWith(last))
      .sort()
      .slice(0, 50)
      .map((key) => ({ value: `${before} ${key}`, label: key }));
    return items.length > 0 ? items : null;
  }
  if (!last.startsWith("-")) return null;
  const items = ["--from-env"]
    .filter((flag) => flag.startsWith(last) && !tokens.slice(0, -1).includes(flag))
    .map((flag) => ({ value: `${before} ${flag} `, label: flag }));
  return items.length > 0 ? items : null;
}

export async function handleSec(args: string, ctx: ExtensionCommandContext, deps: HookDeps): Promise<void> {
  const tokens = tokenize(args);
  const sub = tokens[0];
  try {
    if (sub === undefined) {
      if (!canPrompt(ctx)) {
        ctx.ui.notify(HELP, "info");
        return;
      }
      await wizard(ctx, deps);
    } else if (sub === "list" && tokens.length === 1) {
      ctx.ui.notify(formatList(activeRecords(deps)), "info");
    } else if (sub === "save") {
      await saveFromArgs(ctx, deps, tokens.slice(1));
    } else if (sub === "help" && tokens.length === 1) {
      ctx.ui.notify(HELP, "info");
    } else {
      ctx.ui.notify(`secretman: unknown /sec command.\n${HELP}`, "warning");
    }
  } catch (err) {
    // Vault and CLI errors carry names and paths, never a value.
    ctx.ui.notify(`secretman: ${err instanceof Error ? err.message : "failed"}`, "error");
  }
}

export function registerSecCommand(pi: ExtensionAPI, deps: HookDeps): void {
  pi.registerCommand("sec", {
    description: "Save or list vault secrets (wizard with no arguments)",
    getArgumentCompletions: completions,
    handler: (args, ctx) => handleSec(args, ctx, deps),
  });
}
