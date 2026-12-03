/**
 * The hook layer (spec §8).
 *
 * One invariant decides every case here: **a real value must never reach the
 * model, the transcript, or a file outside the vault.** Three nets enforce it,
 * and they are not interchangeable:
 *
 *   - `write`-class tools never get reverse substitution -> protects the DISK
 *   - the outbound pass on every result/surface        -> protects the TRANSCRIPT
 *   - bash output is masked where pi READS it          -> before pi writes,
 *     truncates, spills or renders a byte of it
 *
 * Failing closed means WITHHOLDING, not throwing. pi's runner catches an error
 * thrown from `tool_result`, `before_provider_request`, `message_end` or `input`
 * and carries on with the unmodified data, so a hook that throws on a broken
 * vault hands the raw text to the model. Those hooks return a stub instead and
 * tell the user why. Where pi does propagate a hook error (`tool_call`,
 * `user_bash`, and the bash `spawnHook`, which runs inside the tool's own
 * `execute`), a refusal is still an exception: nothing runs, nothing is kept.
 */

import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import {
  createBashToolDefinition,
  createLocalBashOperations,
  type BashOperations,
  type ExtensionAPI,
  type ToolDefinition,
  type ToolResultEventResult,
} from "@earendil-works/pi-coding-agent";
import { longestNeedle } from "../core/engine/needles.js";
import { createStreamScrubber } from "../core/scrub-stream.js";
import { SURROGATE_TOKEN } from "../core/surrogates.js";
import type { HookDeps, TextTransform, VaultSnapshot } from "../core/types.js";
import { GUIDE, registerSecretListTool } from "./guide.js";
import { SAFE_LITERAL, bashIsOurs, ensureBinShim, withBinDir } from "./tools.js";

const WRITE_TOOLS = new Set(["write", "edit", "multiedit", "apply_patch", "create"]);

/**
 * Parts whose bytes must survive untouched: rewriting base64 corrupts them. The
 * test is the part's `type`, never a key name. An MCP tool's `{ data: "…" }` is
 * text, and is masked like any other text.
 */
const OPAQUE_TYPES = new Set([
  "image",
  "input_image",
  "image_url",
  "base64",
  "redacted_thinking",
  "reasoning.encrypted",
]);
/** Google's inline media part, `{ inlineData: { mimeType, data } }`. */
const OPAQUE_KEYS = new Set(["inlineData", "inline_data"]);
/** Past this depth a payload subtree is replaced rather than walked. */
const MAX_DEPTH = 64;

/** pi appends this when `grep` cuts a long match line; the cut can split a value. */
const TRUNCATED_MARK = "... [truncated]";

const WITHHELD = "[secretman] withheld:";

function scrubText(transform: TextTransform, text: string): string {
  return transform.outbound(text).text;
}

/**
 * Scrub every string in a payload, except opaque parts. Images are skipped
 * explicitly: masking inside a base64 screenshot is not masking, it is
 * corruption, and the provider answers with a 400 that takes the turn down.
 */
export function scrubDeep(node: unknown, transform: TextTransform, depth = 0): unknown {
  if (typeof node === "string") return scrubText(transform, node);
  if (depth > MAX_DEPTH) return node && typeof node === "object" ? WITHHELD : node;
  if (Array.isArray(node)) return node.map((item) => scrubDeep(item, transform, depth + 1));
  if (node && typeof node === "object") {
    const record = node as Record<string, unknown>;
    if (typeof record.type === "string" && OPAQUE_TYPES.has(record.type)) return node;
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(record)) {
      out[key] = OPAQUE_KEYS.has(key) ? value : scrubDeep(value, transform, depth + 1);
    }
    return out;
  }
  return node;
}

/** Mask the string leaves of a tool's input in place: pi executes the mutated object. */
function scrubInPlace(node: unknown, transform: TextTransform): void {
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      const value = node[i];
      if (typeof value === "string") node[i] = scrubText(transform, value);
      else scrubInPlace(value, transform);
    }
    return;
  }
  if (node && typeof node === "object") {
    for (const key of Object.keys(node)) {
      const value = (node as Record<string, unknown>)[key];
      if (typeof value === "string") (node as Record<string, unknown>)[key] = scrubText(transform, value);
      else scrubInPlace(value, transform);
    }
  }
}

/**
 * Drop the `keepTail` characters before every `... [truncated]`, so a value the
 * cut split leaves no prefix behind. pi keeps the first 500 characters of a long
 * match line; whatever straddles that position is gone here.
 */
export function maskTruncatedHeads(text: string, keepTail: number): string {
  if (keepTail <= 0) return text;
  let out = "";
  let cursor = 0;
  for (;;) {
    const at = text.indexOf(TRUNCATED_MARK, cursor);
    if (at < 0) return out + text.slice(cursor);
    const headStart = Math.max(text.lastIndexOf("\n", at - 1) + 1, cursor);
    out += text.slice(cursor, Math.max(headStart, at - keepTail));
    // The mark itself stays; continue the scan past it.
    out += TRUNCATED_MARK;
    cursor = at + TRUNCATED_MARK.length;
  }
}

function readIfExists(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

/** Substring test, not equality: the file may wrap the value in JSON or YAML. */
function containsVaultedValue(text: string, snapshot: VaultSnapshot): boolean {
  for (const record of snapshot.records) {
    if (text.includes(record.value.reveal())) return true;
    for (const retired of record.retired) {
      if (text.includes(retired.reveal())) return true;
    }
  }
  return false;
}

function surrogateTokens(text: string): string[] {
  return [...text.matchAll(SURROGATE_TOKEN)].map((match) => match[0]);
}

function inputHasSurrogate(input: unknown): boolean {
  return typeof input === "object" && input !== null && surrogateTokens(JSON.stringify(input)).length > 0;
}

// ---------------------------------------------------------------------------
// Failing closed
// ---------------------------------------------------------------------------

type Engine = { readonly ok: true; readonly transform: TextTransform } | { readonly ok: false; readonly error: Error };

/** The transform, or the reason it is unavailable. Never throws. */
function engine(deps: HookDeps, notices: ReturnType<typeof createNotices>): Engine {
  try {
    const transform = deps.transform();
    notices.recovered();
    return { ok: true, transform };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err : new Error(String(err)) };
  }
}

/**
 * The withheld text, shown to the user once per distinct failure. pi retries a
 * failed provider request; the notice must not repeat on every attempt.
 */
function createNotices() {
  let last: string | null = null;
  return {
    recovered: (): void => {
      last = null;
    },
    notify(ctx: unknown, surface: string, error: Error): string {
      const text =
        `${WITHHELD} ${surface} was not kept or sent, because the vault could not be read ` +
        `(${error.message}). Fix the vault, then retry.`;
      if (last !== text) {
        last = text;
        const ui = (ctx as { ui?: { notify?: (message: string, type?: "info" | "warning" | "error") => void } } | undefined)?.ui;
        ui?.notify?.(text, "error");
      }
      return text;
    },
  };
}

/**
 * A request every provider rejects: no conversation, and `max_tokens` below the
 * least value any API accepts. pi then fails the turn with a provider error
 * instead of sending unmasked history. The notice explains what the user sees.
 */
export function withheldPayload(payload: unknown): unknown {
  const model =
    payload && typeof payload === "object" && typeof (payload as { model?: unknown }).model === "string"
      ? (payload as { model: string }).model
      : undefined;
  if (typeof payload === "string" || model === undefined) return { secretman: "withheld" };
  return { model, messages: [], contents: [], input: [], max_tokens: 0 };
}

function withheldMessage(message: Record<string, unknown>, text: string): Record<string, unknown> {
  return { ...message, content: message.role === "custom" ? text : [{ type: "text", text }] };
}

// ---------------------------------------------------------------------------
// bash: the only inbound path
// ---------------------------------------------------------------------------

/**
 * surrogate -> real for one command, with the two refusals. It throws, which is
 * the fail-closed path where it runs: inside the bash tool's `spawnHook` (the
 * call fails before anything is spawned) and inside the `user_bash` operations
 * (pi reports the error and does not run the command).
 */
function resolveInbound(command: string, snapshot: VaultSnapshot, transform: TextTransform): string {
  // The persisted and displayed command keeps the surrogate; only the spawned
  // command carries the value. That is why this runs in a spawnHook and not in
  // `tool_call`: argv, scrollback and the transcript all keep the stand-in.
  for (const record of snapshot.records) {
    if (!command.includes(record.substitute.surrogate)) continue;
    if (!SAFE_LITERAL.test(record.value.reveal())) {
      throw new Error(
        `Secret "${record.name}" contains characters that cannot be substituted literally into a shell command ` +
          `(it has quotes, '$', a backslash or whitespace). Use \`secretman run --env ${record.name}=VAR\` ` +
          `and reference $VAR from the command instead.`,
      );
    }
  }

  const outcome = transform.inbound(command);
  if (outcome.dangling.length > 0) {
    const detail = outcome.dangling
      .map((token) => (token.hint ? `${token.token} (did you mean "${token.hint}"?)` : token.token))
      .join(", ");
    throw new Error(
      `This command contains a credential stand-in that is not in the vault: ${detail}. ` +
        `Use \`secretman list\` for the exact surrogates, and do not truncate or re-type them.`,
    );
  }
  return outcome.text;
}

/**
 * pi's local shell with the child's output masked where pi reads it. pi
 * accumulates, truncates, spills to a temp file and streams to the renderer
 * all from this one `onData`, so masking here covers each of them before a
 * byte is written or shown: the spill file never holds the raw output, and a
 * truncation window can only ever cut a stand-in. The scrubber's hold-back
 * tail means a value split across two reads is still whole when it is matched.
 */
function scrubbingOperations(deps: HookDeps, base: BashOperations, inbound: boolean): BashOperations {
  return {
    async exec(command, cwd, options) {
      // Throws on a broken vault: the caller fails the call and nothing runs.
      const snapshot = deps.vault().snapshot();
      const actual = inbound ? resolveInbound(command, snapshot, deps.transform()) : command;
      const decoder = new StringDecoder("utf8");
      const scrubber = createStreamScrubber(snapshot, (text) => options.onData(Buffer.from(text, "utf8")));
      try {
        return await base.exec(actual, cwd, {
          ...options,
          onData: (buffer: Buffer) => scrubber.push(decoder.write(buffer)),
        });
      } finally {
        scrubber.push(decoder.end());
        scrubber.flush();
      }
    },
  };
}

/**
 * The user's shell settings, which pi applies to its own bash tool and `!`
 * commands. A replacement tool must carry them itself or they are silently
 * dropped (pi: "an extension that replaces the bash tool controls its own
 * setup"). Read defensively: an older pi without `getSettings` gets none.
 */
export function shellSettings(pi: ExtensionAPI): { shellPath?: string; commandPrefix?: string } {
  const get = (pi as { getSettings?: () => unknown }).getSettings;
  if (typeof get !== "function") return {};
  let settings: Record<string, unknown>;
  try {
    settings = (get as () => Record<string, unknown>).call(pi) ?? {};
  } catch {
    return {};
  }
  const shellPath = typeof settings.shellPath === "string" && settings.shellPath.length > 0 ? settings.shellPath : undefined;
  const commandPrefix =
    typeof settings.shellCommandPrefix === "string" && settings.shellCommandPrefix.length > 0
      ? settings.shellCommandPrefix
      : undefined;
  return { ...(shellPath ? { shellPath } : {}), ...(commandPrefix ? { commandPrefix } : {}) };
}

function localShell(shellPath: string | undefined): BashOperations {
  return createLocalBashOperations(shellPath === undefined ? undefined : { shellPath });
}

export function registerBash(pi: ExtensionAPI, deps: HookDeps, cwd: string): void {
  const binDir = ensureBinShim(deps.paths);
  const { shellPath, commandPrefix } = shellSettings(pi);

  const definition = createBashToolDefinition(cwd, {
    ...(shellPath ? { shellPath } : {}),
    ...(commandPrefix ? { commandPrefix } : {}),
    spawnHook: (spawnCtx) => {
      const command = resolveInbound(spawnCtx.command, deps.vault().snapshot(), deps.transform());
      return {
        ...spawnCtx,
        command,
        env: { ...spawnCtx.env, PATH: withBinDir(spawnCtx.env.PATH, binDir) },
      };
    },
    operations: scrubbingOperations(deps, localShell(shellPath), false),
  });

  pi.registerTool(definition as unknown as ToolDefinition);
}

// ---------------------------------------------------------------------------
// write class: never reverse
// ---------------------------------------------------------------------------

interface Verdict {
  block?: boolean;
  reason?: string;
}

function guardWriteCall(
  event: { toolName: string; input: Record<string, unknown> },
  deps: HookDeps,
  transform: TextTransform,
): Verdict {
  const snapshot = deps.vault().snapshot();
  const input = event.input;
  const path = typeof input.path === "string" ? input.path : undefined;
  const existing = path ? readIfExists(path) : null;

  // A full-file write over a file that already holds a value replaces every
  // occurrence with a surrogate. That is silent data loss, not a leak.
  if (typeof input.content === "string") {
    if (existing !== null && containsVaultedValue(existing, snapshot)) {
      return {
        block: true,
        reason:
          "This file currently contains a vaulted credential. Writing the whole file would replace it with its " +
          "stand-in and lose the real value. Use `edit` for the other lines instead; the credential line itself " +
          "can only be rewritten by the user, with `secretman run --env`.",
      };
    }
    input.content = scrubText(transform, input.content);
  }

  if (Array.isArray(input.edits)) {
    for (const edit of input.edits) {
      if (!edit || typeof edit !== "object") continue;
      const pair = edit as Record<string, unknown>;
      const oldText = typeof pair.oldText === "string" ? pair.oldText : "";
      const tokens = surrogateTokens(oldText);
      // The model wrote a stand-in where the file holds the value, so the match
      // would fail and it would retry forever. Say so instead of letting it
      // discover an empty diff.
      if (tokens.length > 0 && (existing === null || !tokens.some((token) => existing.includes(token)))) {
        return {
          block: true,
          reason:
            "oldText contains a credential stand-in, but this file holds the real value, so the match would fail. " +
            "Edit around the credential and leave that line alone.",
        };
      }
      if (typeof pair.oldText === "string") pair.oldText = scrubText(transform, pair.oldText);
      if (typeof pair.newText === "string") pair.newText = scrubText(transform, pair.newText);
    }
  }

  return {};
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

export interface HookRegistration {
  /** True once the bash tool has been registered for this session. */
  readonly bashRegistered: boolean;
}

export function registerHooks(pi: ExtensionAPI, deps: HookDeps): HookRegistration {
  let bashRegistered = false;
  const notices = createNotices();

  pi.on("session_start", async (_event, ctx) => {
    if (!bashRegistered) {
      registerBash(pi, deps, ctx.cwd);
      bashRegistered = true;
    }
    registerSecretListTool(pi, deps);

    // A rival extension that registered `bash` first wins silently, and then
    // every stand-in reaches the child as literal text with no error at all.
    if (!bashIsOurs(pi)) {
      ctx.ui.notify(
        "secretman: another extension owns the `bash` tool, so credential stand-ins will not be substituted. " +
          "Reorder extension loading or disable the other bash tool.",
        "warning",
      );
    }
  });

  // `tool_call` errors propagate: pi fails the call. That is the fail-closed
  // path for the write guard, and for every other tool on a broken vault.
  pi.on("tool_call", async (event) => {
    if (event.toolName === "bash") return; // handled by the spawnHook
    const current = engine(deps, notices);
    if (!current.ok) throw new Error(`${WITHHELD} ${event.toolName} was not run, because the vault could not be read (${current.error.message}).`);
    if (WRITE_TOOLS.has(event.toolName)) {
      const verdict = guardWriteCall(event as { toolName: string; input: Record<string, unknown> }, deps, current.transform);
      if (verdict.block) return { block: true, reason: verdict.reason ?? "blocked by secretman" };
      return;
    }
    // Any other tool only ever gets the outbound direction. The model should
    // hold nothing but stand-ins; if a value nonetheless reached its context,
    // it leaves again as a stand-in rather than through an MCP or extension tool.
    if (event.input && typeof event.input === "object") scrubInPlace(event.input, current.transform);
  });

  pi.on("tool_result", async (event, ctx) => {
    const detailsIn = event.details as Record<string, unknown> | undefined;
    const spill = typeof detailsIn?.fullOutputPath === "string" ? detailsIn.fullOutputPath : undefined;
    const current = engine(deps, notices);
    if (!current.ok) {
      const text = notices.notify(ctx, `the result of ${event.toolName}`, current.error);
      if (spill !== undefined) {
        try {
          unlinkSync(spill);
        } catch {
          /* already gone */
        }
      }
      return {
        content: [{ type: "text", text }],
        details: { secretman: "withheld", reason: current.error.message },
        isError: true,
      } as ToolResultEventResult;
    }
    const transform = current.transform;

    let content = event.content.map((block) => {
      if (block.type !== "text") return block;
      return { ...block, text: scrubText(transform, block.text) };
    });

    if (event.toolName === "grep") {
      const keepTail = longestNeedle(deps.vault().snapshot()) - 1;
      content = content.map((block) =>
        block.type === "text" && block.text.includes(TRUNCATED_MARK)
          ? { ...block, text: maskTruncatedHeads(block.text, keepTail) }
          : block,
      );
    }

    const details = scrubDeep(event.details, transform) as Record<string, unknown> | undefined;

    // The bash tool writes its spill file from already-masked output (see
    // scrubbingOperations). This is the net for any other producer of one.
    if (spill !== undefined) {
      try {
        const raw = readFileSync(spill, "utf8");
        const masked = scrubText(transform, raw);
        if (masked !== raw) writeFileSync(spill, masked, { mode: 0o600 });
      } catch {
        try {
          unlinkSync(spill);
        } catch {
          /* already gone */
        }
      }
    }

    if (WRITE_TOOLS.has(event.toolName) && inputHasSurrogate(event.input)) {
      content.push({
        type: "text",
        text: "[secretman] a credential stand-in was written to this file; the vault holds the value.",
      });
    }

    return {
      content,
      details,
      ...(event.structuredContent === undefined
        ? {}
        : { structuredContent: scrubDeep(event.structuredContent, transform) }),
    } as ToolResultEventResult;
  });

  pi.on("before_provider_request", (event, ctx) => {
    const current = engine(deps, notices);
    if (!current.ok) {
      notices.notify(ctx, "the provider request", current.error);
      return withheldPayload(event.payload);
    }
    return scrubDeep(event.payload, current.transform);
  });

  pi.on("input", (event, ctx) => {
    const current = engine(deps, notices);
    if (!current.ok) {
      // `handled` starts no run: nothing is persisted and nothing is sent.
      notices.notify(ctx, "input", current.error);
      return { action: "handled" as const };
    }
    const text = scrubText(current.transform, event.text);
    return text === event.text ? { action: "continue" as const } : { action: "transform" as const, text };
  });

  pi.on("message_end", (event, ctx) => {
    const current = engine(deps, notices);
    if (!current.ok) {
      const text = notices.notify(ctx, "a message", current.error);
      return { message: withheldMessage(event.message as Record<string, unknown>, text) as typeof event.message };
    }
    return { message: scrubDeep(event.message, current.transform) as typeof event.message };
  });

  // `!` user bash. pi records the command exactly as typed, with no hook to
  // rewrite it, so a value typed here is on disk as typed (on the wire it is
  // masked like everything else). A stand-in typed here is expanded for the
  // shell, so the user never needs the value. Output is masked at the source.
  // Errors here propagate: pi reports them and does not run the command.
  pi.on("user_bash", () => ({
    operations: scrubbingOperations(deps, localShell(shellSettings(pi).shellPath), true),
  }));

  return {
    get bashRegistered() {
      return bashRegistered;
    },
  };
}

export { GUIDE };
