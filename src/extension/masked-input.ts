/**
 * A no-echo input for `/sec save`: the value lives in this module's buffer and
 * the rendered line only ever holds bullets.
 *
 * Ported from pi-secret 0.5 (`src/masked-input.ts`), where it was hardened
 * against a real report: pi negotiates the kitty keyboard protocol when the
 * terminal supports it, and then ESC, Ctrl+C and Enter arrive as CSI-u
 * sequences (`\x1b[27u`, `\x1b[99;5u`, `\x1b[13u`). Byte checks missed them and
 * typed their digits into the secret. Keys are therefore decoded with pi-tui's
 * own `matchesKey` first; only what is left is treated as text.
 */

import { DynamicBorder, keyHint, type ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { Container, Input, Key, Spacer, Text, matchesKey, type Component } from "@earendil-works/pi-tui";

export interface MaskState {
  readonly buf: string;
  readonly status: "editing" | "submit" | "cancel";
}

export function emptyMaskState(): MaskState {
  return { buf: "", status: "editing" };
}

const CANCELLED: MaskState = { buf: "", status: "cancel" };

/** CSI (arrows, SGR mouse, paste framing), SS3 (F1-F4), charset/mode selectors. */
const ESCAPE_SEQUENCES = /\x1b\[[0-9;?:"<>]*[ -/]*[@-~]|\x1bO[A-Za-z0-9]|\x1b[()][0-9A-Za-z]|\x1b[=>78MDEHc]/g;
const PASTE_ON = "\x1b[200~";
const PASTE_OFF = "\x1b[201~";

/**
 * Accepted but ignored: the buffer has no cursor model. What matters is that
 * these never fall through to the text path, where `1;1:1A` would be typed
 * into the secret.
 */
const NAVIGATION = [
  Key.left,
  Key.right,
  Key.up,
  Key.down,
  Key.home,
  Key.end,
  Key.delete,
  Key.pageUp,
  Key.pageDown,
  Key.tab,
];

/** Pure: one keypress (or one paste) in, the next state out. */
export function applyInput(state: MaskState, data: string): MaskState {
  if (state.status !== "editing") return state;

  if (matchesKey(data, Key.escape) || matchesKey(data, Key.ctrl("c")) || matchesKey(data, Key.ctrl("d"))) {
    return CANCELLED;
  }
  if (matchesKey(data, Key.enter)) return { buf: state.buf, status: "submit" };
  if (matchesKey(data, Key.backspace)) return { buf: state.buf.slice(0, -1), status: "editing" };
  if (NAVIGATION.some((key) => matchesKey(data, key))) return state;

  // Sequences first, so a lone ESC left over is still the cancel key rather
  // than the prefix of something unmodelled.
  const cleaned = data.replaceAll(PASTE_ON, "").replaceAll(PASTE_OFF, "").replace(ESCAPE_SEQUENCES, "");
  if (cleaned === "\x1b") return CANCELLED;
  const text = cleaned.replace(/\x1b/g, "");

  // A newline submits. A paste that ends in one ("value\n") is the common
  // case; anything after the first newline is kept, minus the newlines, so a
  // multi-line paste is refused by the CLI's whitespace rule rather than
  // silently cut short.
  const newline = /[\r\n]/.exec(text);
  const head = newline ? text.slice(0, newline.index) : text;

  let buf = state.buf;
  for (const ch of head) {
    if (ch === "\x7f" || ch === "\b") buf = buf.slice(0, -1);
    else if (ch === "\x03") return CANCELLED;
    else if (ch.codePointAt(0)! >= 32) buf += ch;
  }

  if (newline) {
    const tail = text.slice(newline.index).replace(/[\r\n]+$/, "");
    return { buf: buf + tail, status: "submit" };
  }
  return { buf, status: "editing" };
}

interface MaskTheme {
  fg(color: string, text: string): string;
}

/** pi's own parts, in `ExtensionInputComponent`'s order, so it reads as the same dialog. */
function maskedDialog(theme: MaskTheme, title: string, length: number): Container {
  const input = new Input();
  input.setValue("•".repeat(length));
  const container = new Container();
  container.addChild(new DynamicBorder());
  container.addChild(new Spacer(1));
  container.addChild(new Text(theme.fg("accent", title), 1, 0));
  container.addChild(new Text(theme.fg("muted", "Typing and pasting are never echoed."), 1, 0));
  container.addChild(new Spacer(1));
  container.addChild(input);
  container.addChild(new Spacer(1));
  container.addChild(
    new Text(`${keyHint("tui.select.confirm", "save")}  ${keyHint("tui.select.cancel", "cancel")}  length ${length}`, 1, 0),
  );
  container.addChild(new Spacer(1));
  container.addChild(new DynamicBorder());
  return container;
}

/**
 * Resolves to the value, or `undefined` on cancel or an empty submit. Needs
 * the interactive TUI: the caller refuses before getting here otherwise.
 */
export async function promptMaskedSecret(ctx: ExtensionCommandContext, title: string): Promise<string | undefined> {
  const result = await ctx.ui.custom<{ value?: string }>((_tui, theme, _keybindings, done) => {
    let state = emptyMaskState();
    let settled = false;
    // Built on render only: the view holds a length, never a character.
    let view: Component | null = null;
    return {
      render(width: number) {
        view ??= maskedDialog(theme, title, state.buf.length);
        return view.render(width);
      },
      invalidate() {
        view = null;
      },
      handleInput(data: string) {
        if (settled) return;
        state = applyInput(state, data);
        view = null;
        if (state.status === "editing") return;
        settled = true;
        const value = state.status === "submit" ? state.buf : "";
        // Drop the buffer before resolving: it must not outlive the prompt.
        state = CANCELLED;
        done(value.length > 0 ? { value } : {});
      },
      dispose() {
        state = CANCELLED;
      },
    };
  });
  return result?.value;
}
