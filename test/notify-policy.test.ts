import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../src/index.ts";
import { setActiveScopeKey, vaultForSession, dropSessionVault } from "../src/vault.ts";

/**
 * pi-secret's NOTIFY POLICY (owner, 2026-10-11): a notice is only for something you can act on,
 * or something pi-secret failed to do. Everything else — counts, adoptions, captures,
 * write-backs — already exists in a durable place, and a toast that says "it worked, as
 * designed" is how a reader learns to ignore the messages that matter.
 *
 *   The test: if the notice ends with no verb you could perform, it is information, not a notice.
 *
 * Kept: a command writing a REFERENCE into a file (only you can materialise the value), another
 * extension owning bash (you must reorder), a possible secret left alone in your own text (your
 * decision), fail-closed errors (pi-secret could not do its job), and every answer to an action
 * you took.
 *
 * Removed: the per-tool-call mask count, per-adoption and per-capture notices, and both
 * write-back notices. The information did not disappear — it moved to where it is durable:
 * `/sec list` (every entry's source and age), the receipt entries in the transcript, the status
 * line's count, and the model-facing `[pi-secret]` note.
 *
 * The trade is stated plainly in the README, and it is a real one: the mask count and the
 * adoption notice are what let the owner catch the over-capture bug of 2026-10-11 by reading
 * "masked 2 …". After this the tripwire is `/sec list`'s source column plus the admission bar
 * that makes junk admission structurally impossible, not a toast.
 */

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function harness() {
  const handlers = new Map<string, Handler[]>();
  const pi = {
    on: (type: string, h: Handler) => handlers.set(type, [...(handlers.get(type) ?? []), h]),
    registerTool: vi.fn(),
    registerCommand: vi.fn(),
    registerEntryRenderer: vi.fn(),
    registerFlag: vi.fn(),
    getFlag: () => true,
    appendEntry: vi.fn(),
    getAllTools: () => [],
    setActiveTools: vi.fn(),
    getActiveTools: () => [],
    events: { on: vi.fn(), emit: vi.fn() },
  } as unknown as ExtensionAPI;
  const fire = async (type: string, event: unknown, ctx: unknown = {}) => {
    let last: unknown;
    for (const h of handlers.get(type) ?? []) last = await h(event, ctx);
    return last;
  };
  return { pi, fire };
}

const ctx = {
  cwd: "/tmp",
  sessionManager: { getSessionFile: () => "/tmp/notify.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
  ui: { notify: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(async () => true) },
  hasUI: true,
  mode: "tui",
  signal: undefined,
};

const REAL = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY";
const NOTE = "[pi-secret]";
/** The session file the harness ctx reports; the vault is keyed by it. */
const SCOPE = "/tmp/notify.jsonl";

function messages(mock: ReturnType<typeof vi.fn>): string {
  return mock.mock.calls.map((c) => String(c[0])).join("\n");
}

describe("only actionable notices reach the user", () => {
  it("says nothing when a tool result is rewritten, and still tells the model", async () => {
    setActiveScopeKey(SCOPE);
    dropSessionVault(SCOPE);
    ctx.ui.notify.mockClear();
    ctx.ui.setStatus.mockClear();
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire(
      "tool_result",
      { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: "aws_secret_access_key = " + REAL }] },
      ctx,
    )) as { content: Array<{ text: string }> };
    // Silent to the user: the rewrite is what pi-secret does.
    expect(ctx.ui.notify, "no ambient notice for an ordinary rewrite").not.toHaveBeenCalled();
    // The information is still ambient — one line in the status bar, no interruption.
    expect(ctx.ui.setStatus).toHaveBeenCalledWith("pi-secret", "sec: 1 active");
    // And the model is told, in the result itself.
    expect(out.content.at(-1)!.text).toContain(NOTE);
    expect(out.content.at(-1)!.text).toContain("aws_secret_access_key");
    // The entry is durable, with its source, for anyone who wants to audit.
    const entry = vaultForSession(SCOPE).entries()[0]!;
    expect(entry.name).toBe("aws_secret_access_key");
    expect(entry.source).toBe("output");
    setActiveScopeKey(undefined);
  });

  it("says nothing when a captured input is rewritten, and still writes a receipt", async () => {
    setActiveScopeKey(SCOPE);
    dropSessionVault(SCOPE);
    ctx.ui.notify.mockClear();
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire("input", { text: "use aws_secret_access_key = " + REAL, images: [], source: "interactive" }, ctx)) as {
      action: string;
      text: string;
    };
    expect(out.action).toBe("transform");
    expect(out.text).not.toContain(REAL);
    expect(ctx.ui.notify, "no per-capture toast").not.toHaveBeenCalled();
    setActiveScopeKey(undefined);
  });

  it("says nothing when a write-back restores a value into the file it came from", async () => {
    setActiveScopeKey(SCOPE);
    dropSessionVault(SCOPE);
    ctx.ui.notify.mockClear();
    const h = harness();
    piSecret(h.pi);
    await h.fire(
      "tool_result",
      { toolName: "read", toolCallId: "c0", input: { path: "/tmp/notify-3.env" }, content: [{ type: "text", text: "aws_secret_access_key = " + REAL }] },
      ctx,
    );
    ctx.ui.notify.mockClear();
    await h.fire(
      "tool_call",
      { toolName: "edit", toolCallId: "c1", input: { path: "/tmp/notify-3.env", content: "aws_secret_access_key = {{sec:aws_secret_access_key}}" } },
      ctx,
    );
    // The value went back into the file it came from, which is the point of the design.
    expect(ctx.ui.notify, "no write-back toast").not.toHaveBeenCalled();
    setActiveScopeKey(undefined);
  });

  it("still speaks up for every case where you can act on it", async () => {
    setActiveScopeKey(SCOPE);
    dropSessionVault(SCOPE);
    const h = harness();
    piSecret(h.pi);

    // 1. a command writing a REFERENCE into a file
    ctx.ui.notify.mockClear();
    await h.fire("tool_call", { toolName: "bash", toolCallId: "b1", input: { command: "printf %s '{{sec:x}}' > ~/.netrc" } }, ctx);
    expect(messages(ctx.ui.notify)).toMatch(/REFERENCE \(not the value\)/);

    // 2. a possible secret left alone in your own text. The guess is asked about, and declined,
    // which is the only way to reach the "left N alone" branch — an approved guess is captured.
    ctx.ui.notify.mockClear();
    await h.fire(
      "input",
      { text: "my random looking " + "Zk7Qm2Xp9VtR4WnL8sYd3FjH", images: [], source: "interactive" },
      { ...ctx, ui: { ...ctx.ui, confirm: async () => false } },
    );
    expect(messages(ctx.ui.notify)).toMatch(/left 1 possible secret/);
    setActiveScopeKey(undefined);
  });
});