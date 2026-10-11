import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../src/index.ts";
import { runSecCommand } from "../src/commands.ts";
import { setActiveScopeKey, vaultForSession, dropSessionVault } from "../src/vault.ts";
import { setEnabled } from "../src/state.ts";

/**
 * `/sec off` is a HARD off. Owner's ruling, 2026-10-11, after the previous behaviour was
 * reported as a bug: the user turned it off and then got "pi-secret masked 2 secret
 * occurrence(s) in read output", which reads as a switch that ignored them.
 *
 * The previous design kept the output filter running while the switch was off, on the
 * reasoning that masking is a filter rather than a capability (the B1 note in
 * wiring.test.ts). That reasoning is sound for the GUARANTEE, and it is still what
 * protects a session that never turns the switch off — but it made "off" a lie, and a lie in
 * a safety tool is worse than an inconvenience: a user who believes output is unscrubbed while
 * relying on refs, or who reads a mask as pi-secret still running, is misinformed about the
 * exact thing they asked to be told.
 *
 * So: off means off, on every surface, and the consequence is stated at the moment of
 * decision rather than discovered afterwards. Anyone who wants the guarantee leaves the switch
 * on — it is on by default, and `/sec off` now says exactly what it costs.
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

const SECRET = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY";
const REF = "{{" + "sec:aws_secret_access_key}}";

function ctxWith(notify: ReturnType<typeof vi.fn>) {
  return {
    cwd: "/tmp",
    sessionManager: { getSessionFile: () => "/tmp/hard-off.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
    ui: { notify, setStatus: vi.fn(), confirm: vi.fn(async () => true) },
    hasUI: true,
    mode: "tui",
    signal: undefined,
  };
}

function textOf(out: { content: Array<{ text: string }> } | undefined): string {
  return (out?.content ?? []).map((b) => b.text ?? "").join("\n");
}

describe("/sec off is a hard off", () => {
  it("leaves tool output completely untouched", async () => {
    setActiveScopeKey("/tmp/hard-off-1");
    dropSessionVault("/tmp/hard-off-1");
    setEnabled(false);
    const h = harness();
    piSecret(h.pi);
    const notify = vi.fn();
    const original = "aws_secret_access_key = " + SECRET + "\nand api_" + "key = AKIA" + "ABCDEFGHIJKLMNOP";
    const out = (await h.fire(
      "tool_result",
      { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: original }] },
      ctxWith(notify),
    )) as { content: Array<{ text: string }> } | undefined;
    // Not masked, not annotated, not announced: with the switch off pi-secret does not touch
    // tool output at all. `undefined` means "no change", which is the whole contract.
    expect(out).toBeUndefined();
    expect(notify, "no notification of any kind while off").not.toHaveBeenCalled();
    setEnabled(true);
    setActiveScopeKey(undefined);
  });

  it("masks again as soon as it is switched back on", async () => {
    setActiveScopeKey("/tmp/hard-off-2");
    dropSessionVault("/tmp/hard-off-2");
    const h = harness();
    piSecret(h.pi);
    const fire = async () =>
      (await h.fire(
        "tool_result",
        { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: "aws_secret_access_key = " + SECRET }] },
        ctxWith(vi.fn()),
      )) as { content: Array<{ text: string }> } | undefined;
    setEnabled(false);
    expect(await fire()).toBeUndefined();
    setEnabled(true);
    const on = await fire();
    expect(textOf(on)).not.toContain(SECRET);
    expect(textOf(on)).toContain(REF);
    setActiveScopeKey(undefined);
  });

  it("adds nothing to the system prompt while off", async () => {
    setActiveScopeKey("/tmp/hard-off-3");
    dropSessionVault("/tmp/hard-off-3");
    setEnabled(false);
    const h = harness();
    piSecret(h.pi);
    expect(await h.fire("before_agent_start", { prompt: "hi", systemPrompt: "BASE" }, ctxWith(vi.fn()))).toBeUndefined();
    setEnabled(true);
    const on = await h.fire("before_agent_start", { prompt: "hi", systemPrompt: "BASE" }, ctxWith(vi.fn()));
    expect((on as { systemPrompt: string }).systemPrompt).toMatch(/^BASE\n\n<pi_secret>/);
    setActiveScopeKey(undefined);
  });

  it("says, before and after, what turning it off costs", async () => {
    setActiveScopeKey("/tmp/hard-off-4");
    dropSessionVault("/tmp/hard-off-4");
    const confirmText = vi.fn(async (_title: string, _body: string) => true);
    const notify = vi.fn();
    // A value in the vault, or there is nothing to lose and nothing to ask about.
    vaultForSession("/tmp/hard-off-4").add("gh_pat", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "prompt");
    await runSecCommand("off", vaultForSession("/tmp/hard-off-4"), {
      ...ctxWith(notify),
      ui: { notify, setStatus: vi.fn(), confirm: confirmText },
    } as never);
    // Asked BEFORE anything changed, and naming the consequence: the value that reaches the
    // provider is no longer filtered.
    expect(confirmText.mock.calls[0]?.[1]).toMatch(/no longer scrubbed|not scrubbed|reach the provider/i);
    const said = notify.mock.calls.map((c) => String(c[0])).join("\n");
    expect(said).toMatch(/no longer scrubbed|not scrubbed|reach the provider/i);
    expect(said).toMatch(/cleared/i);
    setEnabled(true);
    setActiveScopeKey(undefined);
  });
});