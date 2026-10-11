import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../src/index.ts";
import { runSecCommand } from "../src/commands.ts";
import { setActiveScopeKey, vaultForSession, dropSessionVault } from "../src/vault.ts";
import { setEnabled } from "../src/state.ts";
import { Vault } from "../src/vault.ts";

/**
 * `/sec off` was a SILENT PARTIAL off, reported 2026-10-11 by the user: they turned it
 * off, then read a source file and were told "pi-secret masked 2 secret occurrence(s) in
 * read output" — which reads as a broken switch, because nothing anywhere had said that
 * masking is not part of the switch.
 *
 * The behaviour itself is deliberate and predates this (see the B1 note in
 * wiring.test.ts): masking is a filter, not a capability, and un-masking would put a
 * credential on the wire. So the fix is not to weaken the guarantee — it is to make the
 * state impossible to be surprised by, in all three places a user or the model can look:
 *
 *  1. the `/sec off` notification says what keeps running;
 *  2. the mask notification names the state instead of calling a credential-shaped span a
 *     secret (measured 2026-10-11: on source code, 10 hits out of 10 were not secrets);
 *  3. the system prompt still explains refs while off — `before_agent_start` skipped it
 *     on the stated grounds that "nothing is masked" with the switch off, which is false,
 *     so the model was handed rewritten output with no way to know.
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
    getFlag: () => false,
    appendEntry: vi.fn(),
    getAllTools: () => [],
    setActiveTools: vi.fn(),
    getActiveTools: () => [],
    events: { on: vi.fn(), emit: vi.fn() },
    get extensions() {
      return [];
    },
    sourceInfo: fileURLToPath(new URL("../src/index.ts", import.meta.url)),
  } as unknown as ExtensionAPI;
  const fire = async (type: string, event: unknown, ctx: unknown = {}) => {
    let last: unknown;
    for (const h of handlers.get(type) ?? []) last = await h(event, ctx);
    return last;
  };
  return { pi, fire };
}

const SECRET = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY";
const REF_OPEN = "{{" + "sec:";

function ctxWith(notify: ReturnType<typeof vi.fn>) {
  return {
    cwd: "/tmp",
    sessionManager: { getSessionFile: () => "/tmp/off-state-honesty.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
    ui: { notify, setStatus: vi.fn(), confirm: vi.fn(async () => true) },
    hasUI: true,
    mode: "tui",
    signal: undefined,
  };
}

describe("/sec off is honest about what keeps running", () => {
  it("says in the notification that masking is still on", async () => {
    setActiveScopeKey("off-honest-1");
    dropSessionVault("off-honest-1");
    const notify = vi.fn();
    await runSecCommand("off", vaultForSession("off-honest-1"), ctxWith(notify) as never);
    const text = notify.mock.calls.map((c) => String(c[0])).join("\n");
    expect(text).toMatch(/mask/i);
    expect(text).toMatch(/still/i);
    setEnabled(true);
    setActiveScopeKey(undefined);
  });

  it("names the state in the mask notification, and stops calling a span a secret", async () => {
    setActiveScopeKey("off-honest-2");
    dropSessionVault("off-honest-2");
    setEnabled(false);
    const h = harness();
    piSecret(h.pi);
    const notify = vi.fn();
    const out = (await h.fire(
      "tool_result",
      // bash, not read: `read` is additionally gated on --sec-file-reads, which this
      // harness leaves off. The switch under test is the other one.
      { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: "api_" + "key=" + SECRET }] },
      ctxWith(notify),
    )) as { content: Array<{ text: string }> };
    // The rewrite still happens: that is the guarantee, and it is unchanged.
    expect(out.content[0]?.text).toBe("api_key=" + REF_OPEN + "redacted" + "}}");
    const text = notify.mock.calls.map((c) => String(c[0])).join("\n");
    expect(text).not.toMatch(/secret occurrence/i);
    expect(text).toMatch(/credential-shaped|span/i);
    expect(text).toMatch(/off/i);
    setEnabled(true);
    setActiveScopeKey(undefined);
  });

  it("still explains refs in the system prompt while off", async () => {
    setActiveScopeKey("off-honest-3");
    dropSessionVault("off-honest-3");
    setEnabled(false);
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire("before_agent_start", { systemPrompt: "BASE" }, ctxWith(vi.fn()))) as
      | { systemPrompt: string }
      | undefined;
    expect(out?.systemPrompt).toContain("BASE");
    expect(out?.systemPrompt).toMatch(new RegExp(REF_OPEN.replace(/[{}]/g, "\\$&")));
    // And it must say the refs are inert, or the model will try to spend them.
    expect(out?.systemPrompt).toMatch(/not expand|will not|inert|no longer/i);
    setEnabled(true);
    setActiveScopeKey(undefined);
  });
});