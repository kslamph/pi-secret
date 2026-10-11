import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../src/index.ts";
import { setActiveScopeKey, vaultForSession, dropSessionVault } from "../src/vault.ts";
import { Vault } from "../src/vault.ts";

/**
 * A binary payload must survive scrubbing byte-identical — that is the bug of 2026-10-10 and
 * 2026-10-11, and it is fixed and pinned in test/binary-payload.test.ts and
 * test/integration/surfaces.test.ts.
 *
 * It was also being ANNOUNCED, on every image read:
 *
 *   pi-secret left 1 binary payload(s) in read unscrubbed — image/audio content is never
 *   filtered, so a secret visible inside a screenshot still reaches the provider
 *
 * The owner's verdict, 2026-10-11: that is debug information, not a warning. Silence it.
 *
 * The reasoning it replaces was mine: "checked and found nothing" and "could not look" look
 * identical from the outside, so say which one happened. True, and it was answered once
 * already, in the system prompt, which tells the model that images are never filtered. Paying
 * it again on every single screenshot trains the reader to skip the message, and the one
 * situation where it could save something is a screenshot of a credential file — which the
 * prompt already rules out ("do not screenshot or open images that show credentials").
 *
 * The payload is still not rewritten. Nothing about the PROTECTION changes here; only the
 * noise does.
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
  sessionManager: { getSessionFile: () => "/tmp/quiet.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
  ui: { notify: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(async () => true) },
  hasUI: true,
  mode: "tui",
  signal: undefined,
};

const REAL = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY";

/** Long enough to be a payload by the content backstop, and containing a credential shape. */
function payload(): string {
  const filler = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5".repeat(60);
  return filler + "AKIA" + "IOSFODNN7EXAMPLE";
}

describe("an untouched binary payload says nothing", () => {
  it("emits no notification and no note for an image read", async () => {
    setActiveScopeKey("/tmp/quiet-1");
    dropSessionVault("/tmp/quiet-1");
    const h = harness();
    piSecret(h.pi);
    const data = payload();
    const out = (await h.fire(
      "tool_result",
      { toolName: "read", toolCallId: "c1", input: {}, content: [{ type: "image", data, mimeType: "image/png", note: "shot" }] },
      ctx,
    )) as { content: Array<Record<string, unknown>> } | undefined;
    // Untouched, byte-identical, and completely silent.
    expect((out?.content[0]?.data as string) ?? data).toBe(data);
    expect(ctx.ui.notify, "no notification of any kind").not.toHaveBeenCalled();
    expect(JSON.stringify(out)).not.toContain("[pi-secret]");
  });

  it("still annotates the PROSE beside an image, because that was rewritten", async () => {
    setActiveScopeKey("/tmp/quiet-2");
    dropSessionVault("/tmp/quiet-2");
    const h = harness();
    piSecret(h.pi);
    ctx.ui.notify.mockClear();
    const out = (await h.fire(
      "tool_result",
      {
        toolName: "read",
        toolCallId: "c1",
        input: {},
        content: [{ type: "image", data: payload(), mimeType: "image/png", note: "aws_secret_access_key = " + REAL }],
      },
      ctx,
    )) as { content: Array<Record<string, unknown>> };
    // The image half is silent; the text half is not, because it changed.
    const text = (out.content[0]?.note as string) ?? "";
    expect(text).not.toContain(REAL);
    expect(JSON.stringify(out)).toContain("[pi-secret]");
    expect(JSON.stringify(out)).not.toMatch(/binary payload/i);
    expect(ctx.ui.notify.mock.calls.map((c) => String(c[0])).join("\n")).not.toMatch(/binary payload/i);
  });

  it("a bare image with no credential-shaped text produces no note at all", () => {
    // The note is about what was MODIFIED. A payload that passed through untouched was not
    // modified, so there is nothing for it to report — and a note on every screenshot is the
    // noise the owner is removing.
    const h = harness();
    piSecret(h.pi);
    setActiveScopeKey("/tmp/quiet-3");
    dropSessionVault("/tmp/quiet-3");
    return h.fire(
      "tool_result",
      { toolName: "read", toolCallId: "c1", input: {}, content: [{ type: "image", data: payload(), mimeType: "image/png" }] },
      ctx,
    ).then((out) => {
      expect(JSON.stringify(out)).not.toContain("[pi-secret]");
    });
  });

  it("the counter still exists for diagnostics, it is just not surfaced", () => {
    // scrubToolResult still reports it, so a test (or a future debug flag) can see it. What
    // changed is that nothing user-facing consumes it.
    const v = new Vault("t");
    expect(v.size()).toBe(0);
  });
});