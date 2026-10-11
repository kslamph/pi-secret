import { describe, expect, it, vi } from "vitest";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import piSecret from "../src/index.ts";
import { scrubText } from "../src/scrub.ts";
import { setActiveScopeKey, vaultForSession, dropSessionVault } from "../src/vault.ts";
import { setEnabled } from "../src/state.ts";
import { Vault } from "../src/vault.ts";

/**
 * Bottom line 2 and 3 of the owner, 2026-10-11: the agent must know when its output was
 * rewritten, and what to do about it.
 *
 * The model reads tool RESULTS. A UI notification does not reach it, so a notification is
 * the right place to inform the user and the wrong place to inform the agent — which left
 * the one surface that matters with refs the model had never been told about, and a count
 * the user saw but the model could not.
 *
 * The rules this pins:
 *  - exactly one trailing note per result that changed, never a header (shebangs, YAML
 *    front matter, a prompt whose first line matters);
 *  - nothing at all when nothing changed, because a note on every result is noise;
 *  - the note names what was replaced and what is now USABLE (that is what the agent needs:
 *    "use sec:aws_secret_access_key in your next command" instead of seven thinking blocks
 *    of od/xxd);
 *  - it says NOTHING about a binary payload: one passed through byte-identical is not a
 *    modification, and announcing it on every screenshot was noise (owner, 2026-10-11);
 *  - the note is idempotent under a later scrub pass, or the second pass would rewrite the
 *    refs inside it and the model would see the note change between turns.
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
  sessionManager: { getSessionFile: () => "/tmp/annotation.jsonl", getSessionId: () => "s1", getLeafId: () => "l1" },
  ui: { notify: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(async () => true) },
  hasUI: true,
  mode: "tui",
  signal: undefined,
};

const REAL = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY";
const NOTE = "[pi-secret]";
const GENERIC = "{{" + "sec:redacted}}";
const REF_OPEN = "{{" + "sec:";

function textOf(out: { content: unknown }): string {
  return (out.content as Array<{ text: string }>).map((b) => b.text).join("\n");
}

describe("the agent is told what happened to its tool output", () => {
  it("appends exactly one trailing note naming the count, the usable refs and the marker", async () => {
    setActiveScopeKey("/tmp/annotation-1");
    dropSessionVault("/tmp/annotation-1");
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire(
      "tool_result",
      {
        toolName: "bash",
        toolCallId: "c1",
        input: {},
        content: [{ type: "text", text: "aws: aws_secret_access_key = " + REAL + "\nweak: api_key = AKIA" + "ABCDEFGHIJKLMNOP" }],
      },
      ctx,
    )) as { content: unknown[] };
    const blocks = out.content as Array<{ type: string; text: string }>;
    const notes = blocks.filter((b) => b.text?.startsWith(NOTE));
    expect(notes).toHaveLength(1);
    // Trailing, not leading: the first line of a tool result is often load-bearing.
    expect(blocks[notes[0]! === blocks[0] ? 1 : 0]!.text.startsWith("aws:")).toBe(true);
    const note = notes[0]!.text;
    expect(note).toMatch(/2/); // both spans counted
    expect(note).toContain("aws_secret_access_key"); // what became usable
    expect(note).toContain(GENERIC); // what did not, and why it is still gone
    expect(note).toMatch(/never try to recover|do not try to recover/i);
    expect(note).toMatch(/false positive/i);
    // The original content is still there, above the note.
    expect(textOf(out)).toContain("aws_secret_access_key = ");
    setActiveScopeKey(undefined);
  });

  it("says nothing at all when nothing changed", async () => {
    setActiveScopeKey("/tmp/annotation-2");
    dropSessionVault("/tmp/annotation-2");
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire(
      "tool_result",
      { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: "hello world" }] },
      ctx,
    )) as { content: Array<{ text: string }> };
    expect(textOf(out)).toBe("hello world");
    setActiveScopeKey(undefined);
  });

  // Reversed by the owner's ruling of 2026-10-11: a binary payload that passed through
  // byte-identical was announced in the note on every image read. It is not modified, so the
  // note — which is about modifications — has nothing to say about it. The full case, including
  // the prose beside an image, is in test/binary-payload-quiet.test.ts.
  it("says nothing about a binary payload, because nothing about it changed", async () => {
    setActiveScopeKey("/tmp/annotation-3");
    dropSessionVault("/tmp/annotation-3");
    const h = harness();
    piSecret(h.pi);
    const data = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5".repeat(60) + "AKIA" + "IOSFODNN7EXAMPLE";
    const out = (await h.fire(
      "tool_result",
      {
        toolName: "read",
        toolCallId: "c1",
        input: {},
        content: [{ type: "image", data, mimeType: "image/png" }],
      },
      ctx,
    )) as { content: unknown[] } | undefined;
    expect(JSON.stringify(out)).not.toMatch(/binary payload/i);
    expect(JSON.stringify(out)).not.toContain(NOTE);
    // ...and the bytes are still exactly what arrived.
    expect((out?.content[0] as Record<string, string>).data).toBe(data);
    setActiveScopeKey(undefined);
  });

  it("annotates nothing while the switch is off, because nothing is changed", async () => {
    // The inverse of the hard off: there is no note because there is no rewrite. A note about
    // a change that did not happen is noise, and noise is what teaches a reader to skip it.
    setActiveScopeKey("/tmp/annotation-4");
    dropSessionVault("/tmp/annotation-4");
    setEnabled(false);
    const h = harness();
    piSecret(h.pi);
    const out = (await h.fire(
      "tool_result",
      { toolName: "bash", toolCallId: "c1", input: {}, content: [{ type: "text", text: "api_key = " + REAL }] },
      ctx,
    )) as { content: Array<{ text: string }> } | undefined;
    expect(out).toBeUndefined();
    setEnabled(true);
    setActiveScopeKey(undefined);
  });

  it("the note survives a later scrub pass unchanged", async () => {
    // Otherwise the note the agent reads this turn differs from the one it reads next, and
    // a scrubbed ref inside it would look like the vault changed under it.
    const v = new Vault("t");
    v.add("aws_secret_access_key", REAL, "output");
    const first = scrubText(`api_key = ${GENERIC}`, v, { shapes: true }).text;
    const note = "note mentioning " + REF_OPEN + "aws_secret_access_key and " + GENERIC;
    const once = scrubText(`${first}\n${note}`, v, { shapes: true }).text;
    const twice = scrubText(once, v, { shapes: true }).text;
    expect(twice).toBe(once);
    expect(twice).toContain(note);
  });
});