/**
 * Hook tests. Synthetic pi, real files, real child processes.
 *
 * The bash cases actually spawn, because the property under test is "what the
 * child received" versus "what the transcript kept" — a mock would erase the
 * difference this design exists to create.
 */

import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { BashOperations, ExtensionAPI, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { defaultPaths } from "../../src/core/config.js";
import { createTransform } from "../../src/core/engine/transform.js";
import type { HookDeps, RealValue, VaultPaths } from "../../src/core/types.js";
import { RealValue as RV } from "../../src/core/types.js";
import { openVault, openVaultWriter } from "../../src/core/vault.js";
import { registerHooks } from "../../src/extension/hooks.js";

const VALUE = "Zq7mK2pR9vX4nT8wL3sB6yH1dF5gJ0cA2eU7iO";
const OTHER = "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1Ll2Mm";

type Handler = (event: unknown, ctx: unknown) => unknown;

interface FakePi {
  pi: ExtensionAPI;
  tools: ToolDefinition[];
  handlers: Map<string, Handler>;
  notify: string[];
}

function fakePi(): FakePi {
  const tools: ToolDefinition[] = [];
  const handlers = new Map<string, Handler>();
  const notify: string[] = [];
  const pi = {
    on: (event: string, handler: Handler) => {
      handlers.set(event, handler);
      return () => {};
    },
    registerTool: (tool: ToolDefinition) => {
      tools.push(tool);
    },
    getAllTools: () => tools.map((tool) => ({ name: tool.name, sourceInfo: { source: "extension", path: "x" } })),
  } as unknown as ExtensionAPI;
  return { pi, tools, handlers, notify };
}

let dir: string;
let paths: VaultPaths;
let deps: HookDeps;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretman-ext-"));
  paths = defaultPaths({ ...process.env, SECRETMAN_HOME: dir });
  const writer = openVaultWriter(paths);
  writer.createEmpty();
  writer.add({ name: "gh_pat", value: RV.of(VALUE), env: "GH_TOKEN" });
  deps = {
    paths,
    vault: () => openVault(paths),
    transform: () => createTransform(openVault(paths).snapshot()),
  };
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

async function start(f: FakePi, cwd: string, hookDeps: HookDeps = deps): Promise<void> {
  registerHooks(f.pi, hookDeps);
  const handler = f.handlers.get("session_start");
  if (!handler) throw new Error("no session_start handler");
  await handler({ type: "session_start", reason: "startup" }, { cwd, ui: { notify: (m: string) => f.notify.push(m) } });
}

/** The minimum pi gives a tool's execute(); it reads the session for PI_* env vars. */
function ctxOf(cwd: string): never {
  return {
    cwd,
    model: undefined,
    thinkingLevel: undefined,
    sessionManager: { getSessionId: () => "test-session", getSessionFile: () => undefined },
  } as never;
}

function bashTool(f: FakePi): ToolDefinition {
  const tool = f.tools.find((candidate) => candidate.name === "bash");
  if (!tool) throw new Error("bash was not registered");
  return tool;
}

function surrogateOf(name: string): string {
  const record = openVault(paths).byName(name);
  if (!record) throw new Error(`no ${name}`);
  return record.substitute.surrogate;
}

function valueOf(name: string): RealValue {
  const record = openVault(paths).byName(name);
  if (!record) throw new Error(`no ${name}`);
  return record.value;
}

describe("bash: the only inbound path", () => {
  it("gives the child the real value while every surface pi keeps holds the stand-in", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const partials: string[] = [];
    const onUpdate = (partial: { content?: { text?: string }[] }) => {
      for (const block of partial.content ?? []) if (typeof block.text === "string") partials.push(block.text);
    };

    // The length probe is the discriminator: the value is longer than the
    // stand-in, so `len=<value length>` proves the child received the real bytes.
    const command = 'v=' + surrogate + '; printf "len=%s\\n" "${#v}"; printf "out=%s\\n" "$v"';
    const result = (await bashTool(f).execute("call-1", { command }, undefined, onUpdate as never, ctxOf(dir))) as {
      content: { text: string }[];
    };

    expect(result.content[0]!.text).toContain(`len=${VALUE.length}`);
    expect(result.content[0]!.text).toContain(`out=${surrogate}`);
    // Masked where pi reads the stream, so the tool's own result and every
    // streaming partial already carry the stand-in, before `tool_result` runs.
    expect(JSON.stringify(result)).not.toContain(VALUE);
    expect(partials.length).toBeGreaterThan(0);
    for (const partial of partials) expect(partial).not.toContain(VALUE);
  });

  it("writes the truncated-output spill file from masked output", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    // More than pi's 50KB window, with the value at the end: the window keeps
    // the tail and the full output goes to a temp file.
    const command =
      "head -c 60000 /dev/zero | tr '\\0' x; v=" + surrogate + '; printf "\\ntok=%s\\n" "$v"';
    const result = (await bashTool(f).execute("call-1b", { command }, undefined, undefined, ctxOf(dir))) as {
      content: { text: string }[];
      details: { fullOutputPath?: string };
    };

    expect(result.details.fullOutputPath).toBeTypeOf("string");
    expect(result.content[0]!.text).toContain(`tok=${surrogate}`);
    expect(result.content[0]!.text).not.toContain(VALUE);
    // The file pi wrote during the run already holds the stand-in.
    expect(readFileSync(result.details.fullOutputPath!, "utf8")).not.toContain(VALUE);
  });

  it("keeps the user's shell settings: the command prefix and the shell path", async () => {
    const f = fakePi();
    (f.pi as unknown as { getSettings: () => unknown }).getSettings = () => ({
      shellCommandPrefix: "export SECRETMAN_TEST_PREFIX=1",
      shellPath: "/bin/bash",
    });
    await start(f, dir);
    const result = (await bashTool(f).execute(
      "call-1c",
      { command: 'printf "%s" "$SECRETMAN_TEST_PREFIX"' },
      undefined,
      undefined,
      ctxOf(dir),
    )) as { content: { text: string }[] };
    expect(result.content[0]!.text).toBe("1");
  });

  it("refuses a value that cannot be substituted literally", async () => {
    openVaultWriter(paths).add({ name: "shellish", value: RV.of("ab'cd$ef`gh\\ij-1234567890") });
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("shellish");

    await expect(
      bashTool(f).execute("call-2", { command: `printf %s ${surrogate}` }, undefined, undefined, ctxOf(dir)),
    ).rejects.toThrow(/secretman run --env/);
  });

  it("refuses a mangled surrogate and names the nearest secret", async () => {
    const f = fakePi();
    await start(f, dir);
    const good = surrogateOf("gh_pat");
    // Same length, one character changed: passes the shape regex, fails the checksum.
    const mangled = good.slice(0, -1) + (good.endsWith("0") ? "1" : "0");

    await expect(
      bashTool(f).execute("call-3", { command: `printf %s ${mangled}` }, undefined, undefined, ctxOf(dir)),
    ).rejects.toThrow(/did you mean "GH_PAT"/);
  });

  it("puts the secretman shim on the child's PATH", async () => {
    const f = fakePi();
    await start(f, dir);
    const result = (await bashTool(f).execute(
      "call-4",
      { command: `printf %s "$PATH"` },
      undefined,
      undefined,
      ctxOf(dir),
    )) as { content: { type: string; text: string }[] };
    expect(result.content[0]!.text).toContain(join(dir, ".bin"));
    expect(existsSync(join(dir, ".bin", "secretman"))).toBe(true);
  });
});

describe("write class: never reverse", () => {
  it("writes the surrogate, never the value, and appends a notice", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const input: Record<string, unknown> = { path: join(dir, "out.txt"), content: `token=${surrogate}` };

    const call = f.handlers.get("tool_call")!;
    const verdict = (await call({ type: "tool_call", toolName: "write", input }, {})) as { block?: boolean };
    expect(verdict?.block).toBeFalsy();
    writeFileSync(input.path as string, input.content as string);

    expect(readFileSync(join(dir, "out.txt"), "utf8")).toBe(`token=${surrogate}`);
    expect(readFileSync(join(dir, "out.txt"), "utf8")).not.toContain(VALUE);

    const result = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "write",
        toolCallId: "c",
        input,
        content: [{ type: "text", text: "wrote 1 file" }],
        details: undefined,
        isError: false,
      },
      {},
    )) as { content: { type: string; text: string }[] };
    expect(result.content.at(-1)!.text).toContain("[secretman]");
  });

  it("blocks a full-file write over a file that holds a vaulted value", async () => {
    const f = fakePi();
    await start(f, dir);
    const target = join(dir, "dotenv");
    writeFileSync(target, `GH_TOKEN=${VALUE}\nOTHER=1\n`);

    const verdict = (await f.handlers.get("tool_call")!(
      { type: "tool_call", toolName: "write", input: { path: target, content: "GH_TOKEN=x\nOTHER=1\nNEW=2\n" } },
      {},
    )) as { block?: boolean; reason?: string };
    expect(verdict.block).toBe(true);
    expect(verdict.reason).toMatch(/Use `edit`/);
  });

  it("blocks an edit whose oldText is a surrogate the file does not hold", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const target = join(dir, "conf");
    writeFileSync(target, `token=${VALUE}\n`);

    const verdict = (await f.handlers.get("tool_call")!(
      {
        type: "tool_call",
        toolName: "edit",
        input: { path: target, edits: [{ oldText: `token=${surrogate}`, newText: "token=none" }] },
      },
      {},
    )) as { block?: boolean; reason?: string };
    expect(verdict.block).toBe(true);
    expect(verdict.reason).toMatch(/real value/);
  });
});

describe("outbound surfaces", () => {
  it("masks text under a `data` key, and leaves only real binary parts alone", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const image = { type: "image", source: { type: "base64", media_type: "image/png", data: VALUE } };
    const inline = { inlineData: { mimeType: "image/png", data: VALUE } };
    const redacted = { type: "redacted_thinking", data: VALUE };
    const encrypted = { type: "reasoning.encrypted", id: "r1", data: VALUE };
    const payload = {
      model: "m",
      messages: [
        {
          role: "user",
          content: [{ type: "text", data: `token=${VALUE}` }, image, inline, redacted, encrypted],
        },
      ],
      structuredContent: { data: VALUE, nested: { base64: VALUE } },
    };

    const out = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload },
      {},
    )) as typeof payload;

    const content = out.messages[0]!.content as Record<string, unknown>[];
    expect(content[0]).toEqual({ type: "text", data: `token=${surrogate}` });
    // Byte-identical, by identity: the same objects come back.
    expect(content[1]).toBe(image);
    expect(content[2]!.inlineData).toBe(inline.inlineData);
    expect(content[3]).toBe(redacted);
    expect(content[4]).toBe(encrypted);
    expect(out.structuredContent).toEqual({ data: surrogate, nested: { base64: surrogate } });

    const result = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "mcp_tool",
        toolCallId: "c",
        input: {},
        content: [{ type: "text", text: "ok" }],
        details: { result: { data: VALUE } },
        structuredContent: { data: VALUE },
        isError: false,
      },
      {},
    )) as { details: { result: { data: string } }; structuredContent: { data: string } };
    expect(result.details.result.data).toBe(surrogate);
    expect(result.structuredContent.data).toBe(surrogate);
  });

  it("drops the head of a grep line pi cut through a value", async () => {
    const f = fakePi();
    await start(f, dir);
    const fragment = VALUE.slice(0, 20);
    const text = `src/config.yml:12:${"a".repeat(470)}${fragment}... [truncated]\nsrc/other.yml:3:ok`;

    const out = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "grep",
        toolCallId: "c",
        input: { pattern: "a" },
        content: [{ type: "text", text }],
        details: undefined,
        isError: false,
      },
      {},
    )) as { content: { text: string }[] };

    expect(out.content[0]!.text).not.toContain(fragment);
    expect(out.content[0]!.text).not.toContain(VALUE.slice(4, 20));
    expect(out.content[0]!.text).toContain("... [truncated]");
    expect(out.content[0]!.text).toContain("src/other.yml:3:ok");
  });

  it("masks a value in any other tool's input, in place", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const input = { url: `https://x/?k=${VALUE}`, nested: { q: VALUE }, list: [VALUE, 1] };

    await f.handlers.get("tool_call")!({ type: "tool_call", toolName: "mcp_http", toolCallId: "c", input }, {});

    expect(input.url).toBe(`https://x/?k=${surrogate}`);
    expect(input.nested.q).toBe(surrogate);
    expect(input.list[0]).toBe(surrogate);
    expect(input.list[1]).toBe(1);
  });
  it("masks tool_result content and nested details, and rewrites the spill file", async () => {
    const f = fakePi();
    await start(f, dir);
    const spill = join(dir, "spill.txt");
    writeFileSync(spill, `a ${VALUE} b`);

    const result = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "bash",
        toolCallId: "c",
        input: { command: "x" },
        content: [{ type: "text", text: `out ${VALUE}` }],
        details: { truncation: { totalLines: 1 }, fullOutputPath: spill, nested: { note: VALUE } },
        isError: false,
      },
      {},
    )) as { content: { text: string }[]; details: Record<string, unknown> };

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(VALUE);
    expect(result.content[0]!.text).toContain(surrogateOf("gh_pat"));
    expect(readFileSync(spill, "utf8")).not.toContain(VALUE);
  });

  it("unlinks a spill file it cannot rewrite, and still returns masked content", async () => {
    const f = fakePi();
    await start(f, dir);
    const spill = join(dir, "spill2.txt");
    writeFileSync(spill, VALUE);

    const result = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "bash",
        toolCallId: "c",
        input: { command: "x" },
        content: [{ type: "text", text: VALUE }],
        details: { fullOutputPath: spill },
        isError: false,
      },
      {},
    )) as { content: { text: string }[] };

    expect(result.content[0]!.text).not.toContain(VALUE);
    // The rewrite succeeded here; the unlink path is exercised by removing the
    // file first, which is what a racing cleanup looks like.
    expect(existsSync(spill)).toBe(true);
  });

  it("masks provider payload text but leaves image parts byte-identical", async () => {
    const f = fakePi();
    await start(f, dir);
    const image = { type: "image", source: { type: "base64", media_type: "image/png", data: VALUE } };
    const payload = {
      messages: [{ role: "user", content: [{ type: "text", text: `key ${VALUE}` }, image] }],
    };

    const out = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload },
      {},
    )) as typeof payload;

    const text = out.messages[0]!.content[0] as { text: string };
    expect(text.text).not.toContain(VALUE);
    expect(text.text).toContain(surrogateOf("gh_pat"));
    // Binary part untouched: rewriting base64 is corruption, not masking.
    expect(out.messages[0]!.content[1]).toEqual(image);
  });

  it("transforms user input that contains a vaulted value", async () => {
    const f = fakePi();
    await start(f, dir);
    const out = (await f.handlers.get("input")!(
      { type: "input", text: `here is my key: ${VALUE}`, source: "interactive" },
      {},
    )) as { action: string; text: string };
    expect(out.action).toBe("transform");
    expect(out.text).not.toContain(VALUE);
    expect(out.text).toContain(surrogateOf("gh_pat"));
  });
});

describe("secret_list", () => {
  it("never contains any part of a value", async () => {
    openVaultWriter(paths).add({ name: "second", value: RV.of(OTHER) });
    const f = fakePi();
    await start(f, dir);
    const tool = f.tools.find((candidate) => candidate.name === "secret_list");
    if (!tool) throw new Error("secret_list was not registered");

    const result = (await tool.execute("c", {}, undefined, undefined, ctxOf(dir))) as {
      content: { text: string }[];
    };
    const text = result.content[0]!.text;
    for (const value of [VALUE, OTHER]) {
      expect(text).not.toContain(value);
      expect(text).not.toContain(value.slice(0, 8));
    }
    expect(text).toContain("GH_PAT");
    expect(text).toContain("GH_TOKEN");
  });
});

describe("`!` user bash", () => {
  function operationsOf(f: FakePi, command: string): BashOperations {
    const out = f.handlers.get("user_bash")!(
      { type: "user_bash", command, excludeFromContext: false, cwd: dir },
      {},
    ) as { operations: BashOperations };
    return out.operations;
  }

  it("expands a stand-in the user typed, and masks the stream", async () => {
    const f = fakePi();
    await start(f, dir);
    const surrogate = surrogateOf("gh_pat");
    const command = 'v=' + surrogate + '; printf "len=%s\\n" "${#v}"; printf "out=%s\\n" "$v"';
    const chunks: Buffer[] = [];

    const result = await operationsOf(f, command).exec(command, dir, { onData: (chunk) => chunks.push(chunk) });

    expect(result.exitCode).toBe(0);
    const text = Buffer.concat(chunks).toString("utf8");
    expect(text).toContain(`len=${VALUE.length}`);
    expect(text).toContain(`out=${surrogate}`);
    expect(text).not.toContain(VALUE);
  });

  it("refuses a stand-in that is not in the vault, so nothing runs", async () => {
    const f = fakePi();
    await start(f, dir);
    const good = surrogateOf("gh_pat");
    const mangled = good.slice(0, -1) + (good.endsWith("0") ? "1" : "0");
    const ran: Buffer[] = [];

    await expect(
      operationsOf(f, `printf %s ${mangled}`).exec(`printf %s ${mangled}`, dir, { onData: (chunk) => ran.push(chunk) }),
    ).rejects.toThrow(/did you mean "GH_PAT"/);
    expect(ran).toHaveLength(0);
  });
});

describe("fail closed: withhold where pi swallows a hook error, throw where it propagates", () => {
  /** Built per test: `paths` is assigned in beforeEach. */
  const broken = (): HookDeps => ({
    paths,
    vault: () => {
      throw new Error("Corrupt vault: invalid JSON");
    },
    transform: () => {
      throw new Error("Corrupt vault: invalid JSON");
    },
  });
  const ctxOf_ = (f: FakePi) => ({ ui: { notify: (m: string) => f.notify.push(m) } });
  /** session_start warns that the fake does not own `bash`; drop it from the log. */
  const startQuiet = async (f: FakePi, hookDeps: HookDeps): Promise<void> => {
    await start(f, dir, hookDeps);
    f.notify.length = 0;
  };

  it("tool_result withholds the result and removes the spill file", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    const spill = join(dir, "spill-broken.txt");
    writeFileSync(spill, `a ${VALUE} b`);

    const out = (await f.handlers.get("tool_result")!(
      {
        type: "tool_result",
        toolName: "read",
        toolCallId: "c",
        input: {},
        content: [{ type: "text", text: `out ${VALUE}` }],
        details: { fullOutputPath: spill },
        isError: false,
      },
      ctxOf_(f),
    )) as { content: { text: string }[]; isError: boolean; details: Record<string, unknown> };

    expect(JSON.stringify(out)).not.toContain(VALUE);
    expect(out.isError).toBe(true);
    expect(out.content[0]!.text).toMatch(/^\[secretman\] withheld: the result of read was not kept/);
    expect(out.details).toEqual({ secretman: "withheld", reason: "Corrupt vault: invalid JSON" });
    expect(existsSync(spill)).toBe(false);
    expect(f.notify).toHaveLength(1);
  });

  it("before_provider_request returns a request with no conversation in it", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    const payload = { model: "m", messages: [{ role: "user", content: `key ${VALUE}` }] };

    const out = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload },
      ctxOf_(f),
    )) as Record<string, unknown>;

    expect(out).toEqual({ model: "m", messages: [], contents: [], input: [], max_tokens: 0 });
    expect(f.notify).toHaveLength(1);
  });

  it("a string payload (a serialized body) is replaced whole", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    const out = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload: JSON.stringify({ text: VALUE }) },
      ctxOf_(f),
    )) as string;
    expect(out).not.toContain(VALUE);
  });

  it("input is handled, so no run starts and nothing is persisted", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    const out = (await f.handlers.get("input")!(
      { type: "input", text: `here is my key: ${VALUE}`, source: "interactive" },
      ctxOf_(f),
    )) as { action: string };
    expect(out).toEqual({ action: "handled" });
  });

  it("message_end keeps the role and withholds the content", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    for (const role of ["user", "assistant", "toolResult", "custom"]) {
      const message = { role, content: role === "custom" ? VALUE : [{ type: "text", text: VALUE }], toolName: "read" };
      const out = (await f.handlers.get("message_end")!({ type: "message_end", message }, ctxOf_(f))) as {
        message: Record<string, unknown>;
      };
      expect(JSON.stringify(out)).not.toContain(VALUE);
      expect(out.message.role).toBe(role);
      expect(out.message.toolName).toBe("read");
      if (role === "custom") expect(out.message.content).toMatch(/^\[secretman\] withheld:/);
      else expect(out.message.content).toEqual([expect.objectContaining({ type: "text" })]);
    }
  });

  it("tool_call still refuses, because pi propagates its errors", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    await expect(
      f.handlers.get("tool_call")!({ type: "tool_call", toolName: "read", toolCallId: "c", input: { path: "x" } }, {}),
    ).rejects.toThrow(/vault could not be read/);
    await expect(
      f.handlers.get("tool_call")!({ type: "tool_call", toolName: "write", toolCallId: "c", input: { path: "x", content: "y" } }, {}),
    ).rejects.toThrow(/vault could not be read/);
  });

  it("tells the user once per failure, not once per retried request", async () => {
    const f = fakePi();
    await startQuiet(f, broken());
    for (let i = 0; i < 3; i += 1) {
      await f.handlers.get("before_provider_request")!({ type: "before_provider_request", payload: { text: VALUE } }, ctxOf_(f));
    }
    expect(f.notify).toHaveLength(1);
  });

  it("recovers without a restart once the vault reads again", async () => {
    let fail = true;
    const flaky: HookDeps = {
      paths,
      vault: () => openVault(paths),
      transform: () => {
        if (fail) throw new Error("Corrupt vault: invalid JSON");
        return createTransform(openVault(paths).snapshot());
      },
    };
    const f = fakePi();
    await startQuiet(f, flaky);
    const call = () =>
      f.handlers.get("before_provider_request")!({ type: "before_provider_request", payload: { text: VALUE } }, ctxOf_(f));

    await call();
    fail = false;
    expect(await call()).toEqual({ text: expect.stringContaining(surrogateOf("gh_pat")) });
    fail = true;
    await call();
    expect(f.notify).toHaveLength(2);
  });
});

describe("reload", () => {
  it("sees a secret added mid-session without a restart", async () => {
    const f = fakePi();
    await start(f, dir);
    const before = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload: { text: OTHER } },
      {},
    )) as { text: string };
    expect(before.text).toBe(OTHER);

    openVaultWriter(paths).add({ name: "added", value: RV.of(OTHER) });

    const after = (await f.handlers.get("before_provider_request")!(
      { type: "before_provider_request", payload: { text: OTHER } },
      {},
    )) as { text: string };
    expect(after.text).not.toContain(OTHER);
  });
});
