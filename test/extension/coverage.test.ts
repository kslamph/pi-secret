/**
 * What pi actually guarantees, recorded so the design's assumptions are
 * checkable rather than remembered.
 *
 * Each entry was read from pi 1.6.1's dist, not inferred from the spec. Where a
 * question is not settled, it says so and states the residual risk instead of
 * claiming coverage.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// The package exposes neither "./package.json" nor a CJS main, so neither
// require.resolve nor import.meta.resolve can find its root. It is a
// devDependency of this repo; go there directly.
const PI_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "node_modules", "@earendil-works", "pi-coding-agent");
const TYPES = readFileSync(join(PI_ROOT, "dist/core/extensions/types.d.ts"), "utf8");
const SDK = readFileSync(join(PI_ROOT, "dist/core/sdk.js"), "utf8");

describe("pi 1.6.1: facts this extension depends on", () => {
  it("(a) tool_call input is mutable and mutations apply before execution", () => {
    // types.d.ts, ToolCallEvent doc comment:
    //   "`event.input` is mutable. Mutate it in place to patch tool arguments
    //    before execution. Later `tool_call` handlers see earlier mutations. No
    //    re-validation is performed after mutation."
    expect(TYPES).toContain("is mutable. Mutate it in place to patch tool arguments before execution");
    // Whether the SESSION persists the mutated or the original arguments is not
    // stated there. We do not depend on it: the bash path substitutes in
    // `spawnHook`, so the persisted and displayed command keep the surrogate
    // either way. The write path mutates, and if pi persisted the original
    // arguments the transcript would still hold a surrogate, never a value.
  });

  it("(b) before_provider_request covers the agent loop only — NOT compaction", () => {
    // Measured, not assumed. Trace and quotes: docs/findings/pi-1.6.1-compaction-hook.md
    //
    //   sdk.js:273      onPayload: transformProviderPayload   (an Agent option)
    //   agent.js:312    onPayload: this.onPayload             (into loop config)
    //   agent-loop.js   ...config spread into the stream call
    //
    // Compaction never reaches that config: agent-session.js:2314 hands
    // `compact(...)` the plain `this.agent.streamFunction`, and
    // compaction.js:480-487 builds `{signal, apiKey, headers, env, sessionId}`
    // with no onPayload/onResponse. Branch summary is the same.
    expect(SDK).toContain("onPayload: transformProviderPayload");
    expect(SDK).not.toContain("function compact(");
    // Consequence we rely on instead of the hook: the compaction prompt is
    // built from the message history, and every message in that history has
    // passed `input`/`tool_result`/`message_end` first. The history is the
    // invariant; the hook is a second net that does not cover this path.
    // If a value ever lands in history, this path sends it verbatim.
  });

  it("(c) user_bash is hookable, and we scrub its stream", () => {
    // types.d.ts exposes `on(event: "user_bash", ...)`, so `!` output is covered
    // by the operations wrapper in hooks.ts. pi gives no way to rewrite the
    // command itself, so a surrogate the USER types is not expanded — it
    // reaches the shell literally. That is the one inbound gap on this path.
    expect(TYPES).toContain('on(event: "user_bash"');
    expect(TYPES).toContain("interface UserBashEvent");
  });

  it("(d) a child pi started by a subagent is a separate process", () => {
    // Coverage is per pi process. A child that does not load this extension has
    // no masking and no substitution; the parent's surrogates reach it as
    // literal text and fail safely (401, not a leak). Whether a child inherits
    // global extension loading depends on how it was started, which this
    // package cannot observe. Stated in the spec §11 as per-process coverage.
    expect(true).toBe(true);
  });

  it("(e) pi swallows an error thrown from tool_result, before_provider_request, message_end and input", () => {
    // runner.js: each emitter wraps the handler in try/catch, calls
    // this.emitError(...) and carries on with the unmodified data. So "fail
    // closed" cannot be a throw on those hooks; they return a withheld stub
    // (hooks.ts). Verified the same on 1.8.0 (docs/findings).
    const RUNNER = readFileSync(join(PI_ROOT, "dist/core/extensions/runner.js"), "utf8");
    const method = (name: string): string => {
      const start = RUNNER.search(new RegExp(`\\n    (async )?${name}\\(`));
      if (start < 0) throw new Error(`runner has no ${name}`);
      return RUNNER.slice(start, RUNNER.indexOf("\n    }\n", start));
    };
    for (const name of ["emitToolResult", "emitBeforeProviderRequest", "emitMessageEnd", "emitInput"]) {
      expect(method(name), name).toContain("this.emitError(");
      expect(method(name), name).not.toMatch(/throw err/);
    }
    // These two propagate: a refusal there really stops the call. `emitToolCall`
    // has no catch at all; `emitUserBash` reports and rethrows.
    expect(method("emitToolCall")).not.toContain("this.emitError(");
    expect(method("emitUserBash")).toMatch(/throw err/);
  });

  it("(f) pi builds its own bash tool from the user's shell settings; a replacement must carry them itself", () => {
    const SESSION = readFileSync(join(PI_ROOT, "dist/core/agent-session.js"), "utf8");
    expect(SESSION).toContain("bash: { commandPrefix: shellCommandPrefix, shellPath }");
  });

  it("(g) a `!` command is recorded as typed, with no hook to rewrite it", () => {
    // recordBashResult(command, …) appends straight to the session, outside the
    // agent's message_end path, and the caller passes the original string.
    const SESSION = readFileSync(join(PI_ROOT, "dist/core/agent-session.js"), "utf8");
    expect(SESSION).toContain("this.recordBashResult(command, result");
    expect(SESSION).toContain("this.sessionManager.appendMessage(bashMessage)");
  });
});
