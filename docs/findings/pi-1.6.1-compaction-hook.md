# pi 1.6.1: does compaction / branch summary reach `before_provider_request`?

Package `@earendil-works/pi-coding-agent` 1.6.1 at
`/home/kslam/.nvm/versions/node/v24.13.0/lib/node_modules/@earendil-works/pi-coding-agent/` (paths relative to `dist/`, nested `node_modules/@earendil-works/` where noted).

## Verdict

No. `before_provider_request` does **not** fire for compaction or branch-summary
requests; it is attached only to the agent loop's stream options, and the
summarization path builds its own options without it.

## Evidence

The hook lives on the agent loop config, not on the stream function:

- `core/sdk.js:224-229` — `transformProviderPayload` is the only emitter:
  `return runner.emitBeforeProviderRequest(payload);`
- `core/sdk.js:273` — attached as an `Agent` constructor option:
  `onPayload: transformProviderPayload,` (`274: onResponse: handleProviderResponse,`)
- `.../pi-agent-core/dist/agent.js:312-313` — copied into loop config:
  `onPayload: this.onPayload,` / `onResponse: this.onResponse,`
- `.../pi-agent-core/dist/agent-loop.js:276-281` — spread into the stream call:
  `streamFunction(config.model, llmContext, { ...config, apiKey, identity, signal })`
- `.../pi-ai/dist/api/anthropic-messages.js:542` — provider invokes it:
  `const nextParams = await options?.onPayload?.(params, model);`

`agent.streamFunction` itself is the plain SDK wrapper and never adds those callbacks:

- `core/sdk.js:261-271` — `streamFn: async (model, context, options) => { const requestOptions = buildRequestOptions(options); ... return modelRuntime.streamSimple(model, context, requestOptions); }`
- `core/sdk.js:193-210` — `buildRequestOptions` adds timeout/identity/`transformHeaders` only.

Compaction builds its own options and calls that wrapper directly:

- `core/agent-session.js:2314` — `compact(preparation, ..., this.agent.streamFunction, ...)`;
  manual (`:2392`) and auto (`:2683`) both enter via `_runDefaultCompaction`.
- `core/compaction/compaction.js:463-468` — `const options = { signal, apiKey, headers, env, sessionId };` (+`reasoning`)
- `core/compaction/compaction.js:480-487` — `const requestOptions = { ...options, cacheRetention: "none", sessionId: ... };`
  then `streamFn(model, context, requestOptions)` — no `onPayload`/`onResponse`
- `core/compaction/branch-summarization.js:233-237` — `const requestOptions = { apiKey, headers, env, signal };` then `completeSummarization(...)`

Consequence: `before_provider_request` and `after_provider_response` are skipped, but
`before_provider_headers` still fires, because `transformHeaders` is added by
`buildRequestOptions` regardless of caller (`core/sdk.js:206-208`, applied at
`core/model-runtime.js:481-482`).

## Does the request carry history?

Yes. `generateSummaryWithUsage` serializes the messages being summarized into the
user prompt (`core/compaction/compaction.js:523-532`):
`const conversationText = serializeConversation(llmMessages);` then
`let promptText = \`<conversation>\n${conversationText}\n</conversation>\n\n\`;` and
`completeSummarization(model, buildSummarizationContext(promptText), ...)`.
A real value sitting in history is sent verbatim as prompt text on the unhooked
request; the summary is then persisted and replayed through the normal (hooked) path.

Adjacent facts from the same trace: `buildSummarizationContext` bypasses the agent's
`transformContext`, so the `context` hook is skipped too; token estimation is a local
chars/4 heuristic (`compaction.js:201`); no separate LLM title-generation path was found
in `dist/`; retries reuse the same `requestOptions` (`compaction.js:488`) so they stay
unhooked; the bug-report summary (`core/bug-report.js:275`) uses the same `completeSummarization`.

## Confidence

High. Static trace only; no live probe was run (cost: zero model calls, no temp files).
Decisive link: `sdk.js:273` (`onPayload` as an `Agent` option) versus
`compaction.js:480-487` (options built without it), with `agent.js:312` /
`agent-loop.js:276-281` showing the hook travels only via loop config.

What would change the answer: an extension re-attaching `onPayload` when it supplies
its own `session_before_compact` result, or a later pi adding `onPayload` to
`createSummarizationOptions`/`completeSummarization`. An extension returning a custom
compaction summary skips the provider call entirely.

## Relevance to secretman

`docs/superpowers/specs/2026-11-26-secretman-design.md:165` requires
`before_provider_request` to "cover compaction and side calls", and gate row 12
(`:302`) asserts the compaction payload contains no real value. On pi 1.6.1 the host
does not route compaction through that hook, so that row cannot be met by the hook alone.

## Does pi persist the raw tool result or the hook's content?

Measured 2026-11-27 with one live run (cost: 1 model call, 1871 tokens, `cpa/deepseek-v4.1-flash`).
Throwaway `SECRETMAN_HOME`, throwaway `--session-dir`, `-ne` so no other extension loaded,
`-t secret_list,bash`, one prompt asking the model to run one command verbatim:

```sh
v=<surrogate>; printf "len=%s\n" "${#v}"; printf "out=%s\n" "$v"
```

The length probe is the discriminator: the real value is 32 chars, the surrogate 30, so
`len=32` proves the child got the real bytes rather than the stand-in.

- The child did receive the value: result text `len=32`.
- The persisted `toolResult` entry holds `len=32\nout=<surrogate>` — the content the
  `tool_result` hook returned, not the raw stdout.
- `grep -r` for the value over the session dir, the session `.jsonl`, `~/.pi`, `~/.cache`
  and `/tmp`: **0 hits**. 4 hits for the surrogate.

So history is clean by construction, and the unhooked compaction request ships
surrogates only. Gate 12 stands — on the history invariant, not on the hook.
The measurement is the load-bearing part: if pi ever persisted the pre-hook tool
result, compaction would forward it verbatim.

## Re-check on pi 1.8.0 (2026-12-01, static trace plus a no-model runtime check)

Same paths under the 1.8.0 install. What still holds, and what changed:

- **Compaction, `/tree` branch summary, turn-prefix summary and the bug-report
  summary still bypass `before_provider_request`.** `core/sdk.js:273` remains
  the only place `onPayload` is wired; `compaction/compaction.js` builds its
  options in `createSummarizationOptions` (`{ signal, apiKey, headers, env,
  sessionId, reasoning? }`) and `completeSummarization` calls `streamFn` with
  them. Gate 12 still rests on the history invariant.
- **Cache-warming refreshes do fire the hook.** `sdk.js` `buildRequestOptions`
  spreads the caller's options (which carry `onPayload` from the loop config)
  into the `cacheWarmer.start(...)` request, and pi-ai's
  `getCacheWarmingRequestOptions` spreads them again.
- **The runner swallows hook errors.** `core/extensions/runner.js`:
  `emitToolResult`, `emitBeforeProviderRequest`, `emitMessageEnd` and
  `emitInput` each wrap the handler in `try { … } catch (err) {
  this.emitError(…); }` and continue with the unmodified data. A hook that
  throws on a broken vault therefore hands the raw result, payload, message or
  input to the model. `emitToolCall` has no catch, and `emitUserBash` reports
  and rethrows, so those two refuse for real. (Same shape in 1.6.1.) The
  hooks now withhold on failure instead of throwing; `test/extension/coverage.test.ts`
  (e) pins the runner behaviour.
- **`!` commands are recorded as typed.** `agent-session.js` `recordBashResult`
  calls `sessionManager.appendMessage(bashMessage)` directly, outside the
  agent's `message_end` path, and `modes/interactive/interactive-mode.js`
  `handleBashCommand` passes the original `command` to both `executeBash` and
  `recordBashResult`. No hook can rewrite what is persisted. The `user_bash`
  wrapper now expands a stand-in for the shell, so the user never has to type
  a value there; the command text itself is still on disk as typed.
- **pi builds its bash tool from the user's shell settings.**
  `agent-session.js`: `bash: { commandPrefix: shellCommandPrefix, shellPath }`
  from `settingsManager`. A replacement tool must read `pi.getSettings()` and
  pass both, or aliases and setup prefixes are silently dropped.

Runtime check (no model calls, throwaway `SECRETMAN_HOME`, built `dist/`
loaded against the 1.8.0 package): the real 1.8.0 bash tool gave the child the
value (`len=<value length>`), applied `shellCommandPrefix`, and returned only
the stand-in in the result, `structuredContent` and every partial; a single
line over 50 KB (`lastLinePartial`) left no fragment; `user_bash` expanded the
stand-in and masked the stream; `{ data: … }` text was masked while an image
part came back by identity; on a broken vault the four swallow-prone hooks
withheld and the bash tool refused, with four notices (one per surface).
