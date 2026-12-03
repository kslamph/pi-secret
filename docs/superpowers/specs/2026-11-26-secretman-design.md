# secretman — design spec

Status: revised after council review, ready for implementation
Date: 2026-11-26
Supersedes: pi-secret's `{{sec:NAME}}`-first design (refs are dropped entirely)

## 1. Problem

pi-secret 0.5 works but its cost is **误伤**:

- **Input side** is acceptable (23/23 recall, 1/32 FP on the owner's corpus).
- **Output side** is the problem: every tool result, file read, `grep`, `ls` and
  provider request is scanned by *shape* heuristics. A 21-char run of CJK plus a
  brand name, a 40-char identifier, a long base64 blob — all get rewritten. The
  model then cannot read the sentence it was given.

Root cause: the scanner must **guess** whether a string is a secret on every
outbound surface, because it has no membership oracle.

## 2. Core idea

Replace guessing with **membership**. Vault membership is truth:

- A value is a secret **iff** it is in the vault. Nothing else is touched.
- Every vaulted secret has a **surrogate** — a stand-in the conversation carries
  instead of the value.
- **Before** an exec-class tool runs: surrogate → real.
- **After** it runs: real → surrogate.
- The model **cannot obtain a vaulted value through a covered surface**, so it
  cannot author, repeat or summarize one through that surface. No shape scanner
  runs on any output path.

This removes the shape scanner from every path except explicit capture (M2), and
turns each replacement into an exact string match on a high-entropy token.

## 3. Owner decisions (fixed, do not relitigate)

| # | Decision |
|---|---|
| D1 | Surrogate form is **per-secret configurable**: `synthetic` (default) or `shape`. |
| D2 | Short / low-entropy values are **allowed but marked `weak`**. |
| D3 | Write-class tools are **strictly forbidden** from reverse substitution. Persistent materialization goes through `secretman materialize` (M1). |

## 4. Decisions from review

| # | Decision |
|---|---|
| Q1 | One TypeScript package, Node ≥ 22, ESM, **zero runtime dependencies**. `bin` ships as compiled `dist/`. CLI imports only `src/core`. Extension never writes the vault; the CLI is the only writer (lockfile → temp → fsync → rename). Extension reloads on vault generation change at every hook. Extension adds its `bin` to bash children's `PATH`. |
| Q2 | AES-256-GCM with **envelope encryption**: random 32-byte DEK encrypts the vault, a KEK wraps the DEK. M0 KEK = 32-byte keyfile, mode 0600, in a 0700 directory. Header bound as GCM AAD, fresh nonce per write, permission check on open. scrypt passphrase slot + unlock agent in M1 (envelope means no re-encryption). **Keyfile bytes and their encodings are outbound needles.** |
| Q3 | M0 = §12. Audit log, `show`, structured kinds, 8-grams and `materialize` are not in it. |
| Q4 | §11 rewritten: claims narrowed to "covered surface", regression from 0.5 stated plainly. |

## 5. Data model

```jsonc
{
  "id": "01J...",
  "name": "github_pat",              // unique; surrogate is NOT derived from it
  "kind": "opaque",                  // M0: opaque only

  "value": "enc:v1:...",             // real value, encrypted
  "retired": ["enc:v1:..."],         // old values: outbound-only needles (tombstones)

  "substitute": {
    "mode": "synthetic",             // synthetic | shape (M2) | ref (removed)
    "surrogate": "sec_7f3a9c2e4b8d1a6f3c5e0b7d9a",   // random at add, frozen
    "weak": false
  },

  "usage": { "env": "GITHUB_TOKEN" },// only env is implemented in M0

  "scope": { "paths": ["~"] },       // reserved; gates inbound swap only, not enforced in M0
  "created_at": "..."                // lifecycle beyond this is reserved
}
```

Reserved (names fixed, not implemented until noted): `usage.{scheme,header,hosts}`,
`labels`, `provenance`, `materialize`, `lifecycle.{rotated_at,last_used,uses,expires_at}`,
`substitute.field`, `substitute.shape`.

Invariants:

- **The surrogate is random at `add` and stored.** It never changes on rotate,
  rename, re-key or machine move. Old transcripts and scripts stay valid.
- `add` **refuses a value already in the vault** (duplicate → one record).
- `rm` keeps a **tombstone** in `retired` unless `--purge`; retired values are
  outbound-only needles, so an old value still in history or a file is masked
  after rotation or removal.
- M0 `add` **rejects values containing whitespace or newlines** (no `field`
  selectors, no normalization yet).
- Non-credential metadata is never substituted: DSN host, JWT `alg`/`kid`, SA
  `client_email`/`project_id`. A plausible-but-false value causes wrong decisions.

## 6. Surrogate format

`synthetic` (default, and the only mode in M0):

```
sec_ + 26 Crockford base32 lowercase characters (0-9 a-h j-k m-n p-t v-z)
      where the last 2 characters are a checksum over the first 24
```

- **Frozen.** Generated once at `add` from `crypto.randomBytes`, stored.
- Recogniser: `\bsec_[0-9a-hjkmnp-tv-z]{26}\b` — safe in shell, URLs, JSON, regex.
- Fixed length: recognisable, never mis-copied into a variable-length string.
- The checksum lets a mangled surrogate be rejected with a nearest-name hint
  instead of a silent 401.

`shape` (M2): map random bytes onto the real value's charset and length, per
segment for structured kinds. **Rejected for `weak` values**, because shape mode
forces a short surrogate.

`weak` semantics (executable):

| Condition | Rule |
|---|---|
| `length < 16` or `entropy < 90 bits` | `weak = true` |
| `weak` + `mode: shape` | rejected |
| `weak` + `mode: synthetic` | allowed; surrogate still fixed-length |
| `weak` matching | **token boundaries only** (non-alphanumeric both sides); **no derived encodings**; no 8-grams |
| `weak` reporting | flagged in `list` as "masks every standalone occurrence"; queued by `doctor` for rotation |

## 7. Substitution engine

**Outbound needles (real → surrogate)**

1. every value in `value` and `retired[]`
2. derived encodings (not for `weak`): base64 std and url, padded and unpadded,
   **at all 3 byte-offset alignments** (catches a value embedded inside a larger
   base64 string, e.g. `user:pass`); hex lower/upper; `quote` and `quote_plus`;
   JSON escape
3. the **keyfile bytes** and their encodings — otherwise `cat keyfile | base64`
   puts the master key in the transcript
4. 8-grams (M1), sized for ≥ 40 bits per window; hex needs 10-grams; digits-only
   values get none

**Inbound needles (surrogate → real)**: surrogates only. **Surrogates are also
identity needles on the outbound path**, so a weak value can never rewrite the
inside of a surrogate.

**Matching rule** (replaces "leftmost non-overlapping"):

1. collect **all** matches
2. mask the **union** of spans (two secrets where one is a suffix of the other
   cannot partially leak)
3. label each merged span with the longest covering needle
4. k-gram hits merge into one span and become a **partial marker** that is not an
   inbound needle — a mangled partial must never turn back into the real value

Single pass, never re-scan the output. In-house Aho-Corasick (~150 lines, no
dependency), rebuilt on vault generation change.

**Literal-swap charset rule**: substitute into a command literally only if the
value matches `[A-Za-z0-9._+/=:@%,-]+`. Otherwise refuse and point at
`secretman run --env` — a value containing `' " $ \` ! \\` breaks quoting or
executes in nested shells.

## 8. Hook contract

| Surface | Direction | Scope | On failure |
|---|---|---|---|
| `tool_call` (bash) | surrogate → real | inside a **wrapped bash definition** via `spawnHook`; persisted/displayed command keeps the surrogate | fail closed |
| `tool_call` (write class) | real → surrogate only | file content | never reverse |
| `tool_result` | real → surrogate | `content` **and `details` recursively**; rewrite pi's truncated-output spill file, **unlink it on any error**, keep `fullOutputPath` | fail closed |
| `before_provider_request` | real → surrogate | full payload incl. history; **skip image/binary parts** | fail closed. **Does not cover compaction** — pi 1.6.1 builds those requests without `onPayload`; see gate 12 |
| `input` + `message_end` | real → surrogate | exact membership pass, no detection | fail closed |

**Amended 2026-12-01 (fail closed = withhold).** pi's runner catches an error
thrown from `tool_result`, `before_provider_request`, `message_end` and `input`
and continues with the unmodified data (`core/extensions/runner.js`, 1.6.1 and
1.8.0; `docs/findings/pi-1.6.1-compaction-hook.md`), so "fail closed" on those
four surfaces is implemented by returning a stub: a withheld result (spill file
removed), a provider request every API rejects, `{ action: "handled" }`, a
withheld message — each with one notice to the user. `tool_call`, `user_bash`
and the bash `spawnHook` still refuse by throwing, which pi propagates. Also
amended: bash output is masked at the stream source (custom `operations`), so
the spill file and truncation window are written from masked text; opaque parts
are recognised by `type`, never by a key name (`{ data: … }` text is masked);
`grep`'s 500-character cut loses the end of the line; every non-write tool gets
the outbound pass in place on its input; `!` commands expand a stand-in for the
shell, but their text is recorded by pi as typed; the replacement `bash` carries
the user's `shellPath`/`shellCommandPrefix`.

- **Exec class = pi's built-in `bash` only**, swapped via `spawnHook` (as 0.5
  did). Refuse if another extension owns `bash`. Other tools opt in by config.
  This is the `from_claude` lesson: a broad "exec" list hands real values to
  other extensions' `run`/`exec`/`process` tools.
- Write class: `write`, `edit`, `multiedit`, `apply_patch`, `create`.
  **Unknown tool → write class.**
- **Unknown or dangling surrogate in a bash command → refuse**, with a
  nearest-name hint from the checksum/prefix.
- Write-class guards: **refuse** if the target file currently contains a vaulted
  value, or if `oldText` contains a surrogate (the file holds the real value, so
  the edit would "not find" it); **append a notice** to the result when a
  surrogate is written.
- Extension is **read-only** on the vault; reloads on generation change; adds its
  `bin` to bash children's `PATH`; registers `secret_list` and a guide.
- Not hooked: `session_compact` (the `message_end` pass covers it).

## 9. `materialize` (M1)

```
secretman materialize NAME --to PATH [--mode 0600] [--tmp]
```

`materialize` is the sanctioned escape from D3, so it must be at least as
controlled as what it replaces.

| Condition | Behaviour |
|---|---|
| `PATH ∈ allow_paths` | agent may run it |
| `PATH ∉ allow_paths` | requires human approval (§10) |
| PATH inside a git repo and not gitignored | refuse (`--force` human-only) |
| PATH is a symlink, or an existing file not owned by the user | refuse |
| Write method | temp + rename (atomic), verify mode after |
| `--tmp` | per-run temp dir, unlinked on exit (same code as `run --file`) |

## 10. Human approval

**A TTY is a speed bump, not proof a human is present** — `script -qc`, `expect`,
`unbuffer` and a Python pty all give an agent one.

M1: human approval is a **pi UI dialog** (`ctx.ui.confirm`) shown by the
extension; the CLI asks over a per-session unix socket. This is a deliberate
exception to Q1's "no IPC".

M0: `init` refuses over an existing vault with no agent-reachable `--force`;
`add` reads from a no-echo TTY or stdin only and rejects any `--value`.

## 11. Threat model

**Defending against:** a provider/gateway/log that records what is sent; a
transcript that is exported, synced, shared or read later; a vaulted value that
appears in tool output, a file read, or a spill file; a vaulted value pasted
back into the conversation.

**Not defending against** (each is a real, named limit):

- **Unvaulted credentials in output.** This is a **regression from 0.5**: with
  the shape scanner gone, `cat .env`, `env`, `~/.aws/credentials`,
  `gh auth token` and `kubectl get secret -o yaml` pass through untouched unless
  the value is vaulted. That is the price of dropping the guesser.
- **bash is a write and publish channel.** The swap ignores intent: a heredoc,
  `>`, `tee`, `sed -i`, `git commit -m`, `gh issue create --body`, a Slack
  webhook, `pi -p` / `claude -p` all receive the real value. M1 adds a lexer
  refusal and a publish/agent-CLI refusal; M0 documents it.
- **Global, persistent capability.** 0.5 was per-session. Now every session in
  every repo can use every vaulted secret. Text injected through a repo README,
  a web page or an issue is the same steering risk as a hostile endpoint.
- **Per-process coverage.** A child pi without the extension, another
  extension's custom entries, and model calls that do not fire
  `before_provider_request` are not covered.
- **argv is the default exec channel**, so `/proc/<pid>/cmdline` exposes values
  during the call. Env exposes `/proc/<pid>/environ`. File/fd channels avoid
  both; they are not the default.
- **At-rest encryption protects against the vault file leaking on its own**
  (backups, dotfile sync, a stray `cat` into the transcript). It does nothing
  against a same-user process, and the keyfile sits next to it.
- **Core dumps and swap** hold the DEK and the values.
- **Images and binary payloads** are skipped explicitly.
- **`!` user bash** output may skip hooks (verified by gate); if it does, it is
  named here as uncovered.
- **Weak values** (`admin`, `postgres`) are masked at token boundaries in
  ordinary text, which can still surprise the reader.

## 12. Scope

**M0 — the invariant**

- vault: AES-256-GCM envelope, keyfile KEK, generation counter, lockfile, atomic
  write, permission check
- record model: `opaque` only, no whitespace/newlines, duplicate refusal,
  `retired` tombstones
- surrogate: frozen `sec_` + 26 Crockford base32 + checksum, random at `add`
- engine: Aho-Corasick, union-of-spans, longest-covering label, identity needles,
  keyfile needles, derived encodings (base64 ×3 alignments, hex, URL, JSON),
  token-boundary matching for weak
- hooks: wrapped `bash` via `spawnHook`; `tool_result` (`content` + `details`,
  spill rewrite + unlink on error); `before_provider_request` (binary skipped);
  `input` + `message_end` membership pass; write-class guard; dangling-surrogate
  refusal with hint
- extension: read-only vault, reload on generation change, `bin` on child `PATH`,
  `secret_list` tool + guide
- CLI: `init`, `add`, `list`, `run --env NAME[=VAR]`, `get` (refuses)
- gates 1, 2, 3, 6 and the M0 gates in §13

**M1 — the edges**

- audit log (command as written, pre-swap, no values)
- `show`; normalized kinds (PEM, JSON, DSN) with `substitute.field`
- 8-grams with bit-sized windows; partial markers
- scrypt passphrase slot + unlock agent
- lexer-based heredoc/redirect refusal; publish/agent-CLI refusal
- `materialize` + `allow_paths` + UI-dialog approval
- `rm`, `rotate`, `check`, `log`

**M2 — management**

- capture from **user input only, never tool output** (this is what keeps the
  2026-10-11 over-capture from returning)
- `import`, `doctor`, `gc`, `mode: shape`, rotation reminders

## 13. Acceptance gates

| # | Test | Assertion |
|---|---|---|
| 1 | round-trip | surrogate in command → child gets real → output returns surrogate; real value appears 0 times in any artifact |
| 2 | filesystem sweep | session dir, `/tmp`, spill files, audit log, extension logs contain 0 occurrences of any real value |
| 3 | write guard | writing a file containing a surrogate leaves the surrogate on disk, never the real value |
| 4 | materialize escape (M1) | path outside `allow_paths` from a non-approved context → refused |
| 5 | slice laundering (M1) | `cut -c1-8` of a real value → masked |
| 6 | **false-positive corpus** | 10k lines of ordinary text/code → **0 substitutions**, run **with a weak entry present** |
| 7 | mangled surrogate | truncated / bad checksum → refusal + nearest-name hint, not a silent 401 |
| 8 | shell metacharacters | value containing `'` or `$` → literal swap refused, `run --env` offered |
| 9 | mid-session add | `secretman add` during a session → masked on the next result without restart |
| 10 | rotation | after rotate, the retired value is still masked |
| 11 | full-file write | write over a file holding a vaulted value → refused (data-loss guard) |
| 12 | compaction payload | **amended 2026-11-27**: compaction bypasses `before_provider_request` (pi 1.6.1, `docs/findings/pi-1.6.1-compaction-hook.md`), so this is met by the history invariant — `input`/`tool_result`/`message_end` scrub every message before it can enter history — not by the hook. A value in history would be sent verbatim. **Verified 2026-11-27** by one live run: bash printed the real value, and the persisted `toolResult` held the hook's masked content (`docs/findings/pi-1.6.1-compaction-hook.md`). |
| 13 | child pi | hooks are active in a subagent child, or the gap is reported |
| 14 | corrupted vault | CLI error output contains 0 value fragments |
| 15 | keyfile | `cat keyfile \| base64` → masked |
| 16 | overlapping secrets | suffix/prefix-overlapping secrets fully masked |

## 14. Module layout (frozen interfaces in `src/core/types.ts`)

```
src/core/        types.ts, vault.ts, record.ts, config.ts, surrogates.ts, audit.ts (M1)
src/core/engine/ ac.ts, needles.ts, transform.ts
src/extension/   tools.ts, hooks.ts, capture.ts (M2), index.ts
src/cli/         main.ts, cmd/*.ts
test/            core/, engine/, extension/, cli/, canary/
```

`types.ts` freezes `RealValue` — an opaque wrapper whose `toString`, `toJSON` and
`inspect.custom` return `[redacted]`; only `.reveal()` returns the string. Every
interface takes `RealValue`, never `string`, so no `JSON.stringify`, assertion
message or error path can print a value. The CLI has a top-level error handler
that prints fixed messages and never `String(err)` on a data path.

Ownership for parallel work (disjoint file sets):

| Lane | Files |
|---|---|
| core | `src/core/{types,vault,record,config}.ts`, `test/core/` |
| engine | `src/core/surrogates.ts`, `src/core/engine/*`, `test/engine/` |
| extension | `src/extension/*`, `test/extension/` |
| cli | `src/cli/**`, `test/cli/` |

## 15. Review changelog (what the council overturned)

- HKDF-derived surrogate → **random at `add`, stored, frozen**; key rotation and
  rename no longer invalidate transcripts.
- Variable-length `sec_` string → **exactly 26 Crockford base32 + checksum**.
- scrypt-at-startup → **keyfile KEK envelope**, scrypt deferred to M1.
- Mutating `tool_call` input → **wrapped `bash` via `spawnHook`**.
- Broad exec list → **built-in `bash` only, by identity**.
- Leftmost non-overlapping match → **union of spans, longest covering label**.
- `value: string` → **`RealValue` opaque wrapper**.
- `mode: ref` deleted; `retired` tombstones added; `scope.paths` reserved.
- Audit log, `show`, structured kinds, 8-grams moved out of M0; derived
  encodings, `input`/`message_end` pass, write guard, `secret_list` moved in.
- "TTY = human" replaced by "TTY is a speed bump"; UI-dialog approval is M1.
- **2026-11-27, measured**: `before_provider_request` was assumed to cover
  compaction and side calls. It does not — pi 1.6.1 attaches `onPayload` only to
  the agent loop, and compaction/branch-summary call `agent.streamFunction`
  directly with options built without it (`docs/findings/pi-1.6.1-compaction-hook.md`).
  Gate 12 now rests on the history invariant instead. Consequence for the design:
  the outbound nets are not a complete backstop, so the message-level rule
  ("a value never enters a message") is load-bearing, not defence in depth.
