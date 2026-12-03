# Changelog

## [0.6.1] - 2026-12-01

- The npm tarball ships `dist/` again. 0.6.0 was published without it, so the
  `secretman` bin was missing for `npm install -g pi-secret`; the extension
  itself was unaffected (pi loads the TypeScript source, and the bash shim
  fell back to it). `prepack` builds the package, and the release workflow
  installs and builds before packing.

## [0.6.0] - 2026-12-01

Redesign. The vault is now the only oracle: the conversation carries a random
`sec_…` surrogate and the real value is substituted only into the one process
that needs it.

- **`secretman` CLI** replaces the `/sec` command and its settings: `init`,
  `add` (value typed, never in argv), `list` (never a value), `run --env` (the
  only path that hands a value to a process). AES-256-GCM vault, keyfile beside
  it, 0600/0700 enforced, refused inside a git work tree.
- **`bash` is the only inbound path.** A stand-in in a command is swapped for
  the value in the spawned command only; the transcript keeps the stand-in.
  Output is masked where pi reads it, so the truncated window, the spill file
  and every streaming update are written masked. Values that cannot be
  substituted literally are refused with a `secretman run --env` hint.
- **Every other tool gets the outbound direction only**, including MCP and
  other extensions' tools. Whole-file writes and `edit`s that would replace a
  real value with its stand-in are blocked.
- **`before_provider_request`, `tool_result`, `input`, `message_end`** mask
  the wire, the transcript and the persisted message; derived forms (base64,
  hex, URI, JSON) and the keyfile are masked too.
- **Fails closed by withholding**: on a broken vault those hooks return a stub
  and a notice instead of letting raw text through (pi swallows hook errors).
- **`!` commands**: a stand-in typed after `!` is expanded for the shell and
  the output is masked.
- Derived encodings are replaced with the same encoding of the surrogate, so a
  base64 blob still decodes, to a stand-in.

Not covered, by design: the child process can leak the value it receives;
compaction and branch summaries bypass the provider hook and are safe only
because history holds surrogates; values with whitespace cannot be vaulted.
