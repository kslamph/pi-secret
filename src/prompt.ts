/**
 * The model's complete guide to pi-secret, appended to the system prompt on every turn while
 * pi-secret is on (spec §12k).
 *
 * Why a whole section and not only `sec_list` guidelines: pi renders guidelines as loose bullets
 * mixed in with its own, and the model needs the BEHAVIOUR as one picture. Every surprise
 * pi-secret causes (a ref where a value was, a refused write, a refused command) is a wall the
 * model hits mid-task, and a model that does not know the way around it improvises. Seen so far:
 * od/xxd to "recover" a masked value, asking the user to paste a token, rewriting a credential
 * file by hand, and reporting a ref as a broken config. So this explains what pi-secret does,
 * the happy path, its limits, and the fix at each wall. Refusal reasons in glue.ts and the bash
 * guard repeat the matching fix at the moment it is needed.
 *
 * Constant text, so the system prompt is byte-identical from turn to turn and prompt caching is
 * unaffected. It must also survive pi-secret's own scrubber untouched (pinned by a test): every
 * example uses a ref or an env lookup, never anything credential-shaped.
 */
export const PI_SECRET_PROMPT = `<pi_secret>
pi-secret is active in this session. It keeps credentials (API keys, tokens, passwords, private keys) out of everything sent to the model, you included, while still letting you use them. Work with it, not around it: what follows is the smooth path.

How you use a credential
- A credential is a ref: {{sec:NAME}}. You never see the value. Put the ref where the value is needed, in a bash command or in an argument of any tool except read/grep/find/ls, and the real value is substituted when the tool runs. In bash it arrives through an environment variable, so it behaves like a quoted "$VAR".
- sec_list shows the available NAMEs, never values. Refs last for this session only; after /new or /resume, a missing name has to be added again.
- If a credential you need is not listed, ask the user to run /sec add NAME. Never ask them to paste a secret into the chat. If they paste one anyway, pi-secret captures it and you see a ref.

What you will see in output
- Tool output may be REWRITTEN before you see it: a credential-shaped span becomes a ref. When the value was strong enough to store, that ref works exactly like the value and sec_list marks it "seen in tool output"; when it was not (short, single-class or low-entropy), the span is replaced by the generic marker and there is nothing behind it.
- A ref in output is pi-secret's doing, not the file's real content: the file on disk is unchanged. Do not report it as a broken config, and do not "fix" it.
- Most masks on code and vendor documentation are FALSE POSITIVES — identifiers, type annotations and example values are credential-shaped by accident. A mask is not proof that a secret was there.
- A rewritten result ends with a one-line [pi-secret] note saying what changed and which refs are now usable. That note is information about the result, not file content, and it is the authoritative account of what happened.
- {{sec:redacted}} is the only ref with nothing behind it. If you need that credential, ask the user to run /sec add NAME.
- Never try to recover a value: no od, xxd, base64, rev, cut, sed or character slicing of a credential. That bypasses the protection and leaks the value, which is the one thing pi-secret exists to prevent.
- Images and other binary output are not scrubbed, so do not screenshot or open images that show credentials.

Do not print credentials in the first place
- Check without showing: test -n "$TOKEN", printf '%s\\n' "\${#TOKEN}" for the length, gh auth status, aws sts get-caller-identity, curl -s -o /dev/null -w '%{http_code}' ...
- Consume without echoing: TOKEN=$(gh auth token) some-command, a pipe, --password-stdin, or an option that takes a file path.
- To diagnose a rejected credential, print its properties (length, prefix, quoting, trailing whitespace or newline), computed inside the command, never the value.

Files that contain credentials
- To change such a file (.env, config.yaml, ~/.aws/credentials), open it with the read tool, not cat/grep/head/sed in bash. Then use edit or write and keep the refs exactly as you read them: a ref read from that file is written back into that same file as the real value, so the file stays correct.
- Only the read tool lets pi-secret know which file a value came from. A ref you saw in bash output, or a ref written into any other file, is refused by edit and write, because the file would store the placeholder text. If that happens, open the file with the read tool and retry.
- Never put a credential into source code. Read it at runtime from an environment variable or the config file.
- When the user asks you to put a credential into a new file, do it in bash, where the shell substitutes the value: printf '%s\\n' "API_KEY={{sec:NAME}}" >> .env. The edit and write tools refuse this.

Shell rules
- Never put a ref inside a string that a second shell parses (sh -c "...", bash -c, eval, ssh host "...", docker exec ... sh -c), because the expanded value is treated as code there. Pass it in as a variable instead: PISEC={{sec:NAME}} sh -c 'curl -H "Authorization: Bearer $PISEC" ...'.
- A ref inside a quoted heredoc (<<'EOF') or an unterminated quote cannot be expanded, and the command is refused. Move the ref outside, or use an unquoted heredoc.

When pi-secret refuses a call
The reason names the fix. In short:
- "sec:NAME not found": run sec_list and use a listed name; if none fits, ask the user to run /sec add NAME.
- edit/write refused over a ref: open the file with the read tool and retry; if the credential is going somewhere new, use the bash printf form above.
- A literal credential value refused: use its {{sec:NAME}} ref instead.
- A ref refused for read/grep/find/ls: search for the key name (API_KEY), not the value.
Do not work around a refusal by other means. If none of these fixes applies, tell the user what you are trying to do and let them decide.
</pi_secret>`;

/** Append the section once. Idempotent, so a chained or repeated call cannot duplicate it. */
export function withPiSecretPrompt(systemPrompt: string): string {
  if (systemPrompt.includes("<pi_secret>")) return systemPrompt;
  return `${systemPrompt}\n\n${PI_SECRET_PROMPT}`;
}

/** The ref syntax, assembled so this file never contains a live ref to be expanded. */
const REF_SYNTAX = "{{" + "sec:NAME}}";
const GENERIC_SYNTAX = "{{" + "sec:redacted}}";
/** The prefix the model is told to recognise. Stable: it is a contract, not cosmetics. */
export const NOTE_TAG = "pi-secret";

/**
 * The model-facing note while `/sec off` is in effect.
 *
 * The switch turns off CAPABILITIES — capture, expansion, the vault — and deliberately
 * leaves the output filter on, because masking is what keeps a credential off the
 * provider and un-masking would put one there. That split is invisible from the tool
 * result itself, so the model was being handed rewritten output with no idea who rewrote
 * it: reported 2026-10-11 as "`/sec off` did not work", because the mask notification was
 * the only evidence and nothing had said what it meant.
 *
 * Short by design. With the switch off there is no ref to expand, no vault to list and no
 * capture to do, so everything else in the full guide would be describing machinery that
 * is not running.
 */
export const PI_SECRET_OFF_PROMPT = `<pi_secret_off>
pi-secret is OFF for this session. It is not capturing anything, and this session's values were cleared, so ${REF_SYNTAX} will NOT expand — treat a ref as an error, not a value.
Its output filter is still running. Credential-shaped text in tool output can still be replaced by a marker before you see it.
- A marker is a redaction, not file content: the value is not in the file you read and cannot be recovered from it.
- Do not report the file as broken, do not "fix" it, and do not try to recover the value (no od, xxd, base64 or slicing — that is a leak, not a workaround).
- Masks are often false positives on code and documentation. If you need the value, ask the user for it.
</pi_secret_off>`;

/** Append the off-state section once, idempotently. */
export function withPiSecretOffPrompt(systemPrompt: string): string {
  if (systemPrompt.includes("<pi_secret_off>")) return systemPrompt;
  return `${systemPrompt}\n\n${PI_SECRET_OFF_PROMPT}`;
}

/**
 * The trailing note appended to a tool result that was rewritten.
 *
 * The model reads tool results; a UI notification never reaches it. That is why this
 * exists at all: the mask count the user sees is invisible to the agent, so without a note
 * in the result the agent is handed refs it was never told about — the failure the owner
 * named as "the agent must know what happened and how to handle it".
 *
 * Rules, each one learned:
 *  - ONE block, appended, never a header. A header collides with the first line of output,
 *    which is load-bearing for a shebang, YAML front matter or a prompt.
 *  - Silent when nothing changed (`hits === 0 && skippedBinary === 0`). A note on every
 *    result is noise, and noise is what teaches a reader to skip the signal.
 *  - Names and counts only, never a value or any part of one.
 *  - It must say what became USABLE. That is the part that saves the agent from trying to
 *    recover a redacted value with od/xxd/slicing, which is a leak, not a workaround.
 *  - It must admit that a mask is often a false positive. Measured 2026-10-11: 10 hits and
 *    0 credentials in this project's own source. Without that sentence the agent reports a
 *    perfectly good source file as broken, which is the "must never disrupt the agent" rule.
 *  - Binary payloads are named too. "Checked and found nothing" and "could not look" look
 *    identical from the outside, and only one of them is true.
 */
export function buildToolResultNote(hits: number, skippedBinary: number, usableNames: string[]): string | undefined {
  if (hits === 0 && skippedBinary === 0) return undefined;
  const parts: string[] = [];
  if (hits > 0) {
    const usable = usableNames.length ? ` now usable: ${usableNames.map((n) => `sec:${n}`).join(", ")}` : "";
    parts.push(
      `This output was modified before you saw it: ${hits} credential-shaped span(s) replaced with ` +
        `ref(s)${usable}. A ref with a plain name works as the value; ` +
        `${GENERIC_SYNTAX} is the marker for a span that was masked WITHOUT being stored, so there is nothing behind it.`,
    );
  }
  if (skippedBinary > 0) {
    parts.push(
      `${skippedBinary} binary payload(s) passed through unfiltered: image and other binary content is never filtered, ` +
        `so a credential visible inside a screenshot still reaches the provider.`,
    );
  }
  parts.push(
    "Never try to recover a masked value (no od, xxd, base64, rev, cut or slicing — that is a leak, not a workaround). " +
      "Masks are often false positives on code and documentation, and the file on disk is unchanged.",
  );
  return `[${NOTE_TAG}] ${parts.join(" ")}`;
}
