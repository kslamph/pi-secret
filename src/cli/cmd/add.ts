/**
 * `secretman add NAME` — capture a value from stdin or a no-echo TTY prompt.
 *
 * There is no `--value`. The value never enters argv, shell history or a process
 * listing. Validation, duplicate refusal and the weak/shape rule live in
 * `core/record.ts`; this command only surfaces their fixed messages.
 *
 * Output is name, surrogate, weak flag and length — never the value.
 */

import { RealValue, type SecretRecord, type SubstituteMode, type VaultWriter } from "../../core/types.js";
import { openVaultWriter } from "../../core/vault.js";
import {
  CliError,
  UsageError,
  asCliError,
  parseArgs,
  singleValue,
  type CommandContext,
} from "../main.js";

function stripOneNewline(text: string): string {
  if (text.endsWith("\r\n")) return text.slice(0, -2);
  if (text.endsWith("\n")) return text.slice(0, -1);
  return text;
}

function parseMode(raw: string | undefined): SubstituteMode | undefined {
  if (raw === undefined) return undefined;
  if (raw === "synthetic") return raw;
  // Shape mode is a design decision that is not implemented yet: accepting it
  // would store the flag and hand back a synthetic surrogate anyway, which is
  // the one outcome a user asking for `shape` must not get silently.
  if (raw === "shape") {
    throw new UsageError("--mode shape is not available in this build; the default synthetic surrogate is used");
  }
  // Fixed text: the mode argument is argv and is never echoed.
  throw new UsageError("Unknown --mode value; expected synthetic");
}

export async function runAdd(
  ctx: CommandContext,
  args: readonly string[],
): Promise<number> {
  const parsed = parseArgs(args, {
    env: { value: true },
    mode: { value: true },
  });
  if (parsed.positionals.length !== 1 || parsed.rest !== undefined) {
    throw new UsageError("add requires exactly one NAME");
  }

  const name = parsed.positionals[0]!;
  const env = singleValue(parsed, "env");
  const mode = parseMode(singleValue(parsed, "mode"));

  const read = ctx.io.stdin;
  if (read === undefined) throw new CliError("No value on stdin");

  if (ctx.io.isTTY) ctx.io.stderr(`Value for ${name}: `);
  let raw = "";
  try {
    raw = await read();
  } finally {
    if (ctx.io.isTTY) ctx.io.stderr("\n");
  }

  const value = stripOneNewline(raw);

  let writer: VaultWriter;
  try {
    writer = openVaultWriter(ctx.paths);
  } catch (err) {
    throw asCliError(err);
  }

  let record: SecretRecord;
  try {
    record = writer.add({ name, value: RealValue.of(value), env, mode });
  } catch (err) {
    throw asCliError(err);
  }

  ctx.io.stdout(`name: ${record.name}\n`);
  ctx.io.stdout(`surrogate: ${record.substitute.surrogate}\n`);
  ctx.io.stdout(`weak: ${record.substitute.weak ? "yes" : "no"}\n`);
  ctx.io.stdout(`length: ${record.value.byteLength}\n`);
  return 0;
}
