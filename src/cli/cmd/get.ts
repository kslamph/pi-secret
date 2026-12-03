/**
 * `secretman get NAME` — always refuses.
 *
 * A value leaves the vault only through `secretman run`'s environment. `get`
 * exists so the refusal is explicit rather than a missing command an agent might
 * work around.
 */

import type { CliIO } from "../../core/types.js";
import { CliError, UsageError, parseArgs } from "../main.js";

const REFUSAL =
  "values are never printed. Use `secretman run --env NAME=VAR -- <command>` to give " +
  "the value to the one process that needs it.";

export async function runGet(io: CliIO, args: readonly string[]): Promise<number> {
  const parsed = parseArgs(args, {});
  if (parsed.positionals.length !== 1 || parsed.rest !== undefined) {
    throw new UsageError("get requires exactly one NAME");
  }
  throw new CliError(REFUSAL);
}
