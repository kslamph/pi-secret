/**
 * `secretman init` — provision the vault home.
 *
 * The vault file is created by an explicit `createEmpty()`, not by a first
 * mutation: adding and purging a throwaway record would leave that record
 * behind if the process died between the two writes.
 *
 * No `--force`: a second `init` is refused and an agent has no flag to bypass
 * that (spec §10).
 */

import { existsSync } from "node:fs";
import { openVaultWriter } from "../../core/vault.js";
import {
  CliError,
  asCliError,
  parseArgs,
  requireNoArguments,
  type CommandContext,
} from "../main.js";

export async function runInit(
  ctx: CommandContext,
  args: readonly string[],
): Promise<number> {
  requireNoArguments(parseArgs(args, {}), "init");

  if (existsSync(ctx.paths.vaultFile)) {
    throw new CliError(`Vault already exists at ${ctx.paths.vaultFile}`);
  }

  try {
    openVaultWriter(ctx.paths).createEmpty();
  } catch (err) {
    throw asCliError(err);
  }

  ctx.io.stdout(`${ctx.paths.vaultFile}\n`);
  return 0;
}
