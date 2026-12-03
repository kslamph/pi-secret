/**
 * `secretman help` — the command list and the one rule.
 */

import type { CliIO } from "../../core/types.js";
import { parseArgs, requireNoArguments } from "../main.js";

const HELP = `secretman — vaulted secrets, swapped in only for the process that needs them

Usage:
  secretman init
  secretman add NAME [--env VAR]
  secretman list [--json]
  secretman run [--env NAME[=VAR]]... [--inherit-env] -- CMD [ARG...]
  secretman get NAME
  secretman help
  secretman --version

The one rule: values are never printed. A value enters only through stdin or a
no-echo prompt, and leaves only through \`secretman run\`'s environment.
`;

export async function runHelp(io: CliIO, args: readonly string[]): Promise<number> {
  requireNoArguments(parseArgs(args, {}), "help");
  io.stdout(HELP);
  return 0;
}
