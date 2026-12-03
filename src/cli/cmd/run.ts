/**
 * `secretman run` — the only path that hands a value to a process.
 *
 * The value travels in the child's environment, never in argv. The child's
 * stdout and stderr are piped through the outbound transform with a streaming
 * tail, so a value that straddles two reads is still masked. Stdin is inherited.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { constants } from "node:os";
import { StringDecoder } from "node:string_decoder";
import { createStreamScrubber } from "../../core/scrub-stream.js";
import { createTransform } from "../../core/engine/transform.js";
import type { CliIO, Vault, VaultSnapshot } from "../../core/types.js";
import { openVault } from "../../core/vault.js";
import {
  CliError,
  UsageError,
  asCliError,
  parseArgs,
  type CommandContext,
} from "../main.js";

export { createStreamScrubber, type StreamScrubber } from "../../core/scrub-stream.js";

const MINIMAL_ENV = ["PATH", "HOME", "LANG", "TZ", "TERM"] as const;

function resolveSecretEnv(vault: Vault, specs: readonly string[]): Map<string, string> {
  const env = new Map<string, string>();
  for (const spec of specs) {
    const eq = spec.indexOf("=");
    const name = eq === -1 ? spec : spec.slice(0, eq);
    const explicit = eq === -1 ? undefined : spec.slice(eq + 1);
    if (name.length === 0) throw new UsageError("--env requires a secret NAME");
    if (explicit !== undefined && explicit.length === 0) {
      throw new UsageError("--env NAME=VAR requires a non-empty VAR");
    }
    const record = vault.byName(name);
    if (record === undefined) throw new CliError(`No secret named "${name}"`);
    // reveal() is deliberate: the value goes into the child environment, never
    // argv. `--env` is the whole delivery channel.
    env.set(explicit ?? record.usage.env ?? name.toUpperCase(), record.value.reveal());
  }
  return env;
}

function buildChildEnv(
  parent: NodeJS.ProcessEnv,
  inherit: boolean,
  secrets: ReadonlyMap<string, string>,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  if (inherit) {
    for (const [key, value] of Object.entries(parent)) {
      if (value !== undefined) env[key] = value;
    }
  } else {
    for (const key of MINIMAL_ENV) {
      const value = parent[key];
      if (value !== undefined) env[key] = value;
    }
  }
  // A requested secret wins over an inherited variable of the same name.
  for (const [key, value] of secrets) env[key] = value;
  return env;
}

function spawnScrubbed(
  io: CliIO,
  command: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  snapshot: VaultSnapshot,
): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    let child: ChildProcess;
    try {
      child = spawn(command, [...args], {
        cwd: io.cwd,
        env,
        stdio: ["inherit", "pipe", "pipe"],
      });
    } catch (err) {
      reject(asCliError(err));
      return;
    }

    const out = createStreamScrubber(snapshot, (text) => io.stdout(text));
    const err = createStreamScrubber(snapshot, (text) => io.stderr(text));
    const outDecoder = new StringDecoder("utf8");
    const errDecoder = new StringDecoder("utf8");

    child.stdout?.on("data", (chunk: Buffer) => out.push(outDecoder.write(chunk)));
    child.stdout?.on("end", () => {
      out.push(outDecoder.end());
      out.flush();
    });
    child.stderr?.on("data", (chunk: Buffer) => err.push(errDecoder.write(chunk)));
    child.stderr?.on("end", () => {
      err.push(errDecoder.end());
      err.flush();
    });

    let settled = false;
    child.on("error", (error) => {
      if (settled) return;
      settled = true;
      const code = (error as NodeJS.ErrnoException).code;
      reject(
        new CliError(
          code === undefined ? "Cannot start command" : `Cannot start command (${code})`,
        ),
      );
    });
    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      out.push(outDecoder.end());
      out.flush();
      err.push(errDecoder.end());
      err.flush();
      if (code !== null) {
        resolve(code);
        return;
      }
      const number =
        signal === null ? 0 : ((constants.signals as Record<string, number>)[signal] ?? 0);
      resolve(128 + number);
    });
  });
}

export async function runRun(
  ctx: CommandContext,
  args: readonly string[],
): Promise<number> {
  const parsed = parseArgs(args, {
    env: { value: true, repeat: true },
    "inherit-env": { value: false },
  });
  if (parsed.positionals.length > 0) {
    throw new UsageError("run takes options before `--` only");
  }
  if (parsed.rest === undefined || parsed.rest.length === 0) {
    throw new UsageError("run requires `-- CMD [ARG...]`");
  }

  let vault: Vault;
  try {
    vault = openVault(ctx.paths);
  } catch (err) {
    throw asCliError(err);
  }

  const snapshot = vault.snapshot();
  const transform = createTransform(snapshot);
  const command = parsed.rest[0]!;
  const commandArgs = parsed.rest.slice(1);

  // Refuse a surrogate the vault does not own before spawning: the child would
  // receive an unusable token. Known surrogates pass through unchanged; `run`
  // never substitutes a value into argv.
  for (const arg of parsed.rest) {
    const dangling = transform.inbound(arg).dangling;
    if (dangling.length > 0) {
      const token = dangling[0]!;
      const hint = token.hint === null ? "" : ` (did you mean "${token.hint}"?)`;
      throw new CliError(
        `Unknown surrogate "${token.token}"${hint}; add it with \`secretman add\` or remove it from the command`,
      );
    }
  }

  const secretEnv = resolveSecretEnv(vault, parsed.values.get("env") ?? []);
  const childEnv = buildChildEnv(
    ctx.io.env,
    parsed.booleans.has("inherit-env"),
    secretEnv,
  );

  return await spawnScrubbed(ctx.io, command, commandArgs, childEnv, snapshot);
}
