#!/usr/bin/env node
/**
 * The command-line entry point.
 *
 * `runCli` is the testable surface: every command receives a `CliIO`, so tests
 * drive the real code without spawning the bin. This file is also the `bin`
 * entry (package.json points at `dist/cli/main.js`); the direct-execution block
 * at the bottom wires `CliIO` to the process.
 *
 * The top-level handler is the only place that turns an exception into output.
 * It prints a fixed message per error class and never `String(err)`: a
 * `JSON.parse` SyntaxError quotes its input, and on a corrupted vault that input
 * could be plaintext. Core errors are converted at their call sites with
 * `asCliError`; core's messages are literals or interpolate a name/path, never a
 * `RealValue`. Anything that escapes elsewhere is reported generically.
 */

import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultPaths, initPaths } from "../core/config.js";
import type { CliIO, VaultPaths } from "../core/types.js";
import { runAdd } from "./cmd/add.js";
import { runGet } from "./cmd/get.js";
import { runHelp } from "./cmd/help.js";
import { runInit } from "./cmd/init.js";
import { runList } from "./cmd/list.js";
import { runRun } from "./cmd/run.js";

export const PROGRAM = "secretman";

/** Malformed invocation: unknown command/option, wrong arity. Exit 2. */
export class UsageError extends Error {}

/** A refusal or a fixed validation failure. Exit 1. */
export class CliError extends Error {}

export interface CommandContext {
  readonly io: CliIO;
  readonly paths: VaultPaths;
}

export interface FlagSpec {
  /** True when the flag consumes a value. */
  readonly value: boolean;
  /** True when the flag may be repeated. */
  readonly repeat?: boolean;
}

export interface ParsedArgs {
  readonly positionals: readonly string[];
  readonly values: ReadonlyMap<string, readonly string[]>;
  readonly booleans: ReadonlySet<string>;
  /** Everything after `--`, or undefined when `--` was not present. */
  readonly rest: readonly string[] | undefined;
}

/**
 * Hand-rolled parser: `--flag`, `--flag=value`, `--flag value`, `--`, and
 * positionals. There is deliberately no `--value`: a value is never an argument.
 * An unknown-option message echoes only the option name, never text after `=`,
 * so a secret pasted after a mistyped flag is not repeated to stderr.
 */
export function parseArgs(
  argv: readonly string[],
  specs: Readonly<Record<string, FlagSpec>>,
): ParsedArgs {
  const positionals: string[] = [];
  const values = new Map<string, string[]>();
  const booleans = new Set<string>();
  let rest: readonly string[] | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--") {
      rest = argv.slice(i + 1);
      break;
    }
    if (arg.startsWith("--")) {
      const body = arg.slice(2);
      const eq = body.indexOf("=");
      const name = eq === -1 ? body : body.slice(0, eq);
      const spec = specs[name];
      if (spec === undefined) throw new UsageError(`Unknown option --${name}`);

      if (!spec.value) {
        if (eq !== -1) throw new UsageError(`Option --${name} takes no value`);
        booleans.add(name);
        continue;
      }

      let value: string;
      if (eq !== -1) {
        value = body.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (next === undefined || next === "--" || next.startsWith("--")) {
          throw new UsageError(`Option --${name} requires a value`);
        }
        value = next;
        i += 1;
      }

      const list = values.get(name);
      if (list === undefined) {
        values.set(name, [value]);
      } else if (spec.repeat === true) {
        list.push(value);
      } else {
        throw new UsageError(`Option --${name} may be given only once`);
      }
      continue;
    }
    if (arg.startsWith("-") && arg !== "-") {
      throw new UsageError(`Unknown option ${arg}`);
    }
    positionals.push(arg);
  }

  return { positionals, values, booleans, rest };
}

export function requireNoArguments(parsed: ParsedArgs, command: string): void {
  if (parsed.positionals.length > 0 || parsed.rest !== undefined) {
    throw new UsageError(`${command} takes no arguments`);
  }
}

export function singleValue(parsed: ParsedArgs, name: string): string | undefined {
  return parsed.values.get(name)?.[0];
}

/**
 * Convert a core/Node error into a `CliError`. Core messages are fixed strings
 * (literals, a name or a path) and core catches its own `JSON.parse` failure, so
 * this is not a `String(err)` data path. Errors thrown outside these call sites
 * never reach this function; the top-level handler reports them generically.
 */
export function asCliError(err: unknown): Error {
  if (err instanceof UsageError || err instanceof CliError) return err;
  if (err instanceof Error && err.message.length > 0) return new CliError(err.message);
  return new CliError("Operation failed");
}

function resolvePaths(io: CliIO): VaultPaths {
  try {
    return defaultPaths(io.env);
  } catch (err) {
    throw asCliError(err);
  }
}

/** `init` is the one command allowed to repair the root's mode. */
function resolveInitPaths(io: CliIO): VaultPaths {
  try {
    return initPaths(io.env);
  } catch (err) {
    throw asCliError(err);
  }
}

function reportError(io: CliIO, err: unknown): number {
  if (err instanceof UsageError) {
    io.stderr(`${PROGRAM}: ${err.message}\n`);
    return 2;
  }
  if (err instanceof CliError) {
    io.stderr(`${PROGRAM}: ${err.message}\n`);
    return 1;
  }
  io.stderr(`${PROGRAM}: unexpected error\n`);
  return 1;
}

async function dispatch(argv: readonly string[], io: CliIO): Promise<number> {
  const command = argv[0];
  const rest = argv.slice(1);

  if (command === undefined) return await runHelp(io, []);

  if (command === "--version") {
    if (rest.length > 0) throw new UsageError("--version takes no arguments");
    io.stdout(`${readVersion()}\n`);
    return 0;
  }

  switch (command) {
    case "init":
      return await runInit({ io, paths: resolveInitPaths(io) }, rest);
    case "add":
      return await runAdd({ io, paths: resolvePaths(io) }, rest);
    case "list":
      return await runList({ io, paths: resolvePaths(io) }, rest);
    case "run":
      return await runRun({ io, paths: resolvePaths(io) }, rest);
    case "get":
      return await runGet(io, rest);
    case "help":
      return await runHelp(io, rest);
    default:
      // Fixed text: an unknown command is argv, and argv can accidentally be a
      // value. Never echo it.
      throw new UsageError("Unknown command. Run `secretman help`.");
  }
}

export async function runCli(argv: readonly string[], io: CliIO): Promise<number> {
  try {
    return await dispatch(argv, io);
  } catch (err) {
    return reportError(io, err);
  }
}

function readVersion(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const parsed: unknown = JSON.parse(
      readFileSync(join(here, "..", "..", "package.json"), "utf8"),
    );
    if (typeof parsed === "object" && parsed !== null) {
      const version = (parsed as Record<string, unknown>).version;
      if (typeof version === "string" && version.length > 0) return version;
    }
  } catch {
    // `--version` must not fail on a missing or unreadable package.json.
  }
  return "0.0.0";
}

function createRealIO(): CliIO {
  return {
    stdout: (text) => {
      process.stdout.write(text);
    },
    stderr: (text) => {
      process.stderr.write(text);
    },
    stdin: readStdinSecret,
    env: process.env,
    cwd: process.cwd(),
    isTTY: process.stdin.isTTY === true,
  };
}

async function readStdinSecret(): Promise<string> {
  return process.stdin.isTTY === true ? await readTtyLine() : await readPipedStdin();
}

async function readPipedStdin(): Promise<string> {
  let text = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    text += typeof chunk === "string" ? chunk : String(chunk);
  }
  return text;
}

/**
 * Read one line with echo disabled. Raw mode is the only way to keep the
 * characters out of the terminal; the value is accumulated locally and never
 * rendered. Backspace edits, Enter/Ctrl-D finish, Ctrl-C cancels.
 */
function readTtyLine(): Promise<string> {
  const stdin = process.stdin;
  return new Promise<string>((resolve, reject) => {
    let value = "";
    let finished = false;
    const wasRaw = stdin.isRaw === true;

    const finish = (error?: Error): void => {
      if (finished) return;
      finished = true;
      stdin.off("data", onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
      if (error === undefined) resolve(value);
      else reject(error);
    };

    const onData = (chunk: string): void => {
      for (const char of chunk) {
        if (char === "\r" || char === "\n") {
          finish();
          return;
        }
        if (char === "\u0003") {
          finish(new CliError("Cancelled"));
          return;
        }
        if (char === "\u0004") {
          finish();
          return;
        }
        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          continue;
        }
        value += char;
      }
    };

    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    stdin.on("data", onData);
  });
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  process.exitCode = await runCli(process.argv.slice(2), createRealIO());
}
