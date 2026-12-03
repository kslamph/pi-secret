/**
 * `secretman list` — names and surrogates only.
 *
 * The human table and the `--json` form (the agent-facing surface) are built
 * from explicit fields. A record's `RealValue` is never serialized, so no
 * `JSON.stringify(record)` path can print a value.
 */

import type { SecretRecord, Vault } from "../../core/types.js";
import { openVault } from "../../core/vault.js";
import {
  asCliError,
  parseArgs,
  requireNoArguments,
  type CommandContext,
} from "../main.js";

const HEADER = ["NAME", "SURROGATE", "WEAK", "ENV", "RETIRED", "CREATED"] as const;

function formatTable(records: readonly SecretRecord[]): string {
  const rows = records.map((record) => [
    record.name,
    record.substitute.surrogate,
    record.substitute.weak ? "yes" : "-",
    record.usage.env ?? "-",
    String(record.retired.length),
    record.created_at,
  ]);

  const widths = HEADER.map((title, column) =>
    Math.max(title.length, ...rows.map((row) => row[column]!.length)),
  );
  const line = (cells: readonly string[]): string =>
    cells
      .map((cell, column) =>
        column === cells.length - 1 ? cell : cell.padEnd(widths[column]!),
      )
      .join("  ");

  return [line(HEADER), ...rows.map(line)].join("\n") + "\n";
}

function formatJson(records: readonly SecretRecord[]): string {
  const rows = records.map((record) => ({
    name: record.name,
    surrogate: record.substitute.surrogate,
    weak: record.substitute.weak,
    env: record.usage.env ?? null,
    created_at: record.created_at,
    retired_count: record.retired.length,
  }));
  return JSON.stringify(rows, null, 2) + "\n";
}

export async function runList(
  ctx: CommandContext,
  args: readonly string[],
): Promise<number> {
  const parsed = parseArgs(args, { json: { value: false } });
  requireNoArguments(parsed, "list");

  let vault: Vault;
  try {
    vault = openVault(ctx.paths);
  } catch (err) {
    throw asCliError(err);
  }

  const records = vault
    .snapshot()
    .records
    // Tombs are surfaced through the same array so masking survives a removal;
    // they are not secrets a human listed. M1 splits live/tomb properly.
    .filter((record) => !record.name.startsWith("@retired:"));
  ctx.io.stdout(parsed.booleans.has("json") ? formatJson(records) : formatTable(records));
  return 0;
}
