/**
 * The model-facing guide and the one read-only tool (spec §8).
 *
 * `secret_list` is the only place a surrogate is shown to the model on purpose:
 * it is the stand-in the conversation carries, not the credential. A value never
 * reaches this file's output, its description or an error message.
 */

import { Type } from "typebox";
import type { ExtensionAPI, ToolDefinition } from "@earendil-works/pi-coding-agent";
import type { HookDeps } from "../core/types.js";

/**
 * Exactly the §8 rules, and nothing that describes machinery the model cannot
 * use. Kept short because it is repeated in the tool description on every turn.
 */
export const GUIDE = [
  "Credentials in this conversation appear as opaque `sec_…` strings. Treat one as the credential itself:",
  "1. Use it verbatim: never truncate, re-case, quote-escape, decode or infer its content.",
  "2. Never write a credential into a file yourself: the file would only ever receive the stand-in. If a file must hold the real value, the user runs `secretman run --env NAME -- <command>`.",
  "3. Never copy a stand-in into a file, a message, a URL or another tool's arguments to be turned back into a value; nothing reverses it.",
  "4. On an auth failure, first check whether you altered the credential string; do not retry the same command.",
  "Never ask the user to paste a secret into the chat. Ask them to run `/sec save NAME` (a masked dialog) or `/sec save NAME --from-env VAR`.",
].join("\n");

const parameters = Type.Object({});

/**
 * Tombstones are stored as records with a `@` name (see `toTomb` in
 * `core/vault.ts`); they exist to keep masking retired values, not to be used.
 * Names cannot start with `@` (`validateName`), so this filter is exact.
 */
function activeRecords(deps: HookDeps) {
  return deps
    .vault()
    .snapshot()
    .records.filter((record) => !record.name.startsWith("@"));
}

export function createSecretListTool(deps: HookDeps): ToolDefinition<typeof parameters, undefined> {
  return {
    name: "secret_list",
    label: "List vault secrets",
    description: [
      "List the credentials this machine keeps in the secretman vault.",
      "Returns each secret's NAME, its env variable, whether it is weak, and its surrogate.",
      "It never returns a value: the surrogate is the credential as far as this conversation is concerned.",
      "",
      GUIDE,
    ].join("\n"),
    promptSnippet: "List vault secret names and surrogates (never values)",
    parameters,
    async execute() {
      const records = activeRecords(deps);
      const text =
        records.length === 0
          ? "No secrets in the vault."
          : [
              "name\tenv\tweak\tsurrogate",
              ...records.map(
                (record) =>
                  `${record.name}\t${record.usage.env ?? "-"}\t${String(record.substitute.weak)}\t${record.substitute.surrogate}`,
              ),
            ].join("\n");
      return { content: [{ type: "text", text }], details: undefined };
    },
  };
}

export function registerSecretListTool(pi: ExtensionAPI, deps: HookDeps): void {
  pi.registerTool(createSecretListTool(deps));
}
