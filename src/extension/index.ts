/**
 * The pi extension entry.
 *
 * The extension is READ-ONLY on the vault: it holds `openVault`, never
 * `openVaultWriter`. The CLI is the only writer, so a lock, a temp file and a
 * rename are the only way the file ever changes, and a hook can never leave it
 * half-written.
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { defaultPaths } from "../core/config.js";
import { createTransform } from "../core/engine/transform.js";
import type { HookDeps, TextTransform, Vault, VaultPaths } from "../core/types.js";
import { openVaultIfPresent } from "../core/vault.js";
import { registerSecCommand } from "./commands.js";
import { registerHooks } from "./hooks.js";

function emptyVault(paths: VaultPaths): Vault {
  return {
    paths,
    generation: () => 0,
    snapshot: () => ({ generation: 0, records: [], keyMaterial: [] }),
    byName: () => undefined,
    hasValue: () => false,
  };
}

export default function secretmanExtension(pi: ExtensionAPI): void {
  const paths = defaultPaths(process.env);
  const empty = emptyVault(paths);

  // Re-read on every call: `openVault` caches on (mtime, size), so a secret
  // added by the CLI mid-session is masked on the next tool call without a
  // restart. A corrupt vault throws here; each hook catches that and withholds
  // (hooks.ts), because pi swallows a hook error and keeps the raw data.
  const vault = (): Vault => openVaultIfPresent(paths) ?? empty;

  let cached: { generation: number; transform: TextTransform } | null = null;
  const transform = (): TextTransform => {
    const snapshot = vault().snapshot();
    if (cached === null || cached.generation !== snapshot.generation) {
      cached = { generation: snapshot.generation, transform: createTransform(snapshot) };
    }
    return cached.transform;
  };

  const deps: HookDeps = { vault, transform, paths };
  registerHooks(pi, deps);
  registerSecCommand(pi, deps);
}
