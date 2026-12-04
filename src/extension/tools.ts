/**
 * Tool classification and the `secretman` shim.
 *
 * The exec/write split is the design's load-bearing safety property, so it is
 * explicit rather than a name heuristic:
 *
 *   - exec (surrogate -> real) is pi's BUILT-IN `bash`, replaced by identity.
 *     pi-secret 0.5's `from_claude/` ancestor restored real values into every
 *     tool's args, including `write` — plaintext onto disk outside the vault.
 *     A broad "exec" list reproduces that bug through another extension's
 *     `run`/`exec`/`process` tool.
 *   - write (real -> surrogate only) is the tools that persist text; they also
 *     get the data-loss guard.
 *   - anything else gets the outbound direction only, in `tool_call`.
 */

import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { VaultPaths } from "../core/types.js";

/** A value that can be dropped into a shell command without quoting it. */
export const SAFE_LITERAL = /^[A-Za-z0-9._+/=:@%,-]+$/;

function resolveRealPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/**
 * Identity by FILE, not by directory or by substring.
 *
 * Node resolves a module to its real path, so `import.meta.url` here is the
 * checkout, while pi reports whatever path it loaded the extension from. Under
 * `pi install <path>` those differ: pi links the extension into the agent dir
 * and Node resolves through the link. realpath both sides and compare the entry
 * file — exact for every install layout and not spoofable by a lookalike path.
 */
const OUR_ENTRY = resolveRealPath(fileURLToPath(new URL("./index.ts", import.meta.url)));

/**
 * Did our `bash` actually win? Extension tools replace built-ins, but among
 * extensions the first registration of a name wins, so a rival `bash` can beat
 * us silently — and then every surrogate reaches the child as literal text with
 * no error from pi at all.
 */
export function bashIsOurs(pi: ExtensionAPI): boolean {
  const effective = pi.getAllTools().find((tool) => tool.name === "bash");
  if (!effective || effective.sourceInfo.source === "builtin") return false;
  const path = effective.sourceInfo.path;
  if (typeof path !== "string" || path.length === 0) return false;
  return resolveRealPath(path) === OUR_ENTRY;
}

/** The directory prepended to a bash child's PATH so `secretman` resolves. */
export function ensureBinShim(paths: VaultPaths): string {
  const dir = join(paths.dir, ".bin");
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  // pi loads this file from `src/extension/`, so the built CLI is
  // `../../dist/cli/main.js`; `../cli/main.js` covers loading from `dist/`. The
  // `.ts` fallback cannot run (its `.js` import specifiers do not resolve under
  // strip-types) and is kept only so a missing build fails with a clear path.
  const here = fileURLToPath(new URL(".", import.meta.url));
  const candidates = [join(here, "..", "..", "dist", "cli", "main.js"), join(here, "..", "cli", "main.js")];
  const entry = candidates.find((path) => existsSync(path)) ?? join(here, "..", "cli", "main.ts");
  const flags = entry.endsWith(".ts") ? " --experimental-strip-types" : "";

  const shim = join(dir, "secretman");
  const body = `#!/bin/sh\nexec ${JSON.stringify(process.execPath)}${flags} ${JSON.stringify(entry)} "$@"\n`;
  writeFileSync(shim, body, { mode: 0o700 });
  return dir;
}

export function withBinDir(existing: string | undefined, dir: string): string {
  return existing && existing.length > 0 ? `${dir}:${existing}` : dir;
}
