/**
 * Canary: the invariant, measured end to end through the CLI.
 *
 * Gate 2 — no real value reaches any artifact outside the vault.
 * Gate 15 — the keyfile is a needle, so `cat key | base64` cannot leak the KEK.
 *
 * These run the real binary logic (spawned children, real files), not mocks,
 * because the failure this guards against is a leak through a channel a mock
 * would have removed.
 */

import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defaultPaths } from "../../src/core/config.js";
import { runCli } from "../../src/cli/main.js";
import type { CliIO } from "../../src/core/types.js";

/** 42 characters, four character classes, no whitespace: not weak. */
const VALUE = "Zq7mK2pR9vX4nT8wL3sB6yH1dF5gJ0cA2eU7iO";

const dirs: string[] = [];

function home(): NodeJS.ProcessEnv {
  const dir = mkdtempSync(join(tmpdir(), "secretman-canary-"));
  dirs.push(dir);
  return { ...process.env, SECRETMAN_HOME: dir };
}

interface Captured {
  code: number;
  out: string;
  err: string;
}

async function cli(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  stdin?: string,
): Promise<Captured> {
  let out = "";
  let err = "";
  const io: CliIO = {
    stdout: (text) => {
      out += text;
    },
    stderr: (text) => {
      err += text;
    },
    stdin: async () => stdin ?? "",
    env,
    cwd: process.cwd(),
    isTTY: false,
  };
  const code = await runCli(argv, io);
  return { code, out, err };
}

/** Every regular file under a directory, recursively. */
function walk(root: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(root)) {
    const path = join(root, entry);
    const stat = statSync(path);
    if (stat.isDirectory()) found.push(...walk(path));
    else if (stat.isFile()) found.push(path);
  }
  return found;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("canary: the real value never leaves the vault", () => {
  it("masks the value in a child's output and leaves no copy on disk", async () => {
    const env = home();

    expect((await cli(["init"], env)).code).toBe(0);
    const added = await cli(["add", "gh_pat"], env, `${VALUE}\n`);
    expect(added.code).toBe(0);
    // The receipt names the secret; it must not contain the value or its prefix.
    expect(added.out).not.toContain(VALUE);
    expect(added.out).not.toContain(VALUE.slice(0, 8));

    // The child really receives the value ...
    const ran = await cli(
      ["run", "--env", "gh_pat=GH", "--", "sh", "-c", 'printf "%s" "$GH"'],
      env,
    );
    expect(ran.code).toBe(0);
    // ... and what comes back to us is the surrogate, not the value.
    expect(ran.out).not.toContain(VALUE);
    expect(ran.out).toMatch(/sec_[0-9a-hjkmnp-tv-z]{26}/);
    expect(ran.err).not.toContain(VALUE);

    // Gate 2: sweep everything the run could have touched.
    const paths = defaultPaths(env);
    for (const file of walk(paths.dir)) {
      const bytes = readFileSync(file);
      expect(bytes.includes(Buffer.from(VALUE, "utf8"))).toBe(false);
    }

    // And the transcript-facing commands stay quiet too.
    const listed = await cli(["list", "--json"], env);
    expect(listed.out).not.toContain(VALUE);
    const refused = await cli(["get", "gh_pat"], env);
    expect(refused.code).toBe(1);
    expect(refused.out + refused.err).not.toContain(VALUE);
  });

  it("masks the keyfile in its raw, base64 and hex forms (gate 15)", async () => {
    const env = home();
    expect((await cli(["init"], env)).code).toBe(0);
    expect((await cli(["add", "gh_pat"], env, `${VALUE}\n`)).code).toBe(0);

    const paths = defaultPaths(env);
    const keyB64 = readFileSync(paths.keyFile).toString("base64");
    const keyHex = readFileSync(paths.keyFile).toString("hex");

    const b64 = await cli(["run", "--", "sh", "-c", `printf %s '${keyB64}'`], env);
    expect(b64.code).toBe(0);
    expect(b64.out).not.toContain(keyB64.slice(8, 40));
    expect(b64.out).toContain("[redacted:keyfile]");

    const hex = await cli(["run", "--", "sh", "-c", `printf %s '${keyHex}'`], env);
    expect(hex.code).toBe(0);
    expect(hex.out).not.toContain(keyHex.slice(8, 40));
    expect(hex.out).toContain("[redacted:keyfile]");
  });

  it("keeps the value out of stderr when the vault is corrupted", async () => {
    const env = home();
    expect((await cli(["init"], env)).code).toBe(0);
    expect((await cli(["add", "gh_pat"], env, `${VALUE}\n`)).code).toBe(0);

    const paths = defaultPaths(env);
    // Corrupt the tail (the data section) without changing its length.
    const sealed = readFileSync(paths.vaultFile);
    sealed[sealed.length - 1] = sealed[sealed.length - 1]! ^ 0xff;
    writeFileSync(paths.vaultFile, sealed);

    const listed = await cli(["list"], env);
    expect(listed.code).not.toBe(0);
    expect(listed.err).not.toContain(VALUE);
    expect(listed.err).not.toContain(VALUE.slice(0, 8));
  });
});
