/**
 * Vault location and keyfile handling.
 *
 * The vault is a local, single-user store. It refuses to live inside a git work
 * tree (a checkout is the most likely thing to get pushed or synced) and it
 * refuses a directory or keyfile that any other local user could read.
 */

import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import type { VaultPaths } from "./types.js";

/** Keyfile length. HKDF accepts any input, but the format is fixed at 32 bytes. */
export const KEYFILE_BYTES = 32;

const PRIVATE_DIR_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const GROUP_OTHER_BITS = 0o077;

function modeString(mode: number): string {
  return (mode & 0o777).toString(8).padStart(4, "0");
}

/**
 * Walk upward looking for a `.git` entry. A `.git` directory (normal checkout)
 * or a `.git` file (worktree/submodule pointer) both mean "this is a repo".
 */
function assertOutsideGitWorkTree(dir: string): void {
  let current = resolve(dir);
  for (;;) {
    if (existsSync(join(current, ".git"))) {
      throw new Error(
        `Refusing to keep a vault inside a git work tree (${current}); set SECRETMAN_HOME outside the repository`,
      );
    }
    const parent = dirname(current);
    if (parent === current) return;
    current = parent;
  }
}

function rootDir(env: NodeJS.ProcessEnv): string {
  const explicit = env.SECRETMAN_HOME;
  if (explicit !== undefined && explicit.length > 0) return resolve(explicit);
  const xdg = env.XDG_DATA_HOME;
  if (xdg !== undefined && xdg.length > 0) return resolve(join(xdg, "secretman"));
  // Prefer the supplied env so `defaultPaths(env)` is deterministic in tests.
  const home = env.HOME !== undefined && env.HOME.length > 0 ? env.HOME : homedir();
  return resolve(join(home, ".local", "share", "secretman"));
}

/** Create the root if needed. `mkdir`'s mode applies only when it creates. */
function createRoot(env: NodeJS.ProcessEnv): string {
  const dir = rootDir(env);
  assertOutsideGitWorkTree(dir);
  mkdirSync(dir, { recursive: true, mode: PRIVATE_DIR_MODE });
  return dir;
}

/** Refuse a root that any other local user could read. */
function assertPrivateRoot(dir: string): void {
  const stat = statSync(dir);
  if (!stat.isDirectory()) {
    throw new Error(`Vault root is not a directory: ${dir}`);
  }
  if ((stat.mode & GROUP_OTHER_BITS) !== 0) {
    throw new Error(
      `Vault directory permissions are too open (${modeString(stat.mode)}); expected 0700. ` +
        `Run \`chmod 700 ${dir}\` or \`secretman init\`.`,
    );
  }
}

function buildPaths(dir: string): VaultPaths {
  return {
    dir,
    vaultFile: join(dir, "vault.smc"),
    keyFile: join(dir, "key"),
    lockFile: join(dir, "vault.lock"),
  };
}

/**
 * Resolve and prepare the vault root. Creates the directory with mode 0700 if
 * it is missing, then refuses a directory that is group/other readable.
 */
export function defaultPaths(env: NodeJS.ProcessEnv): VaultPaths {
  const dir = createRoot(env);
  assertPrivateRoot(dir);
  return buildPaths(dir);
}

/**
 * `init`'s resolver: same as `defaultPaths`, except that a root which already
 * exists with group/other access is tightened to 0700 instead of refused.
 *
 * Provisioning the directory is `init`'s job, so refusing the mode of a
 * directory the user just made by hand (`mkdir -p` under a 002 umask yields
 * 0775) is an unhelpful dead end. The change is tightening only — the mode is
 * never widened — and a symlinked root is left alone, because `chmod` there
 * would hit whatever it points at.
 */
export function initPaths(env: NodeJS.ProcessEnv): VaultPaths {
  const dir = createRoot(env);
  const stat = lstatSync(dir);
  if (!stat.isSymbolicLink() && (stat.mode & GROUP_OTHER_BITS) !== 0) {
    chmodSync(dir, PRIVATE_DIR_MODE);
  }
  assertPrivateRoot(dir);
  return buildPaths(dir);
}

/**
 * Read the keyfile and enforce its permissions. Used by every open path,
 * including the read-only one, so a world-readable keyfile is refused rather
 * than silently used.
 */
export function readKeyfile(paths: VaultPaths): Buffer {
  let stat;
  try {
    stat = statSync(paths.keyFile);
  } catch {
    throw new Error(`Keyfile not found at ${paths.keyFile}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Keyfile is not a regular file at ${paths.keyFile}`);
  }
  if ((stat.mode & GROUP_OTHER_BITS) !== 0) {
    throw new Error("Keyfile permissions are too open (expected 0600)");
  }

  const bytes = readFileSync(paths.keyFile);
  if (bytes.length !== KEYFILE_BYTES) {
    throw new Error(`Keyfile has the wrong length (expected ${KEYFILE_BYTES} bytes)`);
  }
  return bytes;
}

/**
 * Create the keyfile on first use and return its bytes. The `wx` flag makes the
 * create exclusive, so two concurrent first runs cannot clobber each other.
 */
export function ensureKeyfile(paths: VaultPaths): Buffer {
  mkdirSync(paths.dir, { recursive: true, mode: PRIVATE_DIR_MODE });

  let created = false;
  try {
    const fd = openSync(paths.keyFile, "wx", PRIVATE_FILE_MODE);
    try {
      writeSync(fd, randomBytes(KEYFILE_BYTES));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    created = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }

  if (created) {
    // The mode passed to open(2) is masked by umask; pin it afterwards.
    chmodSync(paths.keyFile, PRIVATE_FILE_MODE);
  }

  return readKeyfile(paths);
}
