import { afterEach, describe, expect, it } from "vitest";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defaultPaths, ensureKeyfile, initPaths, readKeyfile } from "../../src/core/config.js";

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "secretman-config-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("initPaths", () => {
  it("tightens a pre-existing group-readable root instead of refusing it", () => {
    // `mkdir -p` under a 002 umask is the case that used to dead-end: init
    // provisioned nothing and refused the mode of the directory it was given.
    const dir = tempDir();
    chmodSync(dir, 0o775);
    const paths = initPaths({ SECRETMAN_HOME: dir });
    expect(paths.dir).toBe(dir);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
  });

  it("creates a missing root at 0700", () => {
    const root = join(tempDir(), "nested", "home");
    const paths = initPaths({ SECRETMAN_HOME: root });
    expect(paths.dir).toBe(root);
    expect(statSync(root).mode & 0o777).toBe(0o700);
  });

  it("leaves a symlinked root alone rather than chmod-ing through it", () => {
    const target = tempDir();
    chmodSync(target, 0o775);
    const link = join(tempDir(), "vault");
    symlinkSync(target, link);
    // chmod would follow the link and tighten a directory this command does
    // not own, so the mode is still refused.
    expect(() => initPaths({ SECRETMAN_HOME: link })).toThrow(/permissions are too open/);
    expect(statSync(target).mode & 0o777).toBe(0o775);
  });

  it("still refuses a root inside a git work tree", () => {
    const repo = tempDir();
    mkdirSync(join(repo, ".git"));
    expect(() => initPaths({ SECRETMAN_HOME: join(repo, "vault") })).toThrow(/git work tree/);
  });
});

describe("defaultPaths", () => {
  it("uses SECRETMAN_HOME as the root itself", () => {
    const root = join(tempDir(), "home");
    const paths = defaultPaths({ SECRETMAN_HOME: root });
    expect(paths.dir).toBe(root);
    expect(paths.vaultFile).toBe(join(root, "vault.smc"));
    expect(paths.keyFile).toBe(join(root, "key"));
    expect(paths.lockFile).toBe(join(root, "vault.lock"));
    expect(statSync(root).mode & 0o777).toBe(0o700);
  });

  it("falls back to XDG_DATA_HOME/secretman", () => {
    const xdg = tempDir();
    const paths = defaultPaths({ XDG_DATA_HOME: xdg });
    expect(paths.dir).toBe(join(xdg, "secretman"));
  });

  it("falls back to $HOME/.local/share/secretman", () => {
    const home = tempDir();
    const paths = defaultPaths({ HOME: home });
    expect(paths.dir).toBe(join(home, ".local", "share", "secretman"));
  });

  it("refuses a directory with group/other bits", () => {
    const dir = tempDir();
    chmodSync(dir, 0o755);
    expect(() => defaultPaths({ SECRETMAN_HOME: dir })).toThrow(/permissions are too open/);
  });

  it("names the path and the fix when the mode is too open", () => {
    const dir = tempDir();
    chmodSync(dir, 0o755);
    expect(() => defaultPaths({ SECRETMAN_HOME: dir })).toThrow(
      new RegExp(`chmod 700 ${dir}`),
    );
  });

  it("refuses a root inside a git work tree", () => {
    const repo = tempDir();
    mkdirSync(join(repo, ".git"));
    expect(() => defaultPaths({ SECRETMAN_HOME: join(repo, "vault") })).toThrow(/git work tree/);
  });
});

describe("ensureKeyfile", () => {
  it("creates a 32-byte keyfile with mode 0600 and reuses it", () => {
    const paths = defaultPaths({ SECRETMAN_HOME: tempDir() });
    const bytes = ensureKeyfile(paths);
    expect(bytes.length).toBe(32);
    expect(statSync(paths.keyFile).mode & 0o777).toBe(0o600);
    expect(ensureKeyfile(paths).equals(bytes)).toBe(true);
  });

  it("refuses a keyfile with group/other bits", () => {
    const paths = defaultPaths({ SECRETMAN_HOME: tempDir() });
    ensureKeyfile(paths);
    chmodSync(paths.keyFile, 0o644);
    expect(() => ensureKeyfile(paths)).toThrow(/permissions are too open/);
    expect(() => readKeyfile(paths)).toThrow(/permissions are too open/);
  });

  it("refuses a keyfile of the wrong length", () => {
    const paths = defaultPaths({ SECRETMAN_HOME: tempDir() });
    ensureKeyfile(paths);
    writeFileSync(paths.keyFile, Buffer.alloc(16));
    expect(() => readKeyfile(paths)).toThrow(/wrong length/);
  });
});
