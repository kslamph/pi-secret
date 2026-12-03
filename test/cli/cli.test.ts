import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../../src/cli/main.js";
import { defaultPaths } from "../../src/core/config.js";
import type { CliIO } from "../../src/core/types.js";
import { openVault } from "../../src/core/vault.js";

const STRONG = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

interface Harness {
  readonly io: CliIO;
  out(): string;
  err(): string;
  input(value: string): void;
  clear(): void;
}

function harness(env: NodeJS.ProcessEnv): Harness {
  let stdout = "";
  let stderr = "";
  let stdin = "";
  const io: CliIO = {
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    stdin: async () => stdin,
    env,
    cwd: process.cwd(),
    isTTY: false,
  };
  return {
    io,
    out: () => stdout,
    err: () => stderr,
    input: (value) => {
      stdin = value;
    },
    clear: () => {
      stdout = "";
      stderr = "";
    },
  };
}

const dirs: string[] = [];

function tempHome(): string {
  const root = mkdtempSync(join(tmpdir(), "secretman-cli-"));
  dirs.push(root);
  return join(root, "home");
}

function homeHarness(): Harness {
  return harness({ ...process.env, SECRETMAN_HOME: tempHome() });
}

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

/** No 8-character window of the value may appear in the text. */
function assertNoValue(text: string, value: string): void {
  expect(text).not.toContain(value);
  for (let i = 0; i + 8 <= value.length; i += 1) {
    expect(text).not.toContain(value.slice(i, i + 8));
  }
}

async function provision(
  h: Harness,
  name: string,
  value: string,
  extra: readonly string[] = [],
): Promise<string> {
  h.input(value);
  expect(await runCli(["add", name, ...extra], h.io)).toBe(0);
  const vault = openVault(defaultPaths(h.io.env));
  return vault.byName(name)!.substitute.surrogate;
}

describe("init", () => {
  it("creates a 0700 directory, a 0600 keyfile and an empty vault", async () => {
    const home = tempHome();
    const h = harness({ ...process.env, SECRETMAN_HOME: home });

    expect(await runCli(["init"], h.io)).toBe(0);
    expect(h.out()).toContain(join(home, "vault.smc"));
    expect(existsSync(join(home, "vault.smc"))).toBe(true);
    expect(statSync(home).mode & 0o777).toBe(0o700);
    expect(statSync(join(home, "key")).mode & 0o777).toBe(0o600);
    expect(statSync(join(home, "vault.smc")).mode & 0o777).toBe(0o600);

    h.clear();
    expect(await runCli(["list", "--json"], h.io)).toBe(0);
    expect(JSON.parse(h.out())).toEqual([]);
  });

  it("repairs a root the user already made, instead of refusing its mode", async () => {
    const home = tempHome();
    mkdirSync(home, { recursive: true });
    chmodSync(home, 0o775);
    const h = harness({ ...process.env, SECRETMAN_HOME: home });

    expect(await runCli(["init"], h.io)).toBe(0);
    expect(statSync(home).mode & 0o777).toBe(0o700);
    expect(statSync(join(home, "key")).mode & 0o777).toBe(0o600);

    // Every other command still refuses a root that is too open: init is the
    // only one allowed to change the mode.
    chmodSync(home, 0o775);
    h.clear();
    expect(await runCli(["list"], h.io)).toBe(1);
    expect(h.err()).toMatch(/chmod 700 /);
  });

  it("refuses a second init, and --force is not a flag", async () => {
    const h = homeHarness();
    expect(await runCli(["init"], h.io)).toBe(0);

    h.clear();
    expect(await runCli(["init"], h.io)).toBe(1);
    expect(h.err()).toContain("Vault already exists");

    h.clear();
    expect(await runCli(["init", "--force"], h.io)).toBe(2);
    expect(h.err()).toContain("Unknown option --force");
  });
});

describe("add", () => {
  it("reads stdin, prints no value, and marks an 8-character value weak", async () => {
    const h = homeHarness();
    expect(await runCli(["init"], h.io)).toBe(0);
    h.clear();

    h.input(STRONG + "\n");
    expect(await runCli(["add", "github", "--env", "GH_TOKEN"], h.io)).toBe(0);
    expect(h.out()).toContain("name: github");
    expect(h.out()).toMatch(/surrogate: sec_[0-9a-hjkmnp-tv-z]{26}/);
    expect(h.out()).toContain("weak: no");
    expect(h.out()).toContain(`length: ${STRONG.length}`);
    assertNoValue(h.out(), STRONG);
    assertNoValue(h.err(), STRONG);

    h.clear();
    h.input("abcd1234");
    expect(await runCli(["add", "shorty"], h.io)).toBe(0);
    expect(h.out()).toContain("weak: yes");
    expect(h.out()).toContain("length: 8");
    assertNoValue(h.out(), "abcd1234");
  });

  it("rejects --value as an unknown option and never repeats the argument", async () => {
    const h = homeHarness();
    expect(await runCli(["init"], h.io)).toBe(0);
    h.clear();

    expect(await runCli(["add", "github", "--value", "s3cr3t-sentinel"], h.io)).toBe(2);
    expect(h.err()).toContain("Unknown option --value");
    expect(h.err()).not.toContain("s3cr3t-sentinel");
    expect(h.out()).toBe("");
  });

  it("refuses shape mode instead of quietly producing a synthetic surrogate", async () => {
    const h = homeHarness();
    expect(await runCli(["init"], h.io)).toBe(0);
    h.clear();

    h.input("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    expect(await runCli(["add", "shaped", "--mode", "shape"], h.io)).toBe(2);
    expect(h.err()).toContain("not available in this build");
    assertNoValue(h.err(), "ghp_abcdefghijklmnopqrstuvwxyz0123456789");

    // Nothing was written, and the value did not leak through the refusal.
    h.clear();
    expect(await runCli(["list", "--json"], h.io)).toBe(0);
    expect(JSON.parse(h.out())).toEqual([]);
  });

  it("still refuses an unknown --mode value", async () => {
    const h = homeHarness();
    expect(await runCli(["init"], h.io)).toBe(0);
    h.clear();
    h.input("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    expect(await runCli(["add", "x", "--mode", "nonsense"], h.io)).toBe(2);
    expect(h.err()).toContain("Unknown --mode value");
  });
});

describe("list", () => {
  it("prints a human table with no value substring", async () => {
    const h = homeHarness();
    await provision(h, "github", STRONG, ["--env", "GH_TOKEN"]);
    h.clear();

    expect(await runCli(["list"], h.io)).toBe(0);
    expect(h.out()).toContain("github");
    expect(h.out()).toContain("GH_TOKEN");
    expect(h.out()).toContain("SURROGATE");
    assertNoValue(h.out(), STRONG);
  });

  it("--json exposes only the agent-facing fields and no value substring", async () => {
    const h = homeHarness();
    await provision(h, "github", STRONG, ["--env", "GH_TOKEN"]);
    h.clear();

    expect(await runCli(["list", "--json"], h.io)).toBe(0);
    const rows = JSON.parse(h.out()) as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      name: "github",
      weak: false,
      env: "GH_TOKEN",
      retired_count: 0,
    });
    expect(rows[0]!.surrogate).toMatch(/^sec_[0-9a-hjkmnp-tv-z]{26}$/);
    expect(typeof rows[0]!.created_at).toBe("string");
    assertNoValue(h.out(), STRONG);
  });
});

describe("get", () => {
  it("always refuses with exit 1 and never prints the value", async () => {
    const h = homeHarness();
    await provision(h, "github", STRONG);
    h.clear();

    expect(await runCli(["get", "github"], h.io)).toBe(1);
    expect(h.err()).toContain("values are never printed");
    expect(h.err()).toContain("secretman run");
    expect(h.out()).toBe("");
    assertNoValue(h.err(), STRONG);
  });
});

describe("help and top-level dispatch", () => {
  it("help lists the commands and the one rule", async () => {
    const h = harness({ ...process.env });
    expect(await runCli(["help"], h.io)).toBe(0);
    expect(h.out()).toContain("secretman run");
    expect(h.out()).toContain("values are never printed");
  });

  it("an unknown command exits 2 without echoing it", async () => {
    const h = harness({ ...process.env });
    expect(await runCli(["frobnicate"], h.io)).toBe(2);
    expect(h.err()).toContain("Unknown command");
    expect(h.err()).not.toContain("frobnicate");
  });

  it("--version prints the package version", async () => {
    const h = harness({ ...process.env });
    expect(await runCli(["--version"], h.io)).toBe(0);
    expect(h.out()).toMatch(/^\d+\.\d+\.\d+\n$/);
  });
});

describe("error handling", () => {
  it("a corrupted vault yields a fixed message and no value fragment", async () => {
    const h = homeHarness();
    await provision(h, "github", STRONG);
    const vaultPath = join(h.io.env.SECRETMAN_HOME!, "vault.smc");
    const bytes = readFileSync(vaultPath);
    writeFileSync(vaultPath, bytes.subarray(0, bytes.length - 1));
    h.clear();

    expect(await runCli(["list"], h.io)).toBe(1);
    expect(h.err()).toMatch(/Cannot open vault|Corrupt vault/);
    assertNoValue(h.err(), STRONG);
  });

  it("an unexpected error prints a fixed message, never the exception text", async () => {
    const h = homeHarness();
    await provision(h, "github", STRONG);
    h.clear();

    const throwing: CliIO = {
      ...h.io,
      stdout: () => {
        throw new Error(`Unexpected token '"' while parsing "${STRONG}"`);
      },
    };
    expect(await runCli(["list"], throwing)).toBe(1);
    expect(h.err()).toBe("secretman: unexpected error\n");
    assertNoValue(h.err(), STRONG);
  });
});
