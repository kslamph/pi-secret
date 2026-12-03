import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createStreamScrubber } from "../../src/cli/cmd/run.js";
import { runCli } from "../../src/cli/main.js";
import { defaultPaths } from "../../src/core/config.js";
import { generateSurrogate } from "../../src/core/surrogates.js";
import {
  RealValue,
  type CliIO,
  type SecretRecord,
  type VaultSnapshot,
} from "../../src/core/types.js";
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

function homeHarness(extra: NodeJS.ProcessEnv = {}): Harness {
  const root = mkdtempSync(join(tmpdir(), "secretman-run-"));
  dirs.push(root);
  return harness({ ...process.env, ...extra, SECRETMAN_HOME: join(root, "home") });
}

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function assertNoValue(text: string, value: string): void {
  expect(text).not.toContain(value);
  for (let i = 0; i + 8 <= value.length; i += 1) {
    expect(text).not.toContain(value.slice(i, i + 8));
  }
}

async function addSecret(h: Harness, name: string, value: string): Promise<string> {
  h.input(value);
  expect(await runCli(["add", name], h.io)).toBe(0);
  const vault = openVault(defaultPaths(h.io.env));
  return vault.byName(name)!.substitute.surrogate;
}

describe("run", () => {
  it("delivers a value through the environment and scrubs the child's stdout", async () => {
    const h = homeHarness();
    const surrogate = await addSecret(h, "foo", STRONG);
    h.clear();

    expect(
      await runCli(["run", "--env", "foo=bar", "--", "sh", "-c", 'printf %s "$bar"'], h.io),
    ).toBe(0);
    expect(h.out()).toBe(surrogate);
    assertNoValue(h.out(), STRONG);
  });

  it("propagates the child's exit code", async () => {
    const h = homeHarness();
    await addSecret(h, "foo", STRONG);
    h.clear();

    expect(await runCli(["run", "--", "sh", "-c", "exit 7"], h.io)).toBe(7);
  });

  it("uses the record's env name, then the uppercased name", async () => {
    const h = homeHarness();
    h.input(STRONG);
    expect(await runCli(["add", "foo", "--env", "FOO_TOKEN"], h.io)).toBe(0);
    h.clear();

    // record.usage.env wins over the uppercased name.
    expect(
      await runCli(["run", "--env", "foo", "--", "sh", "-c", 'printf %s "$FOO_TOKEN"'], h.io),
    ).toBe(0);
    expect(h.out()).toMatch(/^sec_[0-9a-hjkmnp-tv-z]{26}$/);

    h.clear();
    h.input("ghp_abcdefghijklmnopqrstuvwxyz0123456780");
    expect(await runCli(["add", "plain"], h.io)).toBe(0);
    h.clear();
    expect(
      await runCli(["run", "--env", "plain", "--", "sh", "-c", 'printf %s "$PLAIN"'], h.io),
    ).toBe(0);
    expect(h.out()).toMatch(/^sec_[0-9a-hjkmnp-tv-z]{26}$/);
  });

  it("does not inherit the parent environment unless --inherit-env is given", async () => {
    const h = homeHarness({ PARENT_ONLY: "parent-value" });
    await addSecret(h, "foo", STRONG);
    h.clear();

    expect(
      await runCli(["run", "--", "sh", "-c", 'printf %s "${PARENT_ONLY-unset}"'], h.io),
    ).toBe(0);
    expect(h.out()).toBe("unset");

    h.clear();
    expect(
      await runCli(
        ["run", "--inherit-env", "--", "sh", "-c", 'printf %s "${PARENT_ONLY-unset}"'],
        h.io,
      ),
    ).toBe(0);
    expect(h.out()).toBe("parent-value");

    h.clear();
    expect(await runCli(["run", "--", "sh", "-c", 'printf %s "${PATH-unset}"'], h.io)).toBe(0);
    expect(h.out()).not.toBe("unset");
  });

  it("refuses a dangling surrogate in argv before spawning", async () => {
    const h = homeHarness();
    await addSecret(h, "foo", STRONG);
    h.clear();

    const dangling = `sec_${"0".repeat(26)}`;
    expect(await runCli(["run", "--", "sh", "-c", `printf %s ${dangling}`], h.io)).toBe(1);
    expect(h.err()).toContain("Unknown surrogate");
    expect(h.out()).toBe("");
  });

  it("passes a known surrogate through argv without substituting the value", async () => {
    const h = homeHarness();
    const surrogate = await addSecret(h, "foo", STRONG);
    h.clear();

    expect(
      await runCli(["run", "--", "sh", "-c", 'printf %s "$1"', "sh", surrogate], h.io),
    ).toBe(0);
    expect(h.out()).toBe(surrogate);
    assertNoValue(h.out(), STRONG);
  });

  it("refuses an unknown secret name before spawning", async () => {
    const h = homeHarness();
    await addSecret(h, "foo", STRONG);
    h.clear();

    expect(await runCli(["run", "--env", "missing=bar", "--", "sh", "-c", "true"], h.io)).toBe(1);
    expect(h.err()).toContain('No secret named "missing"');
    expect(h.out()).toBe("");
  });
});

function record(name: string, value: string, surrogate: string): SecretRecord {
  return {
    id: `id-${name}`,
    name,
    kind: "opaque",
    value: RealValue.of(value),
    retired: [],
    substitute: { mode: "synthetic", surrogate, weak: false },
    usage: {},
    scope: { paths: [] },
    created_at: "2026-11-26T00:00:00.000Z",
  };
}

describe("streaming scrubber", () => {
  it("never leaks a value split across any chunk boundary", () => {
    const surrogate = generateSurrogate();
    const snapshot: VaultSnapshot = {
      generation: 1,
      records: [record("github", STRONG, surrogate)],
      keyMaterial: [],
    };

    const prefix = "x".repeat(400);
    const suffix = "y".repeat(400);
    const input = prefix + STRONG + suffix;
    const expected = prefix + surrogate + suffix;

    for (let offset = 0; offset <= STRONG.length; offset += 1) {
      const split = prefix.length + offset;
      let out = "";
      const scrubber = createStreamScrubber(snapshot, (text) => {
        out += text;
      });
      scrubber.push(input.slice(0, split));
      scrubber.push(input.slice(split));
      scrubber.flush();
      expect(out).toBe(expected);
      assertNoValue(out, STRONG);
    }

    for (const size of [1, 2, 3, 5, 7, 13, 64]) {
      let out = "";
      const scrubber = createStreamScrubber(snapshot, (text) => {
        out += text;
      });
      for (let i = 0; i < input.length; i += size) {
        scrubber.push(input.slice(i, i + size));
      }
      scrubber.flush();
      expect(out).toBe(expected);
    }
  });

  it("masks a base64 encoding split across any chunk boundary", () => {
    const surrogate = generateSurrogate();
    const snapshot: VaultSnapshot = {
      generation: 1,
      records: [record("github", STRONG, surrogate)],
      keyMaterial: [],
    };

    const encoded = Buffer.from(STRONG, "utf8").toString("base64");
    const replacement = Buffer.from(surrogate, "utf8").toString("base64");
    const input = "a".repeat(200) + encoded + "b".repeat(200);
    const expected = "a".repeat(200) + replacement + "b".repeat(200);

    for (let offset = 0; offset <= encoded.length; offset += 1) {
      const split = 200 + offset;
      let out = "";
      const scrubber = createStreamScrubber(snapshot, (text) => {
        out += text;
      });
      scrubber.push(input.slice(0, split));
      scrubber.push(input.slice(split));
      scrubber.flush();
      expect(out).toBe(expected);
    }
  });
});
