/**
 * `/sec` tests. Real vault, real `secretman` child process (the shim), scripted UI.
 *
 * The property under test is two-sided: what reached the vault, and that the
 * value appears in nothing the user is shown.
 */

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { defaultPaths } from "../../src/core/config.js";
import { createTransform } from "../../src/core/engine/transform.js";
import type { HookDeps, Vault, VaultPaths } from "../../src/core/types.js";
import { RealValue } from "../../src/core/types.js";
import { openVault, openVaultIfPresent, openVaultWriter } from "../../src/core/vault.js";
import { completions, handleSec, parseSave, registerSecCommand } from "../../src/extension/commands.js";
import { applyInput, emptyMaskState, type MaskState } from "../../src/extension/masked-input.js";

const VALUE = "Zq7mK2pR9vX4nT8wL3sB6yH1dF5gJ0cA2eU7iO";
const ENV_VALUE = "Hk4Lm9Np2Qr7St1Vw6Xy3Za8Bc5De0Fg-envval";

let dir: string;
let paths: VaultPaths;
let deps: HookDeps;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretman-cmd-"));
  paths = defaultPaths({ ...process.env, SECRETMAN_HOME: dir });
  deps = {
    paths,
    // As in index.ts: no vault yet is an empty set, not an error.
    vault: () =>
      openVaultIfPresent(paths) ??
      ({ paths, snapshot: () => ({ generation: 0, records: [], keyMaterial: [] }) } as unknown as Vault),
    transform: () => createTransform(openVault(paths).snapshot()),
  };
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
  delete process.env.SECMAN_TEST_TOKEN;
});

interface Script {
  inputs?: (string | undefined)[];
  selects?: (string | undefined)[];
  /** Keystrokes fed to the masked dialog, in order. */
  keys?: string[];
  hasUI?: boolean;
}

interface Seen {
  notes: string[];
  pasted: string[];
  prompts: string[];
}

function ctxFor(script: Script): { ctx: ExtensionCommandContext; seen: Seen } {
  const seen: Seen = { notes: [], pasted: [], prompts: [] };
  const inputs = [...(script.inputs ?? [])];
  const selects = [...(script.selects ?? [])];
  const hasUI = script.hasUI ?? true;
  const ui = {
    notify: (message: string) => seen.notes.push(message),
    input: async (title: string) => {
      seen.prompts.push(title);
      return inputs.shift();
    },
    select: async (title: string, options: string[]) => {
      seen.prompts.push(`${title} :: ${options.join(" | ")}`);
      return selects.shift();
    },
    pasteToEditor: (text: string) => seen.pasted.push(text),
    custom: async (factory: (...args: unknown[]) => { handleInput(data: string): void }) =>
      await new Promise((resolve) => {
        const component = factory({}, { fg: (_c: string, t: string) => t }, {}, resolve);
        for (const key of script.keys ?? []) component.handleInput(key);
      }),
  };
  const ctx = { hasUI, mode: hasUI ? "tui" : "print", ui } as unknown as ExtensionCommandContext;
  return { ctx, seen };
}

function records() {
  return openVault(paths).snapshot().records;
}

function shown(seen: Seen): string {
  return [...seen.notes, ...seen.pasted, ...seen.prompts].join("\n");
}

describe("parseSave", () => {
  it("refuses a value on the command line", () => {
    const parsed = parseSave(["aws-key", VALUE]);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) {
      expect(parsed.error).toMatch(/does not accept a value/);
      expect(parsed.error).not.toContain(VALUE);
    }
  });

  it("refuses an unknown option without echoing it", () => {
    const parsed = parseSave(["aws-key", `--value=${VALUE}`]);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.error).not.toContain(VALUE);
  });

  it("reads both --from-env forms", () => {
    expect(parseSave(["k", "--from-env", "SRC"])).toEqual({ ok: true, name: "K", fromEnv: "SRC" });
    expect(parseSave(["k", "--from-env=SRC"])).toEqual({ ok: true, name: "K", fromEnv: "SRC" });
  });

  it("has no --env: --from-env is the only option", () => {
    expect(parseSave(["k", "--env", "RUN_AS"]).ok).toBe(false);
    expect(parseSave(["k", "--from-env", "SRC", "--env=RUN_AS"]).ok).toBe(false);
  });

  it("rejects a bad name and a missing flag value", () => {
    expect(parseSave(["1bad"]).ok).toBe(false);
    expect(parseSave(["-flag"]).ok).toBe(false);
    expect(parseSave(["dot.name"]).ok).toBe(false);
    expect(parseSave(["k", "--from-env"]).ok).toBe(false);
    expect(parseSave(["k", "--from-env", "not a var"]).ok).toBe(false);
  });
});

describe("/sec save", () => {
  it("refuses an inline value and saves nothing", async () => {
    const { ctx, seen } = ctxFor({});
    await handleSec(`save aws-key ${VALUE}`, ctx, deps);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(seen.notes.join("\n")).toMatch(/nothing was saved/);
    expect(shown(seen)).not.toContain(VALUE);
  });

  it("imports from pi's environment, creating the vault on first use", async () => {
    process.env.SECMAN_TEST_TOKEN = ENV_VALUE;
    const { ctx, seen } = ctxFor({ hasUI: false });
    await handleSec("save api-token --from-env SECMAN_TEST_TOKEN", ctx, deps);

    const [record] = records();
    expect(record?.name).toBe("API-TOKEN");
    expect(record?.value.reveal()).toBe(ENV_VALUE);
    // The source variable is the natural `run` name.
    expect(record?.usage.env).toBe("SECMAN_TEST_TOKEN");
    expect(seen.notes.join("\n")).toContain(record!.substitute.surrogate);
    expect(seen.notes.join("\n")).toMatch(/Created the vault/);
    expect(shown(seen)).not.toContain(ENV_VALUE);
  });

  it("reports a missing env var without saving", async () => {
    const { ctx, seen } = ctxFor({});
    await handleSec("save api-token --from-env SECMAN_TEST_TOKEN", ctx, deps);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(seen.notes.join("\n")).toMatch(/not set/);
  });

  it("takes the value from the masked dialog and stores no env name", async () => {
    const { ctx, seen } = ctxFor({ keys: [`\x1b[200~${VALUE}\x1b[201~`, "\r"] });
    await handleSec("save aws-key", ctx, deps);
    const [record] = records();
    expect(record?.value.reveal()).toBe(VALUE);
    expect(record?.usage.env).toBeUndefined();
    expect(shown(seen)).not.toContain(VALUE);
  });

  it("Esc in the dialog saves nothing", async () => {
    const { ctx, seen } = ctxFor({ keys: ["abc", "\x1b"] });
    await handleSec("save aws-key", ctx, deps);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(seen.notes.join("\n")).toMatch(/cancelled/);
  });

  it("refuses the dialog without the TUI", async () => {
    const { ctx, seen } = ctxFor({ hasUI: false });
    await handleSec("save aws-key", ctx, deps);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(seen.notes.join("\n")).toMatch(/needs the interactive TUI/);
  });

  it("surfaces the CLI's refusal of a duplicate value, without the value", async () => {
    const writer = openVaultWriter(paths);
    writer.createEmpty();
    writer.add({ name: "first", value: RealValue.of(VALUE) });
    const { ctx, seen } = ctxFor({ keys: [VALUE, "\r"] });
    await handleSec("save second", ctx, deps);
    expect(records().map((r) => r.name)).toEqual(["FIRST"]);
    expect(seen.notes.join("\n")).toMatch(/not saved: .*already stored as "FIRST"/);
    expect(shown(seen)).not.toContain(VALUE);
  });
});

describe("/sec list and wizard", () => {
  it("lists names and surrogates, never values", async () => {
    const writer = openVaultWriter(paths);
    writer.createEmpty();
    const record = writer.add({ name: "gh-pat", value: RealValue.of(VALUE), env: "GH_TOKEN" });
    const { ctx, seen } = ctxFor({});
    await handleSec("list", ctx, deps);
    expect(seen.notes[0]).toContain("GH-PAT");
    expect(seen.notes[0]).toContain(record.substitute.surrogate);
    expect(seen.notes[0]).not.toContain(VALUE);
  });

  it("wizard: save by typing, then insert the surrogate", async () => {
    const { ctx, seen } = ctxFor({
      selects: ["Save a new secret", "Type or paste it (masked)", "Insert the surrogate into the prompt"],
      inputs: ["Bad Name", "aws-key"],
      keys: [VALUE, "\r"],
    });
    await handleSec("", ctx, deps);
    const [record] = records();
    expect(record?.value.reveal()).toBe(VALUE);
    expect(record?.usage.env).toBeUndefined();
    expect(seen.pasted).toEqual([record!.substitute.surrogate]);
    expect(seen.notes.join("\n")).toMatch(/Invalid name/);
    expect(shown(seen)).not.toContain(VALUE);
  });

  it("wizard: import offers env NAMES and never their values", async () => {
    process.env.SECMAN_TEST_TOKEN = ENV_VALUE;
    const { ctx, seen } = ctxFor({
      selects: ["Save a new secret", "Import from an environment variable", "SECMAN_TEST_TOKEN", "Done"],
      inputs: ["imported"],
    });
    await handleSec("", ctx, deps);
    expect(records()[0]?.value.reveal()).toBe(ENV_VALUE);
    expect(records()[0]?.usage.env).toBe("SECMAN_TEST_TOKEN");
    expect(seen.prompts.join("\n")).toContain("SECMAN_TEST_TOKEN");
    expect(shown(seen)).not.toContain(ENV_VALUE);
  });

  it("wizard: Esc at the menu does nothing", async () => {
    const { ctx, seen } = ctxFor({ selects: [undefined] });
    await handleSec("", ctx, deps);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(seen.notes).toEqual([]);
  });

  it("registers /sec", () => {
    const names: string[] = [];
    registerSecCommand({ registerCommand: (name: string) => names.push(name) } as unknown as ExtensionAPI, deps);
    expect(names).toEqual(["sec"]);
  });
});

describe("completions", () => {
  it("completes subcommands and flags, and env names only", () => {
    expect(completions("sa")?.map((i) => i.value)).toEqual(["save"]);
    expect(completions("save k --fr")?.map((i) => i.label)).toEqual(["--from-env"]);
    expect(completions("save k --")?.map((i) => i.label)).toEqual(["--from-env"]);
    process.env.SECMAN_TEST_TOKEN = ENV_VALUE;
    const items = completions("save k --from-env SECMAN_TEST") ?? [];
    expect(items.map((i) => i.label)).toContain("SECMAN_TEST_TOKEN");
    expect(JSON.stringify(items)).not.toContain(ENV_VALUE);
  });
});

describe("applyInput", () => {
  const feed = (...keys: string[]): MaskState => keys.reduce(applyInput, emptyMaskState());

  it("types, deletes, submits", () => {
    expect(feed("ab", "c", "\x7f", "\r")).toEqual({ buf: "ab", status: "submit" });
  });

  it("cancels on ESC and kitty-encoded ESC / Ctrl+C", () => {
    expect(feed("ab", "\x1b").status).toBe("cancel");
    expect(feed("ab", "\x1b[27u").status).toBe("cancel");
    expect(feed("ab", "\x1b[99;5u")).toEqual({ buf: "", status: "cancel" });
  });

  it("ignores arrows instead of typing their bytes", () => {
    expect(feed("ab", "\x1b[D", "\x1b[1;1:1A").buf).toBe("ab");
  });

  it("strips paste framing and submits on a trailing newline", () => {
    expect(feed(`\x1b[200~${VALUE}\n\x1b[201~`)).toEqual({ buf: VALUE, status: "submit" });
  });
});
