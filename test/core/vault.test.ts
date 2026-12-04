import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defaultPaths } from "../../src/core/config.js";
import { openVault, openVaultWriter } from "../../src/core/vault.js";
import { RealValue, type VaultPaths } from "../../src/core/types.js";

const VALUE = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
const VALUE2 = "ghp_abcdefghijklmnopqrstuvwxyz0123456780";

const dirs: string[] = [];

function tempPaths(): VaultPaths {
  const dir = mkdtempSync(join(tmpdir(), "secretman-vault-"));
  dirs.push(dir);
  return defaultPaths({ SECRETMAN_HOME: dir });
}

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function dataOffset(container: Buffer): number {
  const wrappedLen = container.readUInt16BE(36);
  const dataNonceOffset = 38 + wrappedLen;
  return dataNonceOffset + 12 + 4;
}

describe("round-trip", () => {
  it("adds, reopens and preserves the value", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const added = writer.add({
      name: "github",
      value: RealValue.of(VALUE),
      env: "GH_TOKEN",
    });

    const reader = openVault(paths);
    const snapshot = reader.snapshot();
    expect(snapshot.records.length).toBe(1);

    const record = snapshot.records[0]!;
    expect(record.name).toBe("GITHUB");
    expect(record.value.reveal()).toBe(VALUE);
    expect(record.usage.env).toBe("GH_TOKEN");
    expect(record.substitute.surrogate).toBe(added.substitute.surrogate);
    expect(reader.byName("github")!.value.equals(RealValue.of(VALUE))).toBe(true);
    expect(reader.hasValue(RealValue.of(VALUE))).toBe(true);
    expect(reader.hasValue(RealValue.of(VALUE2))).toBe(false);
  });

  it("stores no plaintext in the vault file", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "github", value: RealValue.of(VALUE) });
    expect(readFileSync(paths.vaultFile, "utf8")).not.toContain(VALUE);
    expect(statSync(paths.vaultFile).mode & 0o777).toBe(0o600);
  });

  it("writes the documented container header", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "github", value: RealValue.of(VALUE) });
    const container = readFileSync(paths.vaultFile);
    expect(container.subarray(0, 4).toString("ascii")).toBe("SMC1");
    expect(container.readUInt8(4)).toBe(1);
    expect(container.readUInt8(5)).toBe(0);
    expect(container.readUInt16BE(6)).toBe(0);
    expect(container.readUInt16BE(36)).toBe(48);
  });

  it("read-only open creates neither the vault nor the keyfile", () => {
    const paths = tempPaths();
    expect(() => openVault(paths)).toThrow(/Vault not found/);
    expect(existsSync(paths.vaultFile)).toBe(false);
    expect(existsSync(paths.keyFile)).toBe(false);
  });
});

describe("names in any case", () => {
  it("finds, rotates, renames and removes a secret by any case of its name", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    writer.add({ name: "aws-key", value: RealValue.of(VALUE) });
    expect(openVault(paths).byName("Aws-Key")?.name).toBe("AWS-KEY");
    writer.rotate("aws-KEY", RealValue.of(`${VALUE}-next`));
    writer.rename("AWS-key", "cloud_key");
    expect(openVault(paths).byName("CLOUD_KEY")?.value.equals(RealValue.of(`${VALUE}-next`))).toBe(true);
    writer.remove("Cloud_Key");
    expect(openVault(paths).byName("cloud_key")).toBeUndefined();
  });
});

describe("integrity", () => {
  it("refuses the wrong keyfile", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "one", value: RealValue.of(VALUE) });
    writeFileSync(paths.keyFile, randomBytes(32));
    expect(() => openVault(paths)).toThrow(/wrong keyfile or corrupt vault/);
  });

  it("refuses tampered ciphertext", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "one", value: RealValue.of(VALUE) });
    const container = readFileSync(paths.vaultFile);
    const offset = dataOffset(container);
    container[offset] = container[offset]! ^ 0xff;
    writeFileSync(paths.vaultFile, container);
    expect(() => openVault(paths)).toThrow(/wrong keyfile or corrupt vault/);
  });

  it("refuses a tampered header (fileSalt is bound as AAD)", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "one", value: RealValue.of(VALUE) });
    const container = readFileSync(paths.vaultFile);
    container[10] = container[10]! ^ 0xff;
    writeFileSync(paths.vaultFile, container);
    expect(() => openVault(paths)).toThrow(/wrong keyfile or corrupt vault/);
  });
});

describe("generation and cache", () => {
  it("increments on every write and a separate reader sees the change", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    expect(writer.generation()).toBe(0);

    writer.add({ name: "one", value: RealValue.of(VALUE) });
    expect(writer.generation()).toBe(1);

    const reader = openVault(paths);
    expect(reader.generation()).toBe(1);
    expect(reader.snapshot().records.length).toBe(1);

    writer.add({ name: "two", value: RealValue.of(VALUE2) });
    expect(writer.generation()).toBe(2);
    expect(reader.generation()).toBe(2);
    expect(reader.snapshot().records.length).toBe(2);
  });
});

describe("permissions", () => {
  it("refuses a vault file with group/other bits", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "one", value: RealValue.of(VALUE) });
    chmodSync(paths.vaultFile, 0o644);
    expect(() => openVault(paths)).toThrow(/permissions are too open/);
  });

  it("refuses a keyfile with group/other bits", () => {
    const paths = tempPaths();
    openVaultWriter(paths).add({ name: "one", value: RealValue.of(VALUE) });
    chmodSync(paths.keyFile, 0o644);
    expect(() => openVault(paths)).toThrow(/permissions are too open/);
  });
});

describe("writer rules", () => {
  it("refuses duplicate names and values", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    writer.add({ name: "one", value: RealValue.of(VALUE) });
    expect(() => writer.add({ name: "one", value: RealValue.of(VALUE2) })).toThrow(
      /already exists/,
    );
    expect(() => writer.add({ name: "two", value: RealValue.of(VALUE) })).toThrow(
      /already stored as "ONE"/,
    );
  });

  it("rotates the old value into retired and keeps masking it", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const first = RealValue.of(VALUE);
    const second = RealValue.of(VALUE2);
    writer.add({ name: "one", value: first });
    writer.rotate("one", second);

    const reader = openVault(paths);
    const record = reader.byName("one")!;
    expect(record.value.equals(second)).toBe(true);
    expect(record.retired.length).toBe(1);
    expect(record.retired[0]!.equals(first)).toBe(true);
    expect(reader.hasValue(first)).toBe(true);
    expect(reader.generation()).toBe(2);
  });

  it("removes into a tombstone unless purged", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const value = RealValue.of(VALUE);
    writer.add({ name: "one", value });
    writer.remove("one");

    const reader = openVault(paths);
    expect(reader.byName("one")).toBeUndefined();
    expect(reader.hasValue(value)).toBe(true);
    expect(reader.snapshot().records.some((record) => record.name.startsWith("@retired:"))).toBe(
      true,
    );

    // The name is reusable, but the value is still a needle.
    expect(() => writer.add({ name: "one", value: RealValue.of(VALUE2) })).not.toThrow();
    expect(() => writer.add({ name: "three", value })).toThrow(/already stored as "@retired:/);
  });

  it("purge drops the value entirely", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const value = RealValue.of(VALUE);
    writer.add({ name: "one", value });
    writer.remove("one", { purge: true });

    const reader = openVault(paths);
    expect(reader.hasValue(value)).toBe(false);
    expect(reader.snapshot().records.length).toBe(0);
  });

  it("rename keeps the id and surrogate", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const added = writer.add({ name: "one", value: RealValue.of(VALUE) });
    writer.rename("one", "renamed");

    const reader = openVault(paths);
    expect(reader.byName("one")).toBeUndefined();
    const record = reader.byName("renamed")!;
    expect(record.id).toBe(added.id);
    expect(record.substitute.surrogate).toBe(added.substitute.surrogate);
    expect(record.value.equals(added.value)).toBe(true);
  });
});

describe("locking", () => {
  it("two writers in sequence both succeed", () => {
    const paths = tempPaths();
    const first = openVaultWriter(paths);
    const second = openVaultWriter(paths);
    first.add({ name: "one", value: RealValue.of(VALUE) });
    second.add({ name: "two", value: RealValue.of(VALUE2) });

    const names = openVault(paths)
      .snapshot()
      .records.map((record) => record.name)
      .sort();
    expect(names).toEqual(["ONE", "TWO"]);
  });

  it("breaks a stale lock whose pid is gone", () => {
    const paths = tempPaths();
    const writer = openVaultWriter(paths);
    const exited = spawnSync(process.execPath, ["-e", ""]);
    const deadPid = exited.pid;
    expect(typeof deadPid).toBe("number");
    writeFileSync(
      paths.lockFile,
      `${deadPid} ${Date.now() - 60_000}\n`,
      { mode: 0o600 },
    );

    expect(() => writer.add({ name: "one", value: RealValue.of(VALUE) })).not.toThrow();
    expect(openVault(paths).byName("one")).toBeDefined();
  });
});
