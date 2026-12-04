/**
 * The vault container and the only writer in the program.
 *
 * Container (all integers big-endian):
 *
 *   "SMC1" | version u8=1 | kdf u8=0 | reserved u16=0 | fileSalt[16]
 *   dekNonce[12] | wrappedDekLen u16 | wrappedDek (GCM ciphertext+tag)
 *   dataNonce[12] | dataLen u32 | data (GCM ciphertext+tag)
 *
 * KEK = HKDF-SHA256(keyfile, salt=fileSalt, info="secretman-kek-v1", 32).
 * The DEK is random per write; wrapping it every time is simpler than keeping a
 * stable DEK and costs one extra GCM operation.
 *
 * Reads are cached on the vault and keyfile stat, because the extension calls
 * `openVault` on every tool call. Writes always re-read under the lock.
 */

import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import type { Stats } from "node:fs";
import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { ensureKeyfile, readKeyfile } from "./config.js";
import {
  applyRotation,
  assertUsableValue,
  assertValueUnused,
  deserializeRecord,
  makeRecord,
  normalizeName,
  sameName,
  serializeRecord,
  validateName,
} from "./record.js";
import { generateSurrogate } from "./surrogates.js";
import {
  RealValue,
  type AddSecretInput,
  type SecretRecord,
  type Vault,
  type VaultPaths,
  type VaultSnapshot,
  type VaultWriter,
} from "./types.js";

const MAGIC = Buffer.from("SMC1", "ascii");
const VERSION = 1;
const KDF_KEYFILE = 0;
const SALT_LEN = 16;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const DEK_LEN = 32;
const HEADER_LEN = 4 + 1 + 1 + 2 + SALT_LEN; // 24
const WRAPPED_LEN_OFFSET = HEADER_LEN + NONCE_LEN; // 36
const WRAPPED_OFFSET = WRAPPED_LEN_OFFSET + 2; // 38
const WRAPPED_DEK_LEN = DEK_LEN + TAG_LEN; // 48
const WRAP_AAD_LEN = WRAPPED_OFFSET; // bytes [0, 38)
const KEK_INFO = "secretman-kek-v1";

const LOCK_TIMEOUT_MS = 5_000;
const LOCK_STALE_MS = 30_000;
const LOCK_RETRY_MS = 50;

const MSG_NOT_VAULT = "Not a secretman vault (bad magic)";
const MSG_UNSUPPORTED = "Unsupported secretman vault version";
const MSG_OPEN_FAILED = "Cannot open vault: wrong keyfile or corrupt vault";
const MSG_TRUNCATED = "Corrupt vault: truncated container";
const MSG_LOCKED = "Vault is locked by another process";
const MSG_VAULT_PERMS = "Vault file permissions are too open (expected 0600)";

// ---------------------------------------------------------------------------
// Crypto container
// ---------------------------------------------------------------------------

function deriveKek(keyfile: Buffer, salt: Buffer): Buffer {
  return Buffer.from(hkdfSync("sha256", keyfile, salt, KEK_INFO, DEK_LEN));
}

function seal(plaintext: Buffer, keyfile: Buffer): Buffer {
  const fileSalt = randomBytes(SALT_LEN);
  const kek = deriveKek(keyfile, fileSalt);

  // A fresh DEK on every write: no long-lived key state to rewrap.
  const dek = randomBytes(DEK_LEN);
  const dekNonce = randomBytes(NONCE_LEN);

  const header = Buffer.alloc(HEADER_LEN);
  MAGIC.copy(header, 0);
  header.writeUInt8(VERSION, 4);
  header.writeUInt8(KDF_KEYFILE, 5);
  header.writeUInt16BE(0, 6);
  fileSalt.copy(header, 8);

  const wrappedLen = Buffer.alloc(2);
  wrappedLen.writeUInt16BE(WRAPPED_DEK_LEN, 0);

  // AAD for the DEK is every byte before the wrapped DEK: header, nonce, length.
  const wrapAad = Buffer.concat([header, dekNonce, wrappedLen]);
  const wrap = createCipheriv("aes-256-gcm", kek, dekNonce);
  wrap.setAAD(wrapAad);
  const wrapped = Buffer.concat([wrap.update(dek), wrap.final(), wrap.getAuthTag()]);
  const wrappedSection = Buffer.concat([header, dekNonce, wrappedLen, wrapped]);

  const dataNonce = randomBytes(NONCE_LEN);
  const dataCipher = createCipheriv("aes-256-gcm", dek, dataNonce);
  // AAD for the data is the entire wrapped-DEK section.
  dataCipher.setAAD(wrappedSection);
  const data = Buffer.concat([
    dataCipher.update(plaintext),
    dataCipher.final(),
    dataCipher.getAuthTag(),
  ]);
  const dataLen = Buffer.alloc(4);
  dataLen.writeUInt32BE(data.length, 0);

  return Buffer.concat([wrappedSection, dataNonce, dataLen, data]);
}

function unseal(container: Buffer, keyfile: Buffer): Buffer {
  if (container.length < WRAP_AAD_LEN + WRAPPED_DEK_LEN + NONCE_LEN + 4 + TAG_LEN) {
    throw new Error(MSG_TRUNCATED);
  }
  if (!container.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new Error(MSG_NOT_VAULT);
  }
  if (container.readUInt8(4) !== VERSION || container.readUInt8(5) !== KDF_KEYFILE) {
    throw new Error(MSG_UNSUPPORTED);
  }

  const fileSalt = container.subarray(8, 8 + SALT_LEN);
  const dekNonce = container.subarray(HEADER_LEN, HEADER_LEN + NONCE_LEN);
  const wrappedLen = container.readUInt16BE(WRAPPED_LEN_OFFSET);
  if (wrappedLen !== WRAPPED_DEK_LEN) throw new Error(MSG_OPEN_FAILED);

  const wrapped = container.subarray(WRAPPED_OFFSET, WRAPPED_OFFSET + wrappedLen);
  if (wrapped.length !== wrappedLen) throw new Error(MSG_TRUNCATED);

  let dek: Buffer;
  try {
    const unwrap = createDecipheriv("aes-256-gcm", deriveKek(keyfile, fileSalt), dekNonce);
    unwrap.setAAD(container.subarray(0, WRAP_AAD_LEN));
    unwrap.setAuthTag(wrapped.subarray(wrappedLen - TAG_LEN));
    dek = Buffer.concat([
      unwrap.update(wrapped.subarray(0, wrappedLen - TAG_LEN)),
      unwrap.final(),
    ]);
  } catch {
    throw new Error(MSG_OPEN_FAILED);
  }

  const dataNonceOffset = WRAPPED_OFFSET + wrappedLen;
  const dataLenOffset = dataNonceOffset + NONCE_LEN;
  if (container.length < dataLenOffset + 4 + TAG_LEN) throw new Error(MSG_TRUNCATED);

  const dataNonce = container.subarray(dataNonceOffset, dataNonceOffset + NONCE_LEN);
  const dataLen = container.readUInt32BE(dataLenOffset);
  if (dataLen < TAG_LEN) throw new Error(MSG_TRUNCATED);
  const dataOffset = dataLenOffset + 4;
  const data = container.subarray(dataOffset, dataOffset + dataLen);
  if (data.length !== dataLen) throw new Error(MSG_TRUNCATED);

  try {
    const decipher = createDecipheriv("aes-256-gcm", dek, dataNonce);
    decipher.setAAD(container.subarray(0, dataNonceOffset));
    decipher.setAuthTag(data.subarray(dataLen - TAG_LEN));
    return Buffer.concat([
      decipher.update(data.subarray(0, dataLen - TAG_LEN)),
      decipher.final(),
    ]);
  } catch {
    throw new Error(MSG_OPEN_FAILED);
  }
}

// ---------------------------------------------------------------------------
// Plaintext state
// ---------------------------------------------------------------------------

interface VaultState {
  readonly generation: number;
  readonly records: readonly SecretRecord[];
  /** Removed records, retained as outbound-only needles until purged. */
  readonly tombs: readonly SecretRecord[];
}

function emptyState(): VaultState {
  return { generation: 0, records: [], tombs: [] };
}

function decodeState(bytes: Buffer): VaultState {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Corrupt vault: invalid JSON");
  }
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("Corrupt vault: unexpected plaintext shape");
  }
  const raw = parsed as Record<string, unknown>;
  if (raw.version !== 1) throw new Error("Unsupported vault plaintext version");
  if (
    typeof raw.generation !== "number" ||
    !Number.isInteger(raw.generation) ||
    raw.generation < 0
  ) {
    throw new Error("Corrupt vault: invalid generation");
  }
  if (!Array.isArray(raw.records)) {
    throw new Error("Corrupt vault: unexpected plaintext shape");
  }

  let tombs: SecretRecord[] = [];
  if (raw.tombs !== undefined) {
    if (!Array.isArray(raw.tombs)) {
      throw new Error("Corrupt vault: unexpected plaintext shape");
    }
    tombs = raw.tombs.map(deserializeRecord);
  }

  return {
    generation: raw.generation,
    records: raw.records.map(deserializeRecord),
    tombs,
  };
}

function encodeState(state: VaultState): Buffer {
  return Buffer.from(
    JSON.stringify({
      version: 1,
      generation: state.generation,
      records: state.records.map(serializeRecord),
      tombs: state.tombs.map(serializeRecord),
    }),
    "utf8",
  );
}

function keyMaterialFor(keyfile: Buffer): readonly RealValue[] {
  // The raw bytes are not valid UTF-8, so the utf8 form is a best-effort needle
  // for the textual case; base64/hex cover `cat keyfile | base64`.
  return [
    RealValue.of(keyfile.toString("utf8")),
    RealValue.of(keyfile.toString("base64")),
    RealValue.of(keyfile.toString("hex")),
  ];
}

function buildSnapshot(state: VaultState, keyfile: Buffer): VaultSnapshot {
  return {
    generation: state.generation,
    // Tombs surface as records so the engine keeps masking their values.
    records: [...state.records, ...state.tombs],
    keyMaterial: keyMaterialFor(keyfile),
  };
}

// ---------------------------------------------------------------------------
// Read cache
// ---------------------------------------------------------------------------

interface CacheEntry {
  readonly key: string;
  readonly snapshot: VaultSnapshot;
}

const snapshotCache = new Map<string, CacheEntry>();

/**
 * The keyfile stat participates in the key: replacing the keyfile must
 * invalidate the decrypted cache, otherwise a wrong-key test would silently
 * reuse the old plaintext.
 */
function cacheKey(vaultStat: Stats, keyStat: Stats): string {
  return `${vaultStat.mtimeMs}:${vaultStat.size}:${keyStat.mtimeMs}:${keyStat.size}`;
}

function statPrivateFile(path: string, label: string): Stats {
  let stat: Stats;
  try {
    stat = statSync(path);
  } catch {
    throw new Error(`${label} not found at ${path}`);
  }
  if (!stat.isFile()) {
    throw new Error(`${label} is not a regular file at ${path}`);
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(`${label} permissions are too open (expected 0600)`);
  }
  return stat;
}

function emptySnapshot(keyfile: Buffer): VaultSnapshot {
  return { generation: 0, records: [], keyMaterial: keyMaterialFor(keyfile) };
}

function loadSnapshot(paths: VaultPaths, allowMissing: boolean): VaultSnapshot {
  let vaultStat: Stats;
  try {
    vaultStat = statSync(paths.vaultFile);
  } catch {
    if (allowMissing) return emptySnapshot(readKeyfile(paths));
    throw new Error(`Vault not found at ${paths.vaultFile}`);
  }
  if (!vaultStat.isFile()) {
    throw new Error(`Vault file is not a regular file at ${paths.vaultFile}`);
  }
  if ((vaultStat.mode & 0o077) !== 0) throw new Error(MSG_VAULT_PERMS);

  const keyStat = statPrivateFile(paths.keyFile, "Keyfile");
  const key = cacheKey(vaultStat, keyStat);
  const cached = snapshotCache.get(paths.vaultFile);
  if (cached !== undefined && cached.key === key) return cached.snapshot;

  const keyfile = readKeyfile(paths);
  const state = decodeState(unseal(readFileSync(paths.vaultFile), keyfile));
  const snapshot = buildSnapshot(state, keyfile);
  snapshotCache.set(paths.vaultFile, { key, snapshot });
  return snapshot;
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms: number): void {
  Atomics.wait(SLEEP_BUFFER, 0, 0, ms);
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM means the process exists but belongs to someone else.
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function breakStaleLock(lockFile: string): boolean {
  let raw: string;
  let mtimeMs: number;
  try {
    mtimeMs = statSync(lockFile).mtimeMs;
    raw = readFileSync(lockFile, "utf8");
  } catch {
    return false; // vanished; let the caller retry the open
  }

  const match = /^(\d+)\s+(\d+)\s*$/.exec(raw.trim());
  const pid = match ? Number(match[1]) : Number.NaN;
  const stampedAt = match ? Number(match[2]) : mtimeMs;
  if (Date.now() - stampedAt <= LOCK_STALE_MS) return false;
  if (Number.isInteger(pid) && pidAlive(pid)) return false;

  try {
    unlinkSync(lockFile);
    return true;
  } catch {
    return false;
  }
}

function withLock<T>(paths: VaultPaths, fn: () => T): T {
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd: number;
  for (;;) {
    try {
      fd = openSync(paths.lockFile, "wx", 0o600);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      if (breakStaleLock(paths.lockFile)) continue;
      if (Date.now() >= deadline) throw new Error(MSG_LOCKED);
      sleepSync(LOCK_RETRY_MS);
    }
  }

  try {
    writeSync(fd, `${process.pid} ${Date.now()}\n`);
    return fn();
  } finally {
    try {
      closeSync(fd);
    } catch {
      // already closed
    }
    try {
      unlinkSync(paths.lockFile);
    } catch {
      // another process broke a stale lock; nothing to remove
    }
  }
}

// ---------------------------------------------------------------------------
// Atomic write
// ---------------------------------------------------------------------------

function writeAtomic(paths: VaultPaths, bytes: Buffer): void {
  const tmp = join(
    paths.dir,
    `.vault.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
  );

  let fd: number | undefined;
  try {
    fd = openSync(tmp, "wx", 0o600);
    writeSync(fd, bytes);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmp, paths.vaultFile);
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // best effort
      }
    }
    try {
      unlinkSync(tmp);
    } catch {
      // best effort
    }
    throw err;
  }

  // fsync the directory so the rename itself is durable.
  let dirFd: number | undefined;
  try {
    dirFd = openSync(paths.dir, "r");
    fsyncSync(dirFd);
  } catch {
    // Directory fsync is refused on some platforms; the rename already happened.
  } finally {
    if (dirFd !== undefined) {
      try {
        closeSync(dirFd);
      } catch {
        // best effort
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Vault implementations
// ---------------------------------------------------------------------------

class ReadOnlyVault implements Vault {
  constructor(
    readonly paths: VaultPaths,
    protected readonly allowMissing = false,
  ) {}

  generation(): number {
    return loadSnapshot(this.paths, this.allowMissing).generation;
  }

  snapshot(): VaultSnapshot {
    return loadSnapshot(this.paths, this.allowMissing);
  }

  byName(name: string): SecretRecord | undefined {
    return this.snapshot().records.find((record) => sameName(record.name, name));
  }

  hasValue(value: RealValue): boolean {
    for (const record of this.snapshot().records) {
      if (record.value.equals(value)) return true;
      if (record.retired.some((old) => old.equals(value))) return true;
    }
    return false;
  }
}

/**
 * A removed record, retained as a tombstone. It keeps the removed value both as
 * `value` and in `retired` (duplicates are harmless: the engine merges spans),
 * gets a fresh surrogate so the old surrogate is no longer an inbound needle,
 * and is renamed so the original name can be reused.
 */
function toTomb(record: SecretRecord): SecretRecord {
  return {
    ...record,
    name: `@retired:${record.id}`,
    retired: [...record.retired, record.value],
    substitute: { ...record.substitute, surrogate: generateSurrogate() },
  };
}

class FileVaultWriter extends ReadOnlyVault implements VaultWriter {
  constructor(paths: VaultPaths) {
    super(paths, true);
  }

  /**
   * Create the vault file with no records.
   *
   * `init` needs this. The alternative — add a throwaway record and purge it —
   * leaves a stray record behind if the process dies between the two writes.
   * The existence check runs inside the lock so two `init`s cannot both win.
   */
  createEmpty(): void {
    this.#mutate((state) => {
      if (existsSync(this.paths.vaultFile)) {
        throw new Error(`Vault already exists at ${this.paths.vaultFile}`);
      }
      return { state, result: undefined };
    });
  }

  add(input: AddSecretInput): SecretRecord {
    validateName(input.name);
    return this.#mutate((state) => {
      const record = makeRecord(input, [...state.records, ...state.tombs]);
      return {
        state: { ...state, records: [...state.records, record] },
        result: record,
      };
    });
  }

  remove(name: string, opts?: { readonly purge?: boolean }): void {
    this.#mutate((state) => {
      const index = state.records.findIndex((record) => sameName(record.name, name));
      if (index < 0) throw new Error(`No secret named "${name}"`);
      const record = state.records[index]!;
      const records = state.records.filter((_, i) => i !== index);
      const tombs =
        opts?.purge === true ? state.tombs : [...state.tombs, toTomb(record)];
      return { state: { ...state, records, tombs }, result: undefined };
    });
  }

  rotate(name: string, value: RealValue): void {
    this.#mutate((state) => {
      const index = state.records.findIndex((record) => sameName(record.name, name));
      if (index < 0) throw new Error(`No secret named "${name}"`);
      const record = state.records[index]!;

      const { weak } = assertUsableValue(value);
      const others = [
        ...state.records.filter((_, i) => i !== index),
        ...state.tombs,
      ];
      assertValueUnused(value, others);
      if (record.substitute.mode === "shape" && weak) {
        throw new Error(`Secret "${name}" is weak; shape mode is not allowed`);
      }

      const records = [...state.records];
      records[index] = applyRotation(record, value);
      return { state: { ...state, records }, result: undefined };
    });
  }

  rename(oldName: string, newName: string): void {
    const name = normalizeName(newName);
    this.#mutate((state) => {
      const index = state.records.findIndex((record) => sameName(record.name, oldName));
      if (index < 0) throw new Error(`No secret named "${oldName}"`);
      if (state.records.some((record, i) => i !== index && sameName(record.name, name))) {
        throw new Error(`Secret name "${name}" already exists`);
      }
      const records = [...state.records];
      records[index] = { ...state.records[index]!, name };
      return { state: { ...state, records }, result: undefined };
    });
  }

  #mutate<T>(fn: (state: VaultState) => { state: VaultState; result: T }): T {
    return withLock(this.paths, () => {
      const keyfile = ensureKeyfile(this.paths);
      const current = this.#readState(keyfile);
      const { state, result } = fn(current);
      this.#commit({ ...state, generation: current.generation + 1 }, keyfile);
      return result;
    });
  }

  #readState(keyfile: Buffer): VaultState {
    if (!existsSync(this.paths.vaultFile)) return emptyState();
    const stat = statSync(this.paths.vaultFile);
    if (!stat.isFile()) {
      throw new Error(`Vault file is not a regular file at ${this.paths.vaultFile}`);
    }
    if ((stat.mode & 0o077) !== 0) throw new Error(MSG_VAULT_PERMS);
    return decodeState(unseal(readFileSync(this.paths.vaultFile), keyfile));
  }

  #commit(state: VaultState, keyfile: Buffer): void {
    writeAtomic(this.paths, seal(encodeState(state), keyfile));
    const vaultStat = statSync(this.paths.vaultFile);
    const keyStat = statSync(this.paths.keyFile);
    snapshotCache.set(this.paths.vaultFile, {
      key: cacheKey(vaultStat, keyStat),
      snapshot: buildSnapshot(state, keyfile),
    });
  }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/**
 * Read-only handle. Never creates the vault or the keyfile; validates both
 * eagerly so a corrupt or too-open vault is refused at open time.
 */
/**
 * Read-only open that tolerates "no vault yet" but NOT a broken one.
 *
 * A missing vault means the user has not run `secretman init`; that is an empty
 * needle set, not an error. A corrupt vault, a wrong keyfile or a permission
 * problem must still throw: silently continuing with an empty set would stop
 * masking without telling anyone.
 */
export function openVaultIfPresent(paths: VaultPaths): Vault | null {
  if (!existsSync(paths.vaultFile)) return null;
  return openVault(paths);
}

export function openVault(paths: VaultPaths): Vault {
  loadSnapshot(paths, false);
  return new ReadOnlyVault(paths);
}

/**
 * Writer handle. Creates the keyfile if missing and validates an existing
 * vault eagerly, but does not create the vault until the first mutation.
 */
export function openVaultWriter(paths: VaultPaths): VaultWriter {
  ensureKeyfile(paths);
  loadSnapshot(paths, true);
  return new FileVaultWriter(paths);
}
