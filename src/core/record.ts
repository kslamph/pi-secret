/**
 * Record model: validation, construction, rotation and the base64 wire form.
 *
 * M0 records are `opaque` only. Values are rejected if they contain whitespace
 * or a newline, because without field selectors a structured value would leak
 * through normalization differences. Duplicate values are rejected so the
 * vault stays one record per secret.
 */

import { randomBytes } from "node:crypto";
import { generateSurrogate, isWeakValue, SURROGATE_ALPHABET } from "./surrogates.js";
import {
  RealValue,
  type AddSecretInput,
  type SecretRecord,
  type Substitute,
  type SubstituteMode,
} from "./types.js";

/**
 * Letters, digits, `_` and `-`, a letter first (a leading `-` would read as a
 * CLI flag). Names are case-insensitive: stored uppercase, matched in any case,
 * so `aws-key` and `AWS-KEY` are one secret. Tombstones use `@`, which no name
 * can contain, so they can never collide with one.
 */
export const NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
export const NAME_RULE = "letters, digits, _ and -, starting with a letter, 64 at most";
const MAX_VALUE_BYTES = 64 * 1024;
const MAX_RETIRED = 8;
const ID_LENGTH = 26;

/** Serialized (on-disk) record. Values are base64; never the plaintext. */
export interface SerializedRecord {
  readonly id: string;
  readonly name: string;
  readonly kind: "opaque";
  readonly value: string;
  readonly retired: readonly string[];
  readonly substitute: Substitute;
  readonly usage: { readonly env?: string };
  readonly scope: { readonly paths: readonly string[] };
  readonly created_at: string;
}

export function validateName(name: string): void {
  if (!NAME_RE.test(name)) {
    throw new Error(`Invalid secret name: ${NAME_RULE}`);
  }
}

/** The stored form of a name: validated, uppercase. */
export function normalizeName(name: string): string {
  validateName(name);
  return name.toUpperCase();
}

/** Name equality, ignoring case. Tombstone `@` names only ever match themselves. */
export function sameName(a: string, b: string): boolean {
  return a.toUpperCase() === b.toUpperCase();
}

/**
 * M0 value checks. `reveal()` appears here as well as in serialization because
 * whitespace and entropy are properties of the bytes; the plaintext stays
 * inside this function and is never returned, logged or thrown.
 */
export function assertUsableValue(value: RealValue): { readonly weak: boolean } {
  if (value.byteLength === 0) {
    throw new Error("Secret value is empty");
  }
  if (value.byteLength > MAX_VALUE_BYTES) {
    throw new Error("Secret value exceeds 64 KiB");
  }
  const plain = value.reveal(); // validation-only: whitespace + entropy need the bytes
  if (/\s/.test(plain)) {
    throw new Error("Secret value contains whitespace or a newline");
  }
  return { weak: isWeakValue(plain) };
}

/**
 * Refuse a value that is already a needle for another secret. Retired values
 * count: an old value still in a file or a transcript must stay masked.
 */
export function assertValueUnused(
  value: RealValue,
  existing: readonly SecretRecord[],
): void {
  for (const record of existing) {
    if (record.value.equals(value) || record.retired.some((old) => old.equals(value))) {
      throw new Error(`Secret value is already stored as "${record.name}"`);
    }
  }
}

function randomId(): string {
  // 256 is an exact multiple of 32, so `% 32` is uniform.
  const bytes = randomBytes(ID_LENGTH);
  let id = "";
  for (const byte of bytes) id += SURROGATE_ALPHABET.charAt(byte % 32);
  return id;
}

export function makeRecord(
  input: AddSecretInput,
  existing: readonly SecretRecord[],
): SecretRecord {
  const name = normalizeName(input.name);

  const { weak } = assertUsableValue(input.value);
  assertValueUnused(input.value, existing);

  if (existing.some((record) => sameName(record.name, name))) {
    throw new Error(`Secret name "${name}" already exists`);
  }

  const mode: SubstituteMode = input.mode ?? "synthetic";
  if (mode === "shape" && weak) {
    throw new Error(`Secret "${input.name}" is weak; shape mode is not allowed`);
  }

  return {
    id: randomId(),
    name,
    kind: "opaque",
    value: input.value,
    retired: [],
    substitute: {
      mode,
      surrogate: generateSurrogate(),
      weak,
    },
    usage: input.env === undefined ? {} : { env: input.env },
    scope: { paths: ["~"] },
    created_at: new Date().toISOString(),
  };
}

/**
 * Rotate in place: the current value becomes a tombstone (outbound-only needle)
 * and the new value becomes current. `id`, `name` and the surrogate are kept so
 * old transcripts stay valid. `weak` is a property of the value, so it is
 * recomputed rather than carried over.
 */
export function applyRotation(record: SecretRecord, next: RealValue): SecretRecord {
  const retired = [...record.retired, record.value].slice(-MAX_RETIRED);
  const weak = isWeakValue(next.reveal()); // validation-only: weak is a value property
  return {
    ...record,
    value: next,
    retired,
    substitute: { ...record.substitute, weak },
  };
}

export function serializeRecord(record: SecretRecord): SerializedRecord {
  return {
    id: record.id,
    name: record.name,
    kind: record.kind,
    // reveal() is deliberate: this is the vault's serialization boundary.
    value: Buffer.from(record.value.reveal(), "utf8").toString("base64"),
    // reveal() is deliberate: retired values are stored so they stay masked.
    retired: record.retired.map((old) => Buffer.from(old.reveal(), "utf8").toString("base64")),
    substitute: { ...record.substitute },
    usage: { ...record.usage },
    scope: { paths: [...record.scope.paths] },
    created_at: record.created_at,
  };
}

function corruptRecord(): Error {
  return new Error("Corrupt vault: invalid record");
}

function isSubstitute(value: unknown): value is Substitute {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<Substitute>;
  return (
    (candidate.mode === "synthetic" || candidate.mode === "shape") &&
    typeof candidate.surrogate === "string" &&
    typeof candidate.weak === "boolean"
  );
}

export function deserializeRecord(input: unknown): SecretRecord {
  if (typeof input !== "object" || input === null) throw corruptRecord();
  const raw = input as Record<string, unknown>;

  if (typeof raw.id !== "string" || typeof raw.name !== "string" || raw.kind !== "opaque") {
    throw corruptRecord();
  }
  if (typeof raw.value !== "string" || typeof raw.created_at !== "string") {
    throw corruptRecord();
  }
  if (!Array.isArray(raw.retired) || !raw.retired.every((old) => typeof old === "string")) {
    throw corruptRecord();
  }
  if (!isSubstitute(raw.substitute)) throw corruptRecord();

  if (typeof raw.usage !== "object" || raw.usage === null) throw corruptRecord();
  const usage = raw.usage as Record<string, unknown>;
  if (usage.env !== undefined && typeof usage.env !== "string") throw corruptRecord();

  if (typeof raw.scope !== "object" || raw.scope === null) throw corruptRecord();
  const scope = raw.scope as Record<string, unknown>;
  if (!Array.isArray(scope.paths) || !scope.paths.every((path) => typeof path === "string")) {
    throw corruptRecord();
  }

  const decode = (encoded: string): RealValue =>
    RealValue.of(Buffer.from(encoded, "base64").toString("utf8"));

  return {
    id: raw.id,
    // Names are stored uppercase; a vault written before that rule is read
    // uppercase too, and persisted that way on its next write. Tombstones keep
    // their `@retired:<id>` name as written.
    name: raw.name.startsWith("@") ? raw.name : raw.name.toUpperCase(),
    kind: "opaque",
    value: decode(raw.value),
    retired: (raw.retired as string[]).map(decode),
    substitute: {
      mode: raw.substitute.mode,
      surrogate: raw.substitute.surrogate,
      weak: raw.substitute.weak,
    },
    usage: usage.env === undefined ? {} : { env: usage.env as string },
    scope: { paths: (scope.paths as string[]).slice() },
    created_at: raw.created_at,
  };
}
