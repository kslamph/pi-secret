/**
 * Frozen contract for every secretman module.
 *
 * Two rules that the whole design rests on:
 *
 *  1. A secret is always a `RealValue`, never a `string`. `JSON.stringify`,
 *     `String(x)`, template literals, `console.log` and assertion messages all
 *     produce `[redacted]`. Only `.reveal()` returns the plaintext, and call
 *     sites that use it are the audit surface.
 *
 *  2. The surrogate is random at `add` and stored. It is NOT derived from the
 *     value or the vault key, so rotation, rename, re-key and moving machines
 *     never invalidate a transcript.
 *
 * Relative imports use the `.js` extension (NodeNext ESM).
 */

import { timingSafeEqual } from "node:crypto";

// ---------------------------------------------------------------------------
// RealValue
// ---------------------------------------------------------------------------

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * An opaque secret value. Constructed only through `RealValue.of`.
 *
 * `equals` is constant-time; it is used for vault membership, which is the
 * design's only oracle, so a timing side channel would be a membership oracle
 * for an attacker who can measure it.
 */
export class RealValue {
  readonly #value: string;

  private constructor(value: string) {
    this.#value = value;
  }

  static of(value: string): RealValue {
    return new RealValue(value);
  }

  /** The only path to the plaintext. Every call site is deliberate. */
  reveal(): string {
    return this.#value;
  }

  /** True when both wrappers hold the same bytes (constant time). */
  equals(other: RealValue): boolean {
    const a = Buffer.from(this.#value, "utf8");
    const b = Buffer.from(other.#value, "utf8");
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  get byteLength(): number {
    return Buffer.byteLength(this.#value, "utf8");
  }

  toString(): string {
    return "[redacted]";
  }

  toJSON(): string {
    return "[redacted]";
  }

  [INSPECT](): string {
    return "[redacted]";
  }
}

export function isRealValue(x: unknown): x is RealValue {
  return x instanceof RealValue;
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

export type SubstituteMode = "synthetic" | "shape";

export interface Substitute {
  readonly mode: SubstituteMode;
  /** `sec_` + 26 Crockford base32 chars, last 2 a checksum. Frozen at add. */
  readonly surrogate: string;
  /** Short or low-entropy value: token-boundary matching only, no encodings. */
  readonly weak: boolean;
}

export interface SecretRecord {
  readonly id: string;
  readonly name: string;
  /** M0: opaque only. Structured kinds land in M1 with `substitute.field`. */
  readonly kind: "opaque";
  readonly value: RealValue;
  /** Previous values: outbound-only needles (tombstones), never inbound. */
  readonly retired: readonly RealValue[];
  readonly substitute: Substitute;
  readonly usage: { readonly env?: string };
  /** Reserved. Gates inbound swap only; not enforced in M0. */
  readonly scope: { readonly paths: readonly string[] };
  readonly created_at: string;
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

export interface VaultPaths {
  readonly dir: string;
  readonly vaultFile: string;
  readonly keyFile: string;
  readonly lockFile: string;
}

/**
 * What the engine and the hooks need. Immutable for a given generation.
 * The extension holds no writer handle: it can never mutate the vault.
 */
export interface VaultSnapshot {
  readonly generation: number;
  readonly records: readonly SecretRecord[];
  /** Keyfile bytes as needles, so `cat keyfile | base64` cannot leak the KEK. */
  readonly keyMaterial: readonly RealValue[];
}

export interface Vault {
  readonly paths: VaultPaths;
  /** Bumped on every successful write; hooks reload when it changes. */
  generation(): number;
  snapshot(): VaultSnapshot;
  byName(name: string): SecretRecord | undefined;
  /** Membership oracle. Retired values count. */
  hasValue(value: RealValue): boolean;
}

export interface AddSecretInput {
  readonly name: string;
  readonly value: RealValue;
  readonly env?: string;
  readonly mode?: SubstituteMode;
}

/** Writer side. Only the CLI holds one; the extension must not. */
export interface VaultWriter extends Vault {
  /** Create the vault file with no records. Refuses if one already exists. */
  createEmpty(): void;
  add(input: AddSecretInput): SecretRecord;
  remove(name: string, opts?: { readonly purge?: boolean }): void;
  rotate(name: string, value: RealValue): void;
  rename(oldName: string, newName: string): void;
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

export type NeedleKind =
  | "value"
  | "retired"
  | "encoding"
  | "gram"
  | "keyfile"
  | "surrogate";

export interface Needle {
  /** The literal bytes to search for. */
  readonly text: string;
  readonly kind: NeedleKind;
  /** Secret name, or `@keyfile`. */
  readonly secret: string;
  /** True when the needle belongs to the outbound (real -> surrogate) set. */
  readonly outbound: boolean;
  /**
   * Exact bytes to emit in place of `text`. Never serialized, never logged.
   *
   * Outbound: the surrogate, or the same encoding applied to the surrogate — so
   * a base64 blob in tool output still decodes, to the surrogate. Keyfile
   * needles render `[redacted:keyfile]`. Surrogate identity needles render
   * themselves, so a weak value can never rewrite the inside of a surrogate.
   *
   * Inbound: the real value. In-memory only.
   */
  readonly replacement: string;
}

export interface NeedleMatch {
  readonly start: number;
  readonly end: number;
  readonly needle: Needle;
}

/** A merged, non-overlapping region, labelled by its longest covering needle. */
export interface Span {
  readonly start: number;
  readonly end: number;
  readonly label: Needle;
}

export interface DanglingToken {
  /** The surrogate-shaped token found in an exec command but not in the vault. */
  readonly token: string;
  /** Best guess at the intended secret, or null. */
  readonly hint: string | null;
}

export interface TransformOutcome {
  readonly text: string;
  readonly replacements: number;
  /** Only populated by `inbound`. Non-empty means an exec command must be refused. */
  readonly dangling: readonly DanglingToken[];
}

export interface TextTransform {
  /** surrogate -> real. Used on exec commands only. */
  inbound(text: string): TransformOutcome;
  /** real -> surrogate. Used on every outbound surface. */
  outbound(text: string): TransformOutcome;
}

/** Pure helpers the transform is built from; exported for direct testing. */
export interface Automaton {
  find(text: string): readonly NeedleMatch[];
}

export interface EngineModule {
  buildAutomaton(needles: readonly Needle[]): Automaton;
  buildOutboundNeedles(snapshot: VaultSnapshot): readonly Needle[];
  buildInboundNeedles(snapshot: VaultSnapshot): readonly Needle[];
  mergeSpans(matches: readonly NeedleMatch[]): readonly Span[];
  createTransform(snapshot: VaultSnapshot): TextTransform;
}

// ---------------------------------------------------------------------------
// Surrogates
// ---------------------------------------------------------------------------

export interface SurrogateModule {
  /** Random, checksummed, fixed shape. Call once per `add`. */
  generate(): string;
  isValid(token: string): boolean;
  /** Nearest vaulted name for a mangled token, by prefix distance. */
  nearest(
    token: string,
    records: readonly SecretRecord[],
  ): { readonly name: string; readonly distance: number } | null;
  entropyBits(value: string): number;
  isWeak(value: string): boolean;
}

// ---------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------

export interface HookDeps {
  /** Re-reads the vault when the generation changed. Never writes. */
  readonly vault: () => Vault;
  readonly transform: () => TextTransform;
  readonly paths: VaultPaths;
  /** Diagnostics. Must never receive a value. */
  readonly log?: (line: string) => void;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

export interface CliIO {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly stdin?: () => Promise<string>;
  readonly env: NodeJS.ProcessEnv;
  readonly cwd: string;
  /** Speed bump, not a human check. See spec §10. */
  readonly isTTY: boolean;
}
