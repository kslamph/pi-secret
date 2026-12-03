/**
 * Surrogate format — FROZEN.
 *
 * `sec_` + 26 Crockford base32 lowercase characters, the last two a checksum
 * over the first 24. Fixed length, so a mangled surrogate is detectable rather
 * than silently becoming a different token. Safe in shell, URLs, JSON and regex.
 *
 * Generated once at `add` from `crypto.randomBytes` and stored. NOT derived from
 * the value or the vault key: rotation, rename, re-key and moving machines must
 * never invalidate an old transcript.
 */

import { createHash, randomInt } from "node:crypto";
import type { SecretRecord, SurrogateModule } from "./types.js";

/** Crockford base32, lowercase: no i, l, o, u. */
const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";
const DATA_LEN = 24;
const CHECK_LEN = 2;
const TOTAL_LEN = DATA_LEN + CHECK_LEN;

/** Anchored form for exact validation. */
const SURROGATE_EXACT = /^sec_[0-9a-hjkmnp-tv-z]{26}$/;
/** Unanchored form for scanning text. */
export const SURROGATE_TOKEN = /\bsec_[0-9a-hjkmnp-tv-z]{26}\b/g;

function checksumChars(data: string): string {
  const digest = createHash("sha256").update(data, "utf8").digest();
  let out = "";
  for (let i = 0; i < CHECK_LEN; i += 1) {
    out += ALPHABET[digest[i]! % ALPHABET.length];
  }
  return out;
}

export function generateSurrogate(): string {
  let data = "";
  for (let i = 0; i < DATA_LEN; i += 1) {
    data += ALPHABET[randomInt(ALPHABET.length)];
  }
  return `sec_${data}${checksumChars(data)}`;
}

export function isValidSurrogate(token: string): boolean {
  if (!SURROGATE_EXACT.test(token)) return false;
  const body = token.slice(4);
  const data = body.slice(0, DATA_LEN);
  return checksumChars(data) === body.slice(DATA_LEN);
}

/**
 * Estimated generation entropy, not sample entropy.
 *
 * A sample-entropy estimate punishes short strings (`16 * log2(16) = 64`) and
 * would mark a perfectly good 16-character API key as weak. Keys are *generated*
 * from a character class, so the useful question is "how large was the space the
 * generator drew from": the union of the classes present, times the length.
 * `postgres` → lowercase only → 8 * log2(26) ≈ 38 bits → weak. A 16-char mixed
 * alphanumeric → 16 * log2(62) ≈ 95 bits → not weak.
 */
export function entropyBits(value: string): number {
  if (value.length === 0) return 0;
  let digits = false;
  let lower = false;
  let upper = false;
  let other = false;
  for (const ch of value) {
    if (ch >= "0" && ch <= "9") digits = true;
    else if (ch >= "a" && ch <= "z") lower = true;
    else if (ch >= "A" && ch <= "Z") upper = true;
    else other = true;
  }
  let space = 0;
  if (digits) space += 10;
  if (lower) space += 26;
  if (upper) space += 26;
  if (other) space += 33;
  if (space <= 1) return 0;
  return value.length * Math.log2(space);
}

/** Weak: too short or too low entropy to make a safe, long-enough surrogate. */
export function isWeakValue(value: string): boolean {
  return value.length < 16 || entropyBits(value) < 90;
}

function hamming(a: string, b: string): number {
  if (a.length !== b.length) return Math.max(a.length, b.length);
  let d = 0;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) d += 1;
  }
  return d;
}

function commonPrefix(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a[i] === b[i]) i += 1;
  return i;
}

/**
 * Nearest vaulted secret for a mangled token, so a truncated or mis-copied
 * surrogate produces "did you mean X" instead of a silent 401.
 */
export function nearestSurrogate(
  token: string,
  records: readonly SecretRecord[],
): { name: string; distance: number } | null {
  let best: { name: string; distance: number } | null = null;
  for (const record of records) {
    const candidate = record.substitute.surrogate;
    const distance =
      candidate.length === token.length ? hamming(candidate, token) : 1000 - commonPrefix(candidate, token);
    if (!best || distance < best.distance) best = { name: record.name, distance };
  }
  if (!best) return null;
  // Only suggest when it is plausibly the same token, not merely the closest one.
  return best.distance <= 8 ? best : null;
}

export const surrogates: SurrogateModule = {
  generate: generateSurrogate,
  isValid: isValidSurrogate,
  nearest: nearestSurrogate,
  entropyBits,
  isWeak: isWeakValue,
};

export { ALPHABET as SURROGATE_ALPHABET, TOTAL_LEN as SURROGATE_LENGTH };
