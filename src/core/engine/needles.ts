/**
 * Needle construction: the exact byte strings that are masked outbound and the
 * exact tokens that are swapped back inbound (spec §7).
 *
 * Everything here is derived from the snapshot and nothing else — no I/O, no
 * clock, no randomness — so the same vault always yields the same needles and a
 * test can drive the engine from a plain snapshot literal.
 *
 * The derived encodings exist because a secret is rarely pasted raw: it is
 * base64 in a kubeconfig, hex in a cookie, percent-encoded in a URL, escaped in
 * JSON. If only the raw value were a needle, `cat keyfile | base64` (gate 15)
 * would walk straight past the engine.
 */

import type { Needle, VaultSnapshot } from "../types.js";

/** The replacement for a keyfile needle. Never contains key bytes. */
export const KEYFILE_PLACEHOLDER = "[redacted:keyfile]";

export interface Encoding {
  readonly id: string;
  apply(value: string): string;
}

function base64(value: string, urlSafe: boolean, pad: boolean): string {
  const encoded = Buffer.from(value, "utf8").toString(urlSafe ? "base64url" : "base64");
  return pad ? encoded : encoded.replace(/=+$/, "");
}

/**
 * Encode `value` as if it began `offset` bytes into a base64 run.
 *
 * A value embedded in a larger blob (`user:pass`) does not start on a 3-byte
 * boundary, so its first and last bytes share a base64 character with the bytes
 * around it. Only the characters whose six bits come *entirely* from the value
 * are invariant under a change of neighbours, so the fragment starts at the
 * first fully-owned character and stops before the last partially-owned one.
 *
 * The naive bounds — `floor(4k/3)` … `ceil(8(k+L)/6)` — also include the two
 * boundary characters. Those depend on the neighbouring bytes, so the fragment
 * would not occur in a real blob: verified against
 * `base64("user:PAYLOAD")` = `dXNlcjpQQVlMT0FE`, which contains the offset-2
 * fragment `QQVlMT0FE` but not the naive `BQQVlMT0FE`.
 *
 * Applying the same function to the surrogate gives the replacement, so the
 * masked fragment stays decodable as the same kind of encoding.
 */
function offsetBase64(value: string, offset: number, urlSafe: boolean): string {
  const bytes = Buffer.from(value, "utf8");
  const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString(
    urlSafe ? "base64url" : "base64",
  );
  const start = Math.ceil((8 * offset) / 6);
  const end = Math.floor((8 * offset + 8 * bytes.length - 6) / 6) + 1;
  // A 1-byte value at a non-zero offset owns no whole character.
  return end > start ? encoded.slice(start, end) : "";
}

/**
 * Every derived form of a value. `apply` is the whole contract: the needle is
 * `apply(value)` and the replacement is `apply(surrogate)`.
 */
export const ENCODINGS: readonly Encoding[] = [
  { id: "b64", apply: (s) => base64(s, false, true) },
  { id: "b64-nopad", apply: (s) => base64(s, false, false) },
  { id: "b64url", apply: (s) => base64(s, true, true) },
  { id: "b64url-nopad", apply: (s) => base64(s, true, false) },
  { id: "b64-off1", apply: (s) => offsetBase64(s, 1, false) },
  { id: "b64-off2", apply: (s) => offsetBase64(s, 2, false) },
  { id: "b64url-off1", apply: (s) => offsetBase64(s, 1, true) },
  { id: "b64url-off2", apply: (s) => offsetBase64(s, 2, true) },
  { id: "hex", apply: (s) => Buffer.from(s, "utf8").toString("hex") },
  { id: "hex-upper", apply: (s) => Buffer.from(s, "utf8").toString("hex").toUpperCase() },
  { id: "uri", apply: (s) => encodeURIComponent(s) },
  { id: "uri-plus", apply: (s) => encodeURIComponent(s).replace(/%20/g, "+") },
  { id: "json", apply: (s) => JSON.stringify(s).slice(1, -1) },
];

/**
 * Outbound needles: real -> surrogate.
 *
 * Order inside a record matters only for the first-wins dedupe: the raw value
 * wins over an encoding that happens to spell the same string (JSON escape of a
 * plain value, `uri` vs `uri-plus` when the value has no space).
 */
export function buildOutboundNeedles(snapshot: VaultSnapshot): readonly Needle[] {
  const needles: Needle[] = [];
  const seen = new Set<string>();

  const add = (text: string, kind: Needle["kind"], secret: string, replacement: string): void => {
    if (text.length === 0 || seen.has(text)) return;
    seen.add(text);
    needles.push({ text, kind, secret, outbound: true, replacement });
  };

  for (const record of snapshot.records) {
    const surrogate = record.substitute.surrogate;
    const value = record.value.reveal();

    add(value, "value", record.name, surrogate);
    for (const retired of record.retired) add(retired.reveal(), "retired", record.name, surrogate);

    // Weak values match at token boundaries only and get no derived forms: a
    // 6-character value's base64 would be 8 characters of noise that appears in
    // every unrelated blob (spec §6).
    if (!record.substitute.weak) {
      for (const encoding of ENCODINGS) {
        add(encoding.apply(value), "encoding", record.name, encoding.apply(surrogate));
      }
    }

    // Identity needle: the surrogate renders itself. Combined with the
    // union-of-spans merge this is what stops any value — weak, or a longer one
    // that happens to be a substring — from rewriting the inside of a surrogate.
    add(surrogate, "surrogate", record.name, surrogate);
  }

  // Keyfile bytes and their encodings: `cat keyfile | base64` must not put the
  // KEK in the transcript. No inbound needle, ever.
  for (const key of snapshot.keyMaterial) {
    const raw = key.reveal();
    add(raw, "keyfile", "@keyfile", KEYFILE_PLACEHOLDER);
    for (const encoding of ENCODINGS) {
      add(encoding.apply(raw), "keyfile", "@keyfile", KEYFILE_PLACEHOLDER);
    }
  }

  return needles;
}

/**
 * Length of the longest outbound needle, or 0 with an empty vault. A stream
 * holds back one less than this, and a cut line loses one less than this, so
 * no value can be split by a chunk or a truncation boundary.
 */
export function longestNeedle(snapshot: VaultSnapshot): number {
  return buildOutboundNeedles(snapshot).reduce((max, needle) => Math.max(max, needle.text.length), 0);
}

/** Inbound needles: surrogate -> real. Surrogates only, never retired values. */
export function buildInboundNeedles(snapshot: VaultSnapshot): readonly Needle[] {
  const needles: Needle[] = [];
  const seen = new Set<string>();

  for (const record of snapshot.records) {
    const surrogate = record.substitute.surrogate;
    if (surrogate.length === 0 || seen.has(surrogate)) continue;
    seen.add(surrogate);
    needles.push({
      text: surrogate,
      kind: "surrogate",
      secret: record.name,
      outbound: false,
      replacement: record.value.reveal(),
    });
  }

  return needles;
}

/** Names whose values match at token boundaries only. */
export function weakNames(snapshot: VaultSnapshot): ReadonlySet<string> {
  const names = new Set<string>();
  for (const record of snapshot.records) {
    if (record.substitute.weak) names.add(record.name);
  }
  return names;
}
