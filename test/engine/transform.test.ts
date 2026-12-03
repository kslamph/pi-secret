import { describe, expect, it } from "vitest";
import { ENCODINGS, KEYFILE_PLACEHOLDER } from "../../src/core/engine/needles.js";
import { createTransform, mergeSpans } from "../../src/core/engine/transform.js";
import {
  SURROGATE_ALPHABET,
  SURROGATE_TOKEN,
  generateSurrogate,
  isWeakValue,
  isValidSurrogate,
} from "../../src/core/surrogates.js";
import { RealValue } from "../../src/core/types.js";
import type { Needle, SecretRecord, VaultSnapshot } from "../../src/core/types.js";

function record(
  name: string,
  value: string,
  options: { surrogate?: string; weak?: boolean; retired?: readonly string[] } = {},
): SecretRecord {
  return {
    id: `id-${name}`,
    name,
    kind: "opaque",
    value: RealValue.of(value),
    retired: (options.retired ?? []).map((retired) => RealValue.of(retired)),
    substitute: {
      mode: "synthetic",
      surrogate: options.surrogate ?? generateSurrogate(),
      weak: options.weak ?? false,
    },
    usage: {},
    scope: { paths: [] },
    created_at: "2026-11-26T00:00:00.000Z",
  };
}

function snapshot(
  records: readonly SecretRecord[],
  keyMaterial: readonly string[] = [],
): VaultSnapshot {
  return { generation: 1, records, keyMaterial: keyMaterial.map((key) => RealValue.of(key)) };
}

function encoding(id: string): (typeof ENCODINGS)[number] {
  const found = ENCODINGS.find((candidate) => candidate.id === id);
  if (!found) throw new Error(`missing encoding ${id}`);
  return found;
}

/** Change the checksum characters so the token is recognisable but not valid. */
function mangle(token: string): string {
  const stem = token.slice(0, -1);
  for (const char of SURROGATE_ALPHABET) {
    const candidate = stem + char;
    if (!isValidSurrogate(candidate)) return candidate;
  }
  throw new Error("unreachable: every candidate kept the checksum");
}

const VALUE = "ghp_0123456789abcdefghijklmnopqrstuvwx";

describe("mergeSpans", () => {
  const needleOf = (text: string): Needle => ({
    text,
    kind: "value",
    secret: text,
    outbound: true,
    replacement: `[${text}]`,
  });

  it("unions overlapping spans and labels them with the longest needle", () => {
    const short = needleOf("123456789");
    const long = needleOf("abc123456789");
    const spans = mergeSpans([
      { start: 1, end: 4, needle: short },
      { start: 0, end: 12, needle: long },
    ]);
    expect(spans).toHaveLength(1);
    expect(spans[0]).toMatchObject({ start: 0, end: 12 });
    expect(spans[0]?.label).toBe(long);
  });

  it("keeps touching spans separate", () => {
    const first = needleOf("abc");
    const second = needleOf("def");
    expect(mergeSpans([
      { start: 0, end: 3, needle: first },
      { start: 3, end: 6, needle: second },
    ])).toHaveLength(2);
  });

  it("keeps the earliest needle on a length tie", () => {
    const first = needleOf("abcdef");
    const second = needleOf("bcdefg");
    const spans = mergeSpans([
      { start: 0, end: 6, needle: first },
      { start: 1, end: 7, needle: second },
    ]);
    expect(spans[0]?.label).toBe(first);
  });
});

describe("createTransform outbound", () => {
  it("masks a vaulted value with its surrogate", () => {
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("github", VALUE, { surrogate })]));
    const outcome = transform.outbound(`token: ${VALUE}\n`);
    expect(outcome.text).toBe(`token: ${surrogate}\n`);
    expect(outcome.replacements).toBe(1);
    expect(outcome.dangling).toEqual([]);
    expect(outcome.text).not.toContain(VALUE);
  });

  it("leaves unvaulted high-entropy text alone", () => {
    const transform = createTransform(snapshot([record("github", VALUE)]));
    const text =
      "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk\n" +
      "sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n" +
      "host: postgres://admin@db.internal:5432/app\n";
    const outcome = transform.outbound(text);
    expect(outcome.replacements).toBe(0);
    expect(outcome.text).toBe(text);
  });

  it("masks overlapping secrets completely, with no remnant", () => {
    // The spec's example values. Weakness is a vault property computed from the
    // real value; it is left false here because this test targets span merging.
    const first = record("first", "abc123456789");
    const second = record("second", "123456789xyz");
    const transform = createTransform(snapshot([first, second]));

    const outcome = transform.outbound("token=abc123456789xyz.");
    expect(outcome.replacements).toBe(1);
    expect(outcome.text).toBe(`token=${first.substitute.surrogate}.`);
    expect(outcome.text).not.toContain("abc123456789");
    expect(outcome.text).not.toContain("123456789xyz");
  });

  it("masks overlapping non-weak secrets completely, with no remnant", () => {
    const firstValue = "Zx9Qw8Er7Ty6Ui5Op4As3Df2";
    const secondValue = "5Op4As3Df2Gh1Jk0Lm9Nz8Xc";
    expect(isWeakValue(firstValue)).toBe(false);
    expect(isWeakValue(secondValue)).toBe(false);
    const first = record("first", firstValue);
    const second = record("second", secondValue);
    const transform = createTransform(snapshot([first, second]));

    const text = `value=${firstValue}${secondValue.slice(10)};`;
    const outcome = transform.outbound(text);
    expect(outcome.replacements).toBe(1);
    expect(outcome.text).toBe(`value=${first.substitute.surrogate};`);
  });

  it("masks a weak value only at token boundaries", () => {
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("weak", "abc123", { surrogate, weak: true })]));

    expect(transform.outbound("xabc123x").replacements).toBe(0);
    expect(transform.outbound("xabc123x").text).toBe("xabc123x");
    expect(transform.outbound(" abc123 ").text).toBe(` ${surrogate} `);
    expect(transform.outbound("abc123.").text).toBe(`${surrogate}.`);
    expect(transform.outbound("abc123").text).toBe(surrogate);
  });

  it("never rewrites the inside of a surrogate", () => {
    const surrogate = generateSurrogate();
    const weakSubstring = surrogate.slice(4, 10);
    const strongSubstring = surrogate.slice(4, 22);
    // The 6-character body slice is weak; the 18-character one is not, so its raw
    // needle matches unconditionally and only the identity needle can protect it.
    expect(isWeakValue(weakSubstring)).toBe(true);
    expect(isWeakValue(strongSubstring)).toBe(false);

    const transform = createTransform(
      snapshot([
        record("holder", VALUE, { surrogate }),
        record("weak-inner", weakSubstring, { weak: true }),
        record("strong-inner", strongSubstring),
      ]),
    );

    const text = `use ${surrogate} now`;
    const outcome = transform.outbound(text);
    expect(outcome.text).toBe(text);
    expect(outcome.replacements).toBe(1);
  });

  it("masks the encoded forms of a value", () => {
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("api", VALUE, { surrogate })]));
    const text = [
      `raw ${VALUE}`,
      `b64 ${Buffer.from(VALUE).toString("base64")}`,
      `hex ${Buffer.from(VALUE).toString("hex")}`,
      `url ${encodeURIComponent(VALUE)}`,
    ].join("\n");

    const outcome = transform.outbound(text);
    expect(outcome.text).not.toContain(VALUE);
    expect(outcome.text).not.toContain(Buffer.from(VALUE).toString("base64"));
    expect(outcome.text).not.toContain(Buffer.from(VALUE).toString("hex"));
    expect(outcome.replacements).toBeGreaterThanOrEqual(3);
  });

  it("masks a value embedded in a larger base64 blob", () => {
    const value = "S3cr3t-PAYLOAD-0123456789";
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("api", value, { surrogate })]));

    // `user:` is 5 bytes: the value starts at byte offset 2.
    const blob = Buffer.from(`user:${value}`).toString("base64");
    const fragment = encoding("b64-off2").apply(value);
    expect(blob).toContain(fragment);

    const outcome = transform.outbound(`Authorization: Basic ${blob}\n`);
    expect(outcome.replacements).toBe(1);
    expect(outcome.text).toBe(
      `Authorization: Basic ${blob.replace(fragment, encoding("b64-off2").apply(surrogate))}\n`,
    );
    expect(outcome.text).not.toContain(value);
    expect(outcome.text).not.toContain(fragment);
    expect(outcome.text).not.toContain(blob);
  });

  it("masks keyfile bytes in raw, base64 and hex form", () => {
    const key = "0123456789abcdef0123456789abcdef";
    const transform = createTransform(snapshot([], [key]));
    const text = [
      `raw ${key}`,
      `b64 ${Buffer.from(key).toString("base64")}`,
      `hex ${Buffer.from(key).toString("hex")}`,
    ].join("\n");

    const outcome = transform.outbound(text);
    expect(outcome.text).toBe(
      [
        `raw ${KEYFILE_PLACEHOLDER}`,
        `b64 ${KEYFILE_PLACEHOLDER}`,
        `hex ${KEYFILE_PLACEHOLDER}`,
      ].join("\n"),
    );
    expect(outcome.replacements).toBe(3);
  });

  it("still masks a retired value after rotation", () => {
    const retired = "old-value-0123456789abcdef";
    const transform = createTransform(
      snapshot([record("api", VALUE, { retired: [retired] })]),
    );
    const outcome = transform.outbound(`old ${retired} new ${VALUE}`);
    expect(outcome.replacements).toBe(2);
    expect(outcome.text).not.toContain(retired);
    expect(outcome.text).not.toContain(VALUE);
  });

  it("is idempotent", () => {
    const transform = createTransform(snapshot([record("api", VALUE)]));
    const blob = Buffer.from(`user:${VALUE}`).toString("base64");
    const once = transform.outbound(`a ${VALUE} b ${blob} c`).text;
    const twice = transform.outbound(once);
    expect(twice.text).toBe(once);
  });
});

describe("createTransform inbound", () => {
  it("swaps a surrogate for the real value", () => {
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("api", VALUE, { surrogate })]));
    const outcome = transform.inbound(`curl -H "x-api-key: ${surrogate}"`);
    expect(outcome.text).toBe(`curl -H "x-api-key: ${VALUE}"`);
    expect(outcome.replacements).toBe(1);
    expect(outcome.dangling).toEqual([]);
  });

  it("reports a checksum-mangled surrogate with a nearest-name hint", () => {
    const first = record("alpha", VALUE);
    const second = record("beta", "other-value-0123456789abcdef");
    const transform = createTransform(snapshot([first, second]));

    const mangled = mangle(first.substitute.surrogate);
    expect([...mangled.matchAll(SURROGATE_TOKEN)]).toHaveLength(1);
    expect(isValidSurrogate(mangled)).toBe(false);

    const outcome = transform.inbound(`curl -H "x-api-key: ${mangled}"`);
    expect(outcome.dangling).toHaveLength(1);
    expect(outcome.dangling[0]?.token).toBe(mangled);
    expect(outcome.dangling[0]?.hint).toBe("alpha");
    expect(outcome.replacements).toBe(0);
  });

  it("reports an unknown but well-formed surrogate as dangling", () => {
    const transform = createTransform(snapshot([record("alpha", VALUE)]));
    const stranger = generateSurrogate();
    const outcome = transform.inbound(`run ${stranger}`);
    expect(outcome.dangling).toHaveLength(1);
    expect(outcome.dangling[0]?.token).toBe(stranger);
    expect(outcome.dangling[0]?.hint).toBeNull();
  });

  it("does not report a known surrogate that was replaced", () => {
    const surrogate = generateSurrogate();
    const transform = createTransform(snapshot([record("api", VALUE, { surrogate })]));
    const outcome = transform.inbound(`${surrogate} ${surrogate}`);
    expect(outcome.dangling).toEqual([]);
    expect(outcome.text).toBe(`${VALUE} ${VALUE}`);
    expect(outcome.replacements).toBe(2);
  });

  it("leaves plain text untouched", () => {
    const transform = createTransform(snapshot([record("api", VALUE)]));
    const text = "echo hello | grep sec_";
    const outcome = transform.inbound(text);
    expect(outcome.text).toBe(text);
    expect(outcome.replacements).toBe(0);
    expect(outcome.dangling).toEqual([]);
  });
});

describe("createTransform safety", () => {
  it("never throws on an empty vault or odd text", () => {
    const transform = createTransform(snapshot([]));
    for (const text of ["", " ", "\u0000\u0001", "sec_", "😀", "a".repeat(10_000)]) {
      expect(transform.outbound(text)).toMatchObject({ text, replacements: 0 });
      expect(transform.inbound(text)).toMatchObject({ text, replacements: 0, dangling: [] });
    }
  });
});
