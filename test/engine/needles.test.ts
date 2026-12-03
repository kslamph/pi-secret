import { describe, expect, it } from "vitest";
import {
  ENCODINGS,
  KEYFILE_PLACEHOLDER,
  buildInboundNeedles,
  buildOutboundNeedles,
  weakNames,
} from "../../src/core/engine/needles.js";
import { generateSurrogate, isWeakValue } from "../../src/core/surrogates.js";
import { RealValue } from "../../src/core/types.js";
import type { SecretRecord, VaultSnapshot } from "../../src/core/types.js";

/** Non-weak (26 chars, mixed classes) and its base64 uses both `+` and `/`. */
const VALUE = "Abc123>>>???xyz789012345678";
/** 7 characters: the vault would mark this weak; here the flag is explicit. */
const SHORT_VALUE = "PAYLOAD";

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

describe("ENCODINGS", () => {
  it("exposes exactly the contract ids", () => {
    expect(ENCODINGS.map((candidate) => candidate.id)).toEqual([
      "b64",
      "b64-nopad",
      "b64url",
      "b64url-nopad",
      "b64-off1",
      "b64-off2",
      "b64url-off1",
      "b64url-off2",
      "hex",
      "hex-upper",
      "uri",
      "uri-plus",
      "json",
    ]);
  });

  it("implements each transform", () => {
    expect(encoding("b64").apply("abc")).toBe("YWJj");
    expect(encoding("b64-nopad").apply("ab")).toBe("YWI");
    expect(encoding("b64url").apply("???>>>")).toBe("Pz8_Pj4-");
    expect(encoding("b64url-nopad").apply("??")).toBe("Pz8");
    expect(encoding("hex").apply("z")).toBe("7a");
    expect(encoding("hex-upper").apply("z")).toBe("7A");
    expect(encoding("uri").apply("a b&c")).toBe("a%20b%26c");
    expect(encoding("uri-plus").apply("a b&c")).toBe("a+b%26c");
    expect(encoding("json").apply('a"b\nc')).toBe('a\\"b\\nc');
  });

  it("derives the invariant fragment of a value embedded at each byte offset", () => {
    for (const offset of [1, 2] as const) {
      const fragment = encoding(`b64-off${offset}`).apply(SHORT_VALUE);
      expect(fragment.length).toBeGreaterThan(0);
      // No following byte: the value ends the run.
      expect(Buffer.from("x".repeat(offset) + SHORT_VALUE).toString("base64")).toContain(fragment);
      // With a following byte, the trailing boundary character changes and must
      // not be part of the fragment.
      expect(Buffer.from("x".repeat(offset) + SHORT_VALUE + "y").toString("base64")).toContain(
        fragment,
      );
    }
    for (const offset of [1, 2] as const) {
      const fragment = encoding(`b64url-off${offset}`).apply(SHORT_VALUE);
      expect(
        Buffer.from("x".repeat(offset) + SHORT_VALUE + "y").toString("base64url"),
      ).toContain(fragment);
    }
  });

  it("catches a value inside a larger blob at its real alignment", () => {
    // `user:` is 5 bytes, so the value starts 2 bytes into a 3-byte group.
    const blob = Buffer.from(`user:${SHORT_VALUE}`).toString("base64");
    expect(blob).toBe("dXNlcjpQQVlMT0FE");
    expect(blob).toContain(encoding("b64-off2").apply(SHORT_VALUE));
    expect(blob).not.toContain(SHORT_VALUE);
  });
});

describe("buildOutboundNeedles", () => {
  it("covers the value, retired values, every encoding and the surrogate itself", () => {
    const surrogate = generateSurrogate();
    const retired = "fedcba9876543210fedcba9876543210";
    const needles = buildOutboundNeedles(snapshot([record("api", VALUE, { surrogate, retired: [retired] })]));
    const index = new Map(needles.map((needle) => [needle.text, needle]));

    expect(index.get(VALUE)?.kind).toBe("value");
    expect(index.get(VALUE)?.replacement).toBe(surrogate);
    expect(index.get(retired)?.kind).toBe("retired");
    expect(index.get(retired)?.replacement).toBe(surrogate);
    expect(index.get(surrogate)?.kind).toBe("surrogate");
    expect(index.get(surrogate)?.replacement).toBe(surrogate);
    expect(needles.every((needle) => needle.outbound)).toBe(true);
    expect(needles.every((needle) => needle.secret === "api")).toBe(true);

    // Every derived form is present, and its replacement is the same encoding of
    // the surrogate. Forms that spell an earlier needle's text are collapsed by
    // the first-wins rule, so only non-colliding ones can be asserted strictly.
    const texts = ENCODINGS.map((candidate) => candidate.apply(VALUE));
    expect(isWeakValue(VALUE)).toBe(false);
    for (const [position, candidate] of ENCODINGS.entries()) {
      const text = texts[position]!;
      const needle = index.get(text);
      expect(needle, candidate.id).toBeDefined();
      const collides = text === VALUE || texts.some((other, i) => i < position && other === text);
      if (!collides) {
        expect(needle?.kind, candidate.id).toBe("encoding");
        expect(needle?.replacement, candidate.id).toBe(candidate.apply(surrogate));
      }
    }
    // A value whose base64 uses `+` and `/` keeps the std and url forms distinct.
    expect(index.has(encoding("b64").apply(VALUE))).toBe(true);
    expect(encoding("b64").apply(VALUE)).not.toBe(encoding("b64url").apply(VALUE));
    expect(encoding("b64-off1").apply(VALUE)).not.toBe(encoding("b64url-off1").apply(VALUE));
  });

  it("gives a weak value no derived forms", () => {
    const needles = buildOutboundNeedles(snapshot([record("short", "abc123", { weak: true })]));
    expect(needles.map((needle) => needle.kind)).toEqual(["value", "surrogate"]);
  });

  it("masks keyfile bytes and their encodings with a fixed placeholder", () => {
    const key = "0123456789abcdef0123456789abcdef";
    const needles = buildOutboundNeedles(snapshot([], [key]));
    const index = new Map(needles.map((needle) => [needle.text, needle]));

    for (const text of [key, Buffer.from(key).toString("base64"), Buffer.from(key).toString("hex")]) {
      expect(index.get(text)?.kind).toBe("keyfile");
      expect(index.get(text)?.secret).toBe("@keyfile");
      expect(index.get(text)?.replacement).toBe(KEYFILE_PLACEHOLDER);
      expect(index.get(text)?.replacement).not.toContain(key);
    }
  });

  it("deduplicates by text, keeping the first, and skips empty texts", () => {
    const first = record("first", VALUE);
    const second = record("second", VALUE);
    const empty = record("empty", "");
    const needles = buildOutboundNeedles(snapshot([first, second, empty]));

    const valueNeedles = needles.filter((needle) => needle.text === VALUE);
    expect(valueNeedles).toHaveLength(1);
    expect(valueNeedles[0]?.secret).toBe("first");
    expect(needles.every((needle) => needle.text.length > 0)).toBe(true);
    expect(new Set(needles.map((needle) => needle.text)).size).toBe(needles.length);
  });
});

describe("buildInboundNeedles", () => {
  it("contains surrogates only, mapping to the current value", () => {
    const surrogate = generateSurrogate();
    const needles = buildInboundNeedles(
      snapshot([record("api", VALUE, { surrogate, retired: ["fedcba9876543210fedcba9876543210"] })]),
    );

    expect(needles).toHaveLength(1);
    expect(needles[0]?.text).toBe(surrogate);
    expect(needles[0]?.kind).toBe("surrogate");
    expect(needles[0]?.outbound).toBe(false);
    expect(needles[0]?.replacement).toBe(VALUE);
  });

  it("never contains a retired value or a keyfile", () => {
    const needles = buildInboundNeedles(
      snapshot([record("api", VALUE, { retired: ["fedcba9876543210fedcba9876543210"] })], [
        "0123456789abcdef0123456789abcdef",
      ]),
    );
    expect(needles.some((needle) => needle.replacement === "fedcba9876543210fedcba9876543210")).toBe(
      false,
    );
    expect(needles.some((needle) => needle.text.startsWith("0123456789abcdef"))).toBe(false);
  });
});

describe("weakNames", () => {
  it("reports exactly the weak records", () => {
    const names = weakNames(
      snapshot([
        record("short", "abc123", { weak: true }),
        record("api", VALUE),
        record("other", "abc124", { weak: true }),
      ]),
    );
    expect([...names].sort()).toEqual(["other", "short"]);
  });
});
