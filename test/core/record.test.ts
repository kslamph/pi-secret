import { describe, expect, it } from "vitest";
import { RealValue } from "../../src/core/types.js";
import {
  applyRotation,
  assertUsableValue,
  assertValueUnused,
  deserializeRecord,
  makeRecord,
  serializeRecord,
  validateName,
} from "../../src/core/record.js";

const STRONG = "github_pat_11ABCDEFG0123456789abcdefghij";

function value(plain: string): RealValue {
  return RealValue.of(plain);
}

describe("validateName", () => {
  it("accepts the documented shape", () => {
    expect(() => validateName("github_pat")).not.toThrow();
    expect(() => validateName("a")).not.toThrow();
    expect(() => validateName("a".repeat(64))).not.toThrow();
    expect(() => validateName("Mixed-Case_9")).not.toThrow();
  });

  it("rejects bad shapes with a fixed message", () => {
    for (const bad of ["", "1abc", "-flag", "_x", "has space", "dot.name", "@retired", "a".repeat(65)]) {
      expect(() => validateName(bad)).toThrow(/Invalid secret name/);
    }
  });
});

describe("names are case-insensitive", () => {
  it("stores any case as uppercase", () => {
    expect(makeRecord({ name: "cLOUDflare-Acct_1", value: value(STRONG) }, []).name).toBe("CLOUDFLARE-ACCT_1");
  });

  it("refuses a name that differs from an existing one only by case", () => {
    const first = makeRecord({ name: "aws-key", value: value(STRONG) }, []);
    expect(() => makeRecord({ name: "AWS-Key", value: value(STRONG + "2") }, [first])).toThrow(
      /Secret name "AWS-KEY" already exists/,
    );
  });
});

describe("makeRecord", () => {
  it("builds the documented record", () => {
    const record = makeRecord({ name: "github", value: value(STRONG), env: "GH_TOKEN" }, []);
    expect(record.name).toBe("GITHUB");
    expect(record.kind).toBe("opaque");
    expect(record.id).toMatch(/^[0-9a-hjkmnp-tv-z]{26}$/);
    expect(record.substitute.surrogate).toMatch(/^sec_[0-9a-hjkmnp-tv-z]{26}$/);
    expect(record.substitute.mode).toBe("synthetic");
    expect(record.substitute.weak).toBe(false);
    expect(record.usage.env).toBe("GH_TOKEN");
    expect(record.scope.paths).toEqual(["~"]);
    expect(record.retired).toEqual([]);
    expect(Number.isNaN(Date.parse(record.created_at))).toBe(false);
  });

  it("marks a short or low-entropy value weak", () => {
    expect(makeRecord({ name: "pg", value: value("postgres") }, []).substitute.weak).toBe(true);
    expect(makeRecord({ name: "gh", value: value(STRONG) }, []).substitute.weak).toBe(false);
  });

  it("refuses empty, oversized and whitespace values", () => {
    expect(() => makeRecord({ name: "a", value: value("") }, [])).toThrow(/empty/);
    expect(() =>
      makeRecord({ name: "a", value: value("x".repeat(64 * 1024 + 1)) }, []),
    ).toThrow(/64 KiB/);
    expect(() => makeRecord({ name: "a", value: value("abc def") }, [])).toThrow(/whitespace/);
    expect(() => makeRecord({ name: "a", value: value("abc\ndef") }, [])).toThrow(/whitespace/);
    expect(() => makeRecord({ name: "a", value: value("abc\tdef") }, [])).toThrow(/whitespace/);
  });

  it("refuses a duplicate name", () => {
    const first = makeRecord({ name: "one", value: value(STRONG) }, []);
    expect(() => makeRecord({ name: "one", value: value(STRONG + "2") }, [first])).toThrow(
      /already exists/,
    );
  });

  it("refuses a duplicate value, including a retired one", () => {
    const first = makeRecord({ name: "one", value: value(STRONG) }, []);
    expect(() => makeRecord({ name: "two", value: value(STRONG) }, [first])).toThrow(
      /already stored as "ONE"/,
    );

    const rotated = applyRotation(first, value(STRONG + "next"));
    expect(() => makeRecord({ name: "two", value: value(STRONG) }, [rotated])).toThrow(
      /already stored as "ONE"/,
    );
  });

  it("refuses shape mode for a weak value", () => {
    expect(() =>
      makeRecord({ name: "pg", value: value("postgres"), mode: "shape" }, []),
    ).toThrow(/weak/);
    expect(() =>
      makeRecord({ name: "pg", value: value("postgres"), mode: "synthetic" }, []),
    ).not.toThrow();
  });
});

describe("value assertions", () => {
  it("reports weak without returning the plaintext", () => {
    expect(assertUsableValue(value(STRONG)).weak).toBe(false);
    expect(assertUsableValue(value("postgres")).weak).toBe(true);
  });

  it("detects a value used as a retired needle", () => {
    const record = makeRecord({ name: "one", value: value(STRONG) }, []);
    const rotated = applyRotation(record, value(STRONG + "next"));
    expect(() => assertValueUnused(value(STRONG), [rotated])).toThrow(/already stored/);
  });
});

describe("serialization", () => {
  it("round-trips values through base64", () => {
    const record = makeRecord({ name: "github", value: value(STRONG), env: "GH_TOKEN" }, []);
    const rotated = applyRotation(record, value(STRONG + "next"));
    const json = serializeRecord(rotated);

    expect(json.value).toBe(Buffer.from(STRONG + "next", "utf8").toString("base64"));
    expect(json.retired).toEqual([Buffer.from(STRONG, "utf8").toString("base64")]);
    expect(JSON.stringify(json)).not.toContain(STRONG);

    const back = deserializeRecord(json);
    expect(back.value.equals(rotated.value)).toBe(true);
    expect(back.retired[0]!.equals(record.value)).toBe(true);
    expect(back.name).toBe("GITHUB");
    expect(back.usage.env).toBe("GH_TOKEN");
    expect(back.substitute).toEqual(rotated.substitute);
  });

  it("reads a lowercase name from an older vault as uppercase; tombstones keep theirs", () => {
    const record = makeRecord({ name: "github", value: value(STRONG) }, []);
    const legacy = { ...serializeRecord(record), name: "github" };
    expect(deserializeRecord(legacy).name).toBe("GITHUB");
    const tomb = { ...serializeRecord(record), name: "@retired:abc" };
    expect(deserializeRecord(tomb).name).toBe("@retired:abc");
  });

  it("rejects a malformed record with a fixed message", () => {
    expect(() => deserializeRecord({})).toThrow(/Corrupt vault/);
    expect(() => deserializeRecord(null)).toThrow(/Corrupt vault/);
    expect(() => deserializeRecord({ ...serializeRecord(makeRecord({ name: "a", value: value(STRONG) }, [])), kind: "other" })).toThrow(
      /Corrupt vault/,
    );
  });
});

describe("applyRotation", () => {
  it("moves the old value into retired and caps at 8", () => {
    let record = makeRecord({ name: "rot", value: value(`v0${"a".repeat(20)}`) }, []);
    for (let i = 1; i <= 10; i += 1) {
      record = applyRotation(record, value(`v${i}${"a".repeat(20)}`));
    }
    expect(record.retired.length).toBe(8);
    expect(record.value.reveal()).toBe(`v10${"a".repeat(20)}`);
    expect(record.retired[0]!.reveal()).toBe(`v2${"a".repeat(20)}`);
  });

  it("keeps id, name and surrogate", () => {
    const record = makeRecord({ name: "rot", value: value(STRONG) }, []);
    const next = applyRotation(record, value(STRONG + "2"));
    expect(next.id).toBe(record.id);
    expect(next.name).toBe(record.name);
    expect(next.substitute.surrogate).toBe(record.substitute.surrogate);
  });
});
