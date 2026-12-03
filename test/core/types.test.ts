import { describe, expect, it } from "vitest";
import { makeRecord } from "../../src/core/record.js";
import { RealValue } from "../../src/core/types.js";

const PLAIN = "ghp_super_secret_value_1234567890";

describe("RealValue", () => {
  it("redacts JSON, template literals and String()", () => {
    const value = RealValue.of(PLAIN);
    const rendered = [JSON.stringify({ value }), `${value}`, String(value)];
    for (const text of rendered) {
      expect(text).toContain("[redacted]");
      expect(text).not.toContain(PLAIN);
    }
    expect(value.reveal()).toBe(PLAIN);
  });

  it("keeps a whole record opaque under JSON.stringify", () => {
    const record = makeRecord({ name: "gh", value: RealValue.of(PLAIN) }, []);
    const text = JSON.stringify(record);
    expect(text).toContain("[redacted]");
    expect(text).not.toContain(PLAIN);
  });
});
