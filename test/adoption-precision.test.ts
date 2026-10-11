import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { scrubText } from "../src/scrub.ts";
import { vaultAdopter } from "../src/glue.ts";
import { Vault } from "../src/vault.ts";

/**
 * M3 — vault precision. A canary, not a unit test: it replays the session of 2026-10-11
 * that produced 40 vault entries, not one of them a credential.
 *
 * The masking bar and the ADMISSION bar are different decisions with opposite failure
 * costs, and until 2026-10-11 they shared one knob:
 *
 *  - MASKING is per-hit, ephemeral, and over-masking is tolerated: a wrong hit costs one
 *    ugly marker the user can see and can toggle off with `sec-file-reads`.
 *  - ADOPTION is persistent and state-mutating. An entry added here (a) arms the value
 *    pass to rewrite that string in every later tool result, and (b) arms ref expansion
 *    to substitute a live value wherever the agent later types a colliding name. That
 *    second effect is not cosmetic: in the measured session a placeholder typed into a
 *    test file arrived IN THE FILE as a different live vault value, and two `edit` calls
 *    were refused outright.
 *
 * So admission gets its own bar — a credential bar — at the single choke point every
 * outbound surface shares (`vaultAdopter`).
 */

/** Characters no credential carries and most code fragments do. `=` counts only as base64 padding. */
const CODE_PUNCT = /[\s\\`{}()<>|;&*?!'"=$]/;

/** Every value measured being adopted out of this repository's own source, 2026-10-11. */
const JUNK_FROM_SOURCE = [
  "stored", // pi-secret's own notification line
  "string", // a TypeScript type annotation
  "tokenForm(value);", // a call site
  "`" + "{{sec:token-5}}`", // the ref template literal
  "AWS_SECRET" + "_ACCESS_KEY={{sec:access_key}}", // a comment's doc example
  "api_key" + "=wJalrXUt*)", // ditto
  "cachedTokens" + "={{sec:tokens}}Tokens={{sec:tokens-2}}", // one minified assignment run
  "useMaxTokens" + "===t?n?e:l?n?g?t?h", // a minified boolean expression
];

/** Values a credential file really contains. These must keep working: the prompt promises it. */
const REAL_CREDENTIALS = [
  { key: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY" },
  { key: "api_key", value: "Zq4mT7pR2wKd9vNxL3bH5jC8" },
  { key: "password", value: "postgres://admin:" + "s3cr3tPassw0rd!@db.internal:5432/app" },
  { key: "SESSION_TOKEN", value: "c2hvd2Jhc2U" + "QmFzZTY0RW5jb2RlZFZhbHVl" }, // base64, padded
];

const GENERIC = "{{" + "sec:redacted" + "}}";

function vault() {
  return new Vault("t");
}

/** Scrub one text with the real adopter wired up, as every outbound surface does. */
function adoptAll(text: string) {
  const v = vault();
  const names: string[] = [];
  const out = scrubText(text, v, { shapes: true, adopt: vaultAdopter(v, (n) => names.push(n)) });
  return { v, names, text: out.text };
}

describe("the vault admits credentials, not code", () => {
  it("refuses admission to every value measured being adopted out of source code", () => {
    const v = vault();
    const adopt = vaultAdopter(v);
    const admitted: string[] = [];
    for (const junk of JUNK_FROM_SOURCE) {
      // Kinds are the ones the measured session actually produced: mostly the KV rule, and
      // two anchored formats from comments. Both are judged, because "it had our prefix"
      // is the only thing a doc example proves.
      for (const kind of ["kv", "provider"] as const) {
        const name = adopt({ value: junk, kind, key: "token", hint: "slack" });
        if (name !== undefined) admitted.push(`${kind}:${junk.slice(0, 12)}`);
      }
    }
    expect(admitted).toEqual([]);
    expect(v.size()).toBe(0);
  });

  it("keeps admitting the credentials a credential file really contains", () => {
    for (const { key, value } of REAL_CREDENTIALS) {
      const v = vault();
      const name = vaultAdopter(v)({ value, kind: "kv", key });
      expect({ key, name }).toEqual({ key, name: key.toLowerCase() });
      // The ref must be USABLE, not merely present: that is the flow the system prompt
      // promises on every turn ("the value is stored for this session").
      expect(v.resolve(name!)).toBe(value);
    }
  });

  it("never re-degrades a value the user or an earlier pass already vouched for", () => {
    // Admission is checked AFTER the existing-value lookup, so a name stays stable for
    // the rest of the session even if the value would not pass the bar today.
    const v = vault();
    v.add("legacy", "kept-value-abcdefgh", "prompt");
    const r = scrubText("password=" + "kept-value-abcdefgh", v, { shapes: true, adopt: vaultAdopter(v) });
    expect(r.text).toContain("{{sec:legacy}}");
    expect(v.size()).toBe(1);
  });

  it("a keyed junk line is still masked even though it is no longer adopted", () => {
    // The direction we protect: refusing admission must never mean "left in the clear".
    // The value here deliberately does NOT start with a ref, because the KV rule's own
    // `(?!)` lookahead exempts ref-shaped values from masking (Req 12) — such a fixture
    // would make this assertion vacuous.
    const junk = "cachedTokens" + "=vv8Ju2mQ,91xZ:aa";
    const r = adoptAll(junk);
    expect(r.names).toEqual([]);
    expect(r.text).toBe("cachedTokens" + "=" + GENERIC);
  });

  it("nothing code-shaped from this repository's own source reaches the vault", () => {
    // The corpus gate: whatever the rules are today, no entry minted from our own
    // TypeScript may carry a character a credential does not.
    const files = readdirSync("src").filter((f) => f.endsWith(".ts")).map((f) => `src/${f}`);
    const offenders: string[] = [];
    for (const file of files) {
      const r = adoptAll(readFileSync(file, "utf8"));
      for (const name of r.names) {
        const value = r.v.resolve(name) ?? "";
        if (CODE_PUNCT.test(value.replace(/=+$/, ""))) offenders.push(`${file} -> sec:${name} len ${value.length}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("a planted real credential is admitted even inside a code-shaped file", () => {
    // The corpus gate above is only meaningful if the bar has not simply been tightened
    // until nothing is admitted. One real credential must still get in.
    const src = readFileSync("src/scrub.ts", "utf8");
    const planted = REAL_CREDENTIALS[0]!.value;
    const r = adoptAll(`${src}\n  const k = { "api_key": "${planted}" };\n`);
    expect(r.names).toContain("api_key");
    expect(r.v.resolve("api_key")).toBe(planted);
  });
});