import { describe, expect, it } from "vitest";
import { createTransform } from "../../src/core/engine/transform.js";
import { generateSurrogate, isWeakValue } from "../../src/core/surrogates.js";
import { RealValue } from "../../src/core/types.js";
import type { SecretRecord, VaultSnapshot } from "../../src/core/types.js";

/**
 * Acceptance gate 6 (spec §13): 10 000 lines of ordinary text, code, JSON and CJK
 * must produce **zero** substitutions, with a weak entry present.
 *
 * This is the gate the rewrite exists for: the shape scanner it replaces rewrote
 * 1 in 32 tool results. A membership oracle must be silent on everything that is
 * not in the vault.
 */

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const WORDS = [
  "the", "config", "process", "returns", "value", "while", "socket", "buffer", "result", "stream",
  "request", "response", "handler", "session", "token", "header", "payload", "cluster", "replica",
  "queue", "worker", "deadline", "retry", "failure", "latency", "checkpoint", "snapshot", "segment",
  "pointer", "cursor", "operator", "registry", "manifest", "revision", "branch", "commit", "merge",
  "review", "comment", "thread", "window", "panel", "dialog", "button", "label", "input", "output",
  "format", "parser", "lexer",
];

const CJK =
  "的一是了我不人在他有这个上们来到时大地为子中你说生国年着就那和要她出也得里后自以会家可下而过天去能对小多然于心学么之都好看起发当没成只如事把还用第样道想作种开美总从无情己面最女但现前些所同日手又行意动方期它头经长儿回位分爱老因很给名法间斯知世什两次使身者被高已亲其进此话常与活正感";

const CODE_TEMPLATES: readonly ((a: string, b: string, n: number) => string)[] = [
  (a, b) => `const ${a} = await ${b}(${a});`,
  (a, b, n) => `if (${a} > ${n}) { return ${b}; }`,
  (a, b) => `export function ${a}(${b}: string): void {`,
  (a, b, n) => `logger.info("${a}", { ${b}: ${n} });`,
  (a, b, n) => `# ${a} --${b}=${n}`,
  (a, b) => `SELECT ${a} FROM ${b} WHERE id = $1;`,
];

function pick<T>(random: () => number, pool: readonly T[]): T {
  return pool[Math.floor(random() * pool.length)]!;
}

function proseLine(random: () => number): string {
  const words: string[] = [];
  const length = 6 + Math.floor(random() * 9);
  for (let i = 0; i < length; i += 1) words.push(pick(random, WORDS));
  return random() < 0.3 ? `${words.join(" ")}.` : words.join(" ");
}

function codeLine(random: () => number): string {
  const template = pick(random, CODE_TEMPLATES);
  return template(pick(random, WORDS), pick(random, WORDS), Math.floor(random() * 1000));
}

function jsonLine(random: () => number): string {
  const signature = Array.from({ length: 32 }, () =>
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".charAt(
      Math.floor(random() * 64),
    ),
  ).join("");
  return JSON.stringify({
    name: pick(random, WORDS),
    ok: random() < 0.5,
    count: Math.floor(random() * 1000),
    tags: [pick(random, WORDS), pick(random, WORDS)],
    signature,
  });
}

function cjkLine(random: () => number): string {
  let line = "";
  const length = 8 + Math.floor(random() * 20);
  for (let i = 0; i < length; i += 1) line += CJK.charAt(Math.floor(random() * CJK.length));
  return `${line}。`;
}

function randomValue(random: () => number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let value = "";
  for (let i = 0; i < 32; i += 1) value += alphabet.charAt(Math.floor(random() * alphabet.length));
  return value;
}

function record(name: string, value: string, weak: boolean): SecretRecord {
  return {
    id: `id-${name}`,
    name,
    kind: "opaque",
    value: RealValue.of(value),
    retired: [],
    substitute: { mode: "synthetic", surrogate: generateSurrogate(), weak },
    usage: {},
    scope: { paths: [] },
    created_at: "2026-11-26T00:00:00.000Z",
  };
}

describe("false-positive corpus", () => {
  it("makes zero substitutions in 10 000 lines of ordinary content", () => {
    const random = mulberry32(0x5ec2e7);
    const lines: string[] = [];
    for (let i = 0; i < 2500; i += 1) lines.push(proseLine(random));
    for (let i = 0; i < 2500; i += 1) lines.push(codeLine(random));
    for (let i = 0; i < 2500; i += 1) lines.push(jsonLine(random));
    for (let i = 0; i < 2500; i += 1) lines.push(cjkLine(random));
    const corpus = lines.join("\n");

    const secrets = Array.from({ length: 5 }, () => randomValue(random));
    // `onfig` occurs inside "config" in the corpus: the boundary rule must keep
    // it quiet. `q7z2x9` occurs nowhere.
    const snapshot: VaultSnapshot = {
      generation: 1,
      records: [
        ...secrets.map((value, i) => record(`secret${i}`, value, false)),
        record("suffix-weak", "onfig", true),
        record("absent-weak", "q7z2x9", true),
      ],
      keyMaterial: [],
    };

    expect(isWeakValue("onfig")).toBe(true);
    expect(isWeakValue("q7z2x9")).toBe(true);
    expect(corpus.length).toBeGreaterThan(100_000);
    expect(corpus).toContain("config");
    for (const secret of secrets) expect(corpus).not.toContain(secret);

    const transform = createTransform(snapshot);
    // Prove the needles are live, or "zero substitutions" would be vacuous: a
    // vaulted value is masked, and the weak suffix masks when it stands alone.
    expect(transform.outbound(`x ${secrets[0]} y`).replacements).toBe(1);
    expect(transform.outbound(" onfig ").replacements).toBe(1);

    const outcome = transform.outbound(corpus);
    expect(outcome.replacements).toBe(0);
    expect(outcome.text).toBe(corpus);
    expect(outcome.dangling).toEqual([]);
  });
});
