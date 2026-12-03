import { describe, expect, it } from "vitest";
import { buildAutomaton } from "../../src/core/engine/ac.js";
import type { Needle, NeedleMatch } from "../../src/core/types.js";

function needle(text: string, replacement = "[masked]"): Needle {
  return { text, kind: "value", secret: text, outbound: true, replacement };
}

function describeMatches(matches: readonly NeedleMatch[]): string[] {
  return matches.map((match) => `${match.start}:${match.end}:${match.needle.text}`).sort();
}

/** mulberry32: deterministic, so the perf corpus is the same on every run. */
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

describe("buildAutomaton", () => {
  it("reports every needle ending at every position, including overlaps", () => {
    const automaton = buildAutomaton([needle("he"), needle("she"), needle("his"), needle("hers")]);
    expect(describeMatches(automaton.find("ushers"))).toEqual(["1:4:she", "2:4:he", "2:6:hers"]);
  });

  it("reports nested repetitions that end at the same position", () => {
    const automaton = buildAutomaton([needle("a"), needle("aa"), needle("aaa")]);
    const matches = automaton.find("aaaa");
    const count = (text: string) => matches.filter((match) => match.needle.text === text).length;
    expect(count("a")).toBe(4);
    expect(count("aa")).toBe(3);
    expect(count("aaa")).toBe(2);
    expect(matches).toHaveLength(9);
  });

  it("finds a needle that is a suffix of another", () => {
    const automaton = buildAutomaton([needle("123456789"), needle("abc123456789")]);
    expect(describeMatches(automaton.find("xabc123456789y"))).toEqual([
      "1:13:abc123456789",
      "4:13:123456789",
    ]);
  });

  it("drops empty needles instead of matching everywhere", () => {
    expect(buildAutomaton([needle(""), needle("x")]).find("xyx")).toHaveLength(2);
  });

  it("keeps the first needle for a duplicated text", () => {
    const automaton = buildAutomaton([needle("dup", "first"), needle("dup", "second")]);
    const matches = automaton.find("dup dup");
    expect(matches).toHaveLength(2);
    expect(matches[0]!.needle.replacement).toBe("first");
  });

  it("finds nothing when there are no needles or no text", () => {
    expect(buildAutomaton([]).find("anything")).toEqual([]);
    expect(buildAutomaton([needle("anything")]).find("")).toEqual([]);
  });

  it("scans 1 MB against 5000 needles within a linear-time budget", () => {
    const random = mulberry32(0x5ec2e7);
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    const needles: Needle[] = [];
    for (let i = 0; i < 5000; i += 1) {
      // Fixed length and a unique prefix, so no needle is a substring of another
      // and the expected match count is exactly the number of plantings.
      let text = `k${i.toString(36).padStart(4, "0")}`;
      while (text.length < 18) text += alphabet.charAt(Math.floor(random() * alphabet.length));
      needles.push(needle(text));
    }

    // Filler is words with spaces: an 18-character needle without a space cannot
    // occur inside it, so every match in the haystack is one we planted.
    const filler =
      "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore ";
    const plants: string[] = [];
    for (let i = 0; i < 5000; i += 1) plants.push(needles[i]!.text);
    for (let i = 0; i < 1000; i += 1) plants.push(needles[0]!.text);

    const parts: string[] = [];
    let length = 0;
    let planted = 0;
    while (length < 1_000_000 || planted < plants.length) {
      parts.push(filler);
      length += filler.length;
      if (planted < plants.length) {
        parts.push(plants[planted]!);
        length += plants[planted]!.length;
        planted += 1;
      }
    }
    const haystack = parts.join("");

    const automaton = buildAutomaton(needles);
    const started = performance.now();
    const matches = automaton.find(haystack);
    const elapsed = performance.now() - started;

    expect(matches).toHaveLength(plants.length);
    expect(elapsed).toBeLessThan(2000);
    console.info(
      `ac: ${plants.length} matches over ${(haystack.length / 1e6).toFixed(2)} MB ` +
        `with ${needles.length} needles in ${elapsed.toFixed(1)} ms`,
    );
  });
});
