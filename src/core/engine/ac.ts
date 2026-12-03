/**
 * Aho-Corasick over UTF-16 code units — in-house, no dependency.
 *
 * The engine needs *every* occurrence of *every* needle, including overlapping
 * ones (spec §7 "collect all matches"). A left-to-right scan with
 * `indexOf` per needle is O(needles × text); the whole point of the automaton is
 * that a vault with thousands of derived encodings still costs O(text + matches).
 *
 * Matching is on code units, not code points or bytes: needle and text come from
 * the same JS string, so this is exactly `String.prototype.indexOf` semantics and
 * cannot split a surrogate pair differently on the two sides.
 *
 * A zero-length needle is dropped by the caller contract: it would match at every
 * position and mask the whole text.
 */

import type { Automaton, Needle, NeedleMatch } from "../types.js";

const ROOT = 0;
/** "no link" marker for `dict` (Int32Array default 0 would alias the root). */
const NONE = -1;

export function buildAutomaton(needles: readonly Needle[]): Automaton {
  const patterns: Needle[] = [];
  const children: Map<number, number>[] = [new Map()];
  /** Indices into `patterns` of the needles that end at this node. */
  const terminal: number[][] = [[]];
  const seen = new Set<string>();

  for (const needle of needles) {
    const text = needle.text;
    // Empty patterns would match everywhere; duplicate texts would report the
    // same span twice and make `replacements` a lie.
    if (text.length === 0 || seen.has(text)) continue;
    seen.add(text);

    const index = patterns.length;
    patterns.push(needle);
    let node = ROOT;
    for (let i = 0; i < text.length; i += 1) {
      const unit = text.charCodeAt(i);
      let next = children[node]!.get(unit);
      if (next === undefined) {
        next = children.length;
        children.push(new Map());
        terminal.push([]);
        children[node]!.set(unit, next);
      }
      node = next;
    }
    terminal[node]!.push(index);
  }

  /** Longest proper suffix of the path to this node that is also a prefix. */
  const fail = new Int32Array(children.length);
  /** Nearest `fail`-chain ancestor with a match of its own, or NONE. */
  const dict = new Int32Array(children.length).fill(NONE);

  // Breadth-first, so a node's failure link is always resolved before its
  // children need it.
  const queue: number[] = [];
  for (const child of children[ROOT]!.values()) {
    fail[child] = ROOT;
    dict[child] = NONE;
    queue.push(child);
  }
  for (let head = 0; head < queue.length; head += 1) {
    const node = queue[head]!;
    for (const [unit, child] of children[node]!) {
      let back = fail[node]!;
      while (back !== ROOT && !children[back]!.has(unit)) back = fail[back]!;
      const target = children[back]!.get(unit) ?? ROOT;
      fail[child] = target;
      dict[child] = terminal[target]!.length > 0 ? target : dict[target]!;
      queue.push(child);
    }
  }

  return {
    find(text: string): readonly NeedleMatch[] {
      const matches: NeedleMatch[] = [];
      let node = ROOT;
      for (let i = 0; i < text.length; i += 1) {
        const unit = text.charCodeAt(i);
        while (node !== ROOT && !children[node]!.has(unit)) node = fail[node]!;
        node = children[node]!.get(unit) ?? ROOT;

        // Every pattern ending at i: this node's own, then the output links.
        let emit = terminal[node]!.length > 0 ? node : dict[node]!;
        while (emit !== NONE) {
          for (const index of terminal[emit]!) {
            const pattern = patterns[index]!;
            matches.push({
              start: i + 1 - pattern.text.length,
              end: i + 1,
              needle: pattern,
            });
          }
          emit = dict[emit]!;
        }
      }
      return matches;
    },
  };
}
