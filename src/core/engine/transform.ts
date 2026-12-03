/**
 * The substitution engine (spec §7).
 *
 * Matching rule, in the order it is implemented:
 *
 *  1. collect *all* matches (Aho-Corasick, overlapping included);
 *  2. drop weak-value matches that are not token-bounded;
 *  3. mask the *union* of the spans, so two secrets where one is a suffix of the
 *     other cannot partially leak;
 *  4. label each merged span with its longest covering needle;
 *  5. rebuild the string once, from the original text. The produced text is
 *     never re-scanned — a replacement is a surrogate, and a second pass over it
 *     would be a rewrite of our own output.
 *
 * Pure: the automatons are built from the snapshot at construction, and nothing
 * else is captured.
 */

import { SURROGATE_TOKEN, nearestSurrogate } from "../surrogates.js";
import type {
  DanglingToken,
  NeedleMatch,
  Span,
  TextTransform,
  TransformOutcome,
  VaultSnapshot,
} from "../types.js";
import { buildAutomaton } from "./ac.js";
import { buildInboundNeedles, buildOutboundNeedles, weakNames } from "./needles.js";

const ALNUM = /[A-Za-z0-9]/;

/**
 * `[A-Za-z0-9]` on both sides means "part of a longer word". A weak value
 * (`admin`, `postgres`) may only be masked when it stands alone, because the
 * same characters occur inside ordinary words.
 */
function tokenBounded(text: string, start: number, end: number): boolean {
  if (start > 0 && ALNUM.test(text[start - 1]!)) return false;
  if (end < text.length && ALNUM.test(text[end]!)) return false;
  return true;
}

/**
 * Union of the match spans. `next.start < current.end` is overlap: touching
 * spans stay separate, so `abc` + `def` in `abcdef` are two replacements.
 */
export function mergeSpans(matches: readonly NeedleMatch[]): readonly Span[] {
  if (matches.length === 0) return [];

  // Longest first within a start, so a tie keeps the earliest *and* longest
  // match as the label (the sweep only replaces the label on a strict increase).
  const sorted = [...matches].sort(
    (a, b) => a.start - b.start || b.end - b.start - (a.end - a.start),
  );

  const first = sorted[0]!;
  const spans: Span[] = [];
  let start = first.start;
  let end = first.end;
  let label = first.needle;

  for (let i = 1; i < sorted.length; i += 1) {
    const match = sorted[i]!;
    if (match.start < end) {
      if (match.end > end) end = match.end;
      if (match.end - match.start > label.text.length) label = match.needle;
    } else {
      spans.push({ start, end, label });
      start = match.start;
      end = match.end;
      label = match.needle;
    }
  }
  spans.push({ start, end, label });

  return spans;
}

/** One linear rebuild: original text outside the spans, replacement inside. */
function rebuild(text: string, spans: readonly Span[]): string {
  let out = "";
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) out += text.slice(cursor, span.start);
    out += span.label.replacement;
    cursor = span.end;
  }
  if (cursor < text.length) out += text.slice(cursor);
  return out;
}

export function createTransform(snapshot: VaultSnapshot): TextTransform {
  const outboundAutomaton = buildAutomaton(buildOutboundNeedles(snapshot));
  const inboundAutomaton = buildAutomaton(buildInboundNeedles(snapshot));
  const weak = weakNames(snapshot);
  const known = new Set(snapshot.records.map((record) => record.substitute.surrogate));

  return {
    outbound(text: string): TransformOutcome {
      const kept: NeedleMatch[] = [];
      for (const match of outboundAutomaton.find(text)) {
        // Surrogate identity needles are exempt: their whole job is to win the
        // span and render themselves, and their record may well be weak.
        if (
          match.needle.kind !== "surrogate" &&
          weak.has(match.needle.secret) &&
          !tokenBounded(text, match.start, match.end)
        ) {
          continue;
        }
        kept.push(match);
      }
      const spans = mergeSpans(kept);
      return { text: rebuild(text, spans), replacements: spans.length, dangling: [] };
    },

    inbound(text: string): TransformOutcome {
      const spans = mergeSpans(inboundAutomaton.find(text));
      const dangling: DanglingToken[] = [];
      const reported = new Set<string>();

      // Scan the ORIGINAL text: a token that no record owns is either a
      // checksum-mangled surrogate or one from another vault/machine. Both mean
      // the exec command cannot be honoured, so the caller must refuse.
      for (const match of text.matchAll(SURROGATE_TOKEN)) {
        const token = match[0];
        if (known.has(token) || reported.has(token)) continue;
        reported.add(token);
        dangling.push({ token, hint: nearestSurrogate(token, snapshot.records)?.name ?? null });
      }

      return { text: rebuild(text, spans), replacements: spans.length, dangling };
    },
  };
}
