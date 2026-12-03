/**
 * Streaming outbound pass, shared by the CLI's `run` and the extension's
 * `user_bash` wrapper.
 *
 * A match can straddle a chunk boundary, so `maxNeedle - 1` characters are held
 * back. `safeCut` additionally moves the boundary before any match that ends at
 * or after it, so a weak value's token-boundary check and a merged span are
 * never evaluated against a truncated string. `flush` transforms the remainder.
 */

import { buildAutomaton } from "./engine/ac.js";
import { buildOutboundNeedles, longestNeedle } from "./engine/needles.js";
import { createTransform } from "./engine/transform.js";
import type { VaultSnapshot } from "./types.js";

export interface StreamScrubber {
  push(text: string): void;
  flush(): void;
}

export function createStreamScrubber(
  snapshot: VaultSnapshot,
  emit: (text: string) => void,
): StreamScrubber {
  const transform = createTransform(snapshot);
  const needles = buildOutboundNeedles(snapshot);
  const automaton = buildAutomaton(needles);
  const maxNeedle = Math.max(1, longestNeedle(snapshot));
  let pending = "";

  const safeCut = (text: string): number => {
    if (text.length <= maxNeedle - 1) return 0;
    let cut = text.length - (maxNeedle - 1);
    const matches = automaton.find(text);
    let changed = true;
    while (changed) {
      changed = false;
      for (const match of matches) {
        if (match.start < cut && match.end >= cut) {
          cut = match.start;
          changed = true;
        }
      }
    }
    return cut;
  };

  const drain = (): void => {
    const cut = safeCut(pending);
    if (cut <= 0) return;
    const chunk = pending.slice(0, cut);
    pending = pending.slice(cut);
    emit(transform.outbound(chunk).text);
  };

  return {
    push(text: string): void {
      if (text.length === 0) return;
      pending += text;
      drain();
    },
    flush(): void {
      if (pending.length === 0) return;
      const chunk = pending;
      pending = "";
      emit(transform.outbound(chunk).text);
    },
  };
}
