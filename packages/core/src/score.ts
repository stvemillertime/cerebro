// Noise hints per pattern. Phase 1 computes the raw metrics; quality thresholds are a first cut.
import type { Pattern } from './ir.ts';

export interface NoiseScore {
  length: number;
  /** Longest run of fixed bytes (YARA-X atoms need ≥ 4 for a fast scan). */
  atom: number;
  uniqueBytes: number;
  /** Shannon entropy, bits per byte. */
  entropy: number;
  quality: 'good' | 'ok' | 'weak';
  reasons: string[];
}

function entropy(bytes: number[]): number {
  if (bytes.length === 0) return 0;
  const counts = new Map<number, number>();
  for (const b of bytes) counts.set(b, (counts.get(b) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / bytes.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 100) / 100;
}

export function score(p: Pattern): NoiseScore {
  let fixed: number[] = [];
  let atom = 0;
  let length = 0;
  if (p.kind === 'text') {
    fixed = Array.from(p.value);
    atom = length = p.value.length;
  } else if (p.kind === 'hex') {
    let run = 0;
    for (const t of p.tokens) {
      if (t.t === 'byte') {
        fixed.push(t.v);
        run++;
        length++;
      } else {
        if (t.t === 'masked') length++;
        run = 0;
      }
      atom = Math.max(atom, run);
    }
  } else {
    length = p.source.length;
  }
  const reasons: string[] = [];
  if (p.kind === 'regex') reasons.push('regex pattern');
  if (atom < 4) reasons.push(`only ${atom} fixed byte(s) in a row`);
  const h = entropy(fixed);
  if (fixed.length >= 4 && h < 1.5) reasons.push(`low entropy (${h} bits/byte)`);
  const quality = p.kind === 'regex' || atom < 4 || (fixed.length >= 4 && h < 1.5) ? 'weak' : atom < 8 ? 'ok' : 'good';
  return { length, atom, uniqueBytes: new Set(fixed).size, entropy: h, quality, reasons };
}
