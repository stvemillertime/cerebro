// Noise hints per pattern: length, atom quality (YARA-X needs ≥ 4 fixed bytes in a row to
// scan fast), entropy, and whether the plaintext is a common token. A heuristic, not a
// measurement: `cerebro hunt` (Phase 5) measures real hit counts.
import type { HexToken, Pattern } from './ir.ts';

export type Quality = 'weak' | 'ok' | 'good';

export const QUALITIES: readonly Quality[] = ['weak', 'ok', 'good'];

export const qualityRank = (q: Quality) => QUALITIES.indexOf(q);

export interface NoiseScore {
  length: number;
  /** Longest run of fixed bytes (YARA-X atoms need ≥ 4 for a fast scan). */
  atom: number;
  uniqueBytes: number;
  /** Shannon entropy, bits per byte. */
  entropy: number;
  quality: Quality;
  reasons: string[];
}

/** Words that show up everywhere in benign files; a mutation of one is still noisy. */
const COMMON_TOKENS = new Set(
  (
    'about admin alert array begin bool buffer byte char class close code config const count data date debug default delete ' +
    'device double error event exit false file float format function handle header http https index info input install ' +
    'items key length line list load local log main memory message name null number object open option output page path ' +
    'print process public read result return root script search server service session size start state static status ' +
    'string system temp test text this time title true type update user value version void while window windows write'
  ).split(' '),
);

export function isCommonToken(plain: string): boolean {
  return COMMON_TOKENS.has(plain.trim().toLowerCase());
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

interface HexStats {
  /** Minimum bytes any instance occupies. */
  length: number;
  /** Fixed bytes of one representative instance, for entropy. */
  fixed: number[];
  /** Best atom anywhere inside. */
  atom: number;
  /** Fixed-byte runs touching the start and end, and whether the whole sequence is fixed. */
  lead: number;
  trail: number;
  allFixed: boolean;
}

/**
 * Alternation-aware: an alternation whose options are all fixed bytes continues the
 * surrounding run by its shortest option; any other alternation breaks the run, and
 * counts only the atom every option can supply (YARA-X needs one per option).
 */
function hexStats(tokens: HexToken[]): HexStats {
  const s: HexStats = { length: 0, fixed: [], atom: 0, lead: 0, trail: 0, allFixed: true };
  let run = 0;
  const extend = (n: number) => {
    run += n;
    if (s.allFixed) s.lead = run;
    s.atom = Math.max(s.atom, run);
  };
  const breakRun = () => {
    run = 0;
    s.allFixed = false;
  };
  for (const t of tokens) {
    if (t.t === 'byte') {
      s.length++;
      s.fixed.push(t.v);
      extend(1);
    } else if (t.t === 'masked') {
      s.length++;
      breakRun();
    } else if (t.t === 'jump') {
      s.length += t.min;
      breakRun();
    } else {
      const opts = t.options.map(hexStats);
      const min = Math.min(...opts.map((o) => o.length));
      s.length += min;
      s.fixed.push(...(opts[0]?.fixed ?? []));
      if (opts.every((o) => o.allFixed)) extend(min);
      else {
        // Runs can continue into each option's lead and out of its trail.
        s.atom = Math.max(s.atom, run + Math.min(...opts.map((o) => o.lead)), Math.min(...opts.map((o) => o.atom)));
        const allFixedBefore = s.allFixed;
        s.allFixed = false;
        if (allFixedBefore) s.lead = run + Math.min(...opts.map((o) => o.lead));
        run = Math.min(...opts.map((o) => o.trail));
        s.atom = Math.max(s.atom, run);
      }
    }
  }
  s.trail = run;
  return s;
}

/** `plain` is the input value the pattern was derived from, for the common-token check. */
export function score(p: Pattern, plain?: string): NoiseScore {
  let fixed: number[] = [];
  let atom = 0;
  let length = 0;
  if (p.kind === 'text') {
    fixed = Array.from(p.value);
    atom = length = p.value.length;
  } else if (p.kind === 'hex') {
    const s = hexStats(p.tokens);
    ({ fixed, atom, length } = s);
  } else {
    length = p.source.length;
  }
  const reasons: string[] = [];
  let quality: Quality = atom < 8 ? 'ok' : 'good';
  const weak = (why: string) => {
    reasons.push(why);
    quality = 'weak';
  };
  if (p.kind === 'regex') weak('regex pattern');
  if (atom < 4) weak(`only ${atom} fixed byte(s) in a row`);
  const h = entropy(fixed);
  if (fixed.length >= 4 && h < 1.5) weak(`low entropy (${h} bits/byte)`);
  if (plain !== undefined && isCommonToken(plain)) weak(`${JSON.stringify(plain.trim())} is a common token`);
  return { length, atom, uniqueBytes: new Set(fixed).size, entropy: h, quality, reasons };
}
