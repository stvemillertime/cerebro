// Planted samples: synthesize buffers that contain a pattern's encoded form, so a scan can
// prove each pattern matches what it claims. This is an independent reference encoder for
// the native modifiers (real base64 at every alignment, real XOR, real widening), so a
// renderer or modifier-folding bug shows up as a miss.
import type { HexToken, Pattern } from '../ir.ts';
import { getMod, hasMod } from '../ir.ts';
import { STD_B64, base64, concat, isAlpha, rng, widen } from '../bytes.ts';

type Rand = () => number;

const randInt = (r: Rand, lo: number, hi: number) => lo + Math.floor(r() * (hi - lo + 1));
const randBytes = (r: Rand, n: number) => Uint8Array.from({ length: n }, () => randInt(r, 0, 255));

function flipCase(bytes: Uint8Array, r: Rand): Uint8Array {
  return bytes.map((b) => (isAlpha(b) && r() < 0.5 ? b ^ 0x20 : b));
}

function hexInstance(tokens: HexToken[], r: Rand): Uint8Array {
  const parts: number[] = [];
  for (const t of tokens) {
    if (t.t === 'byte') parts.push(t.v);
    else if (t.t === 'masked') parts.push((t.v & t.mask) | (randInt(r, 0, 255) & ~t.mask & 0xff));
    else if (t.t === 'jump') parts.push(...randBytes(r, randInt(r, t.min, t.max ?? t.min + 4)));
    else parts.push(...hexInstance(t.options[randInt(r, 0, t.options.length - 1)]!, r));
  }
  return Uint8Array.from(parts);
}

export interface PlantedForm {
  /** What this form exercises, e.g. `wide+xor(0x41)` or `base64@1`. */
  label: string;
  bytes: Uint8Array;
  /** Byte that decodes to a non-alphanumeric delimiter (fullword padding). */
  pad?: number;
}

/** The encoded forms a pattern must match. Empty for regex (emitters supply samples). */
export function plantForms(p: Pattern, seed = 1): PlantedForm[] {
  const r = rng(seed);
  if (p.kind === 'hex') return [0, 1].map((i) => ({ label: `hex#${i}`, bytes: hexInstance(p.tokens, r) }));
  if (p.kind === 'regex') return [];

  const value = hasMod(p, 'nocase') ? flipCase(p.value, r) : p.value;
  const wide = hasMod(p, 'wide');
  const base: PlantedForm[] = [];
  if (!wide || hasMod(p, 'ascii')) base.push({ label: 'ascii', bytes: value });
  if (wide) base.push({ label: 'wide', bytes: widen(value) });

  const xor = getMod(p, 'xor');
  if (xor) {
    const keys = [...new Set([xor.min, xor.max, randInt(r, xor.min, xor.max)])];
    return base.flatMap((f) => keys.map((k) => ({ label: `${f.label}+xor(0x${k.toString(16)})`, bytes: f.bytes.map((b) => b ^ k), pad: k })));
  }

  const b64 = getMod(p, 'base64');
  const b64w = getMod(p, 'base64wide');
  if (b64 || b64w) {
    const forms: PlantedForm[] = [];
    for (const f of base) {
      for (let align = 0; align < 3; align++) {
        // Real base64 of the value embedded in surrounding plaintext, at each alignment.
        const data = concat(randBytes(r, align), f.bytes, randBytes(r, randInt(r, 1, 3)));
        if (b64) forms.push({ label: `${f.label}+base64@${align}`, bytes: base64(data, b64.alphabet ?? STD_B64) });
        if (b64w) forms.push({ label: `${f.label}+base64wide@${align}`, bytes: widen(base64(data, b64w.alphabet ?? STD_B64)) });
      }
    }
    return forms;
  }
  return base.map((f) => ({ ...f, pad: 0 }));
}

/**
 * Full sample buffers: each form with random padding at a few alignments. With fullword,
 * padding bytes decode to NUL so the delimiter check passes.
 */
export function plantSamples(p: Pattern, seed = 1, extra: Uint8Array[] = []): { label: string; bytes: Uint8Array }[] {
  const r = rng(seed ^ 0x9e3779b9);
  const fullword = hasMod(p, 'fullword');
  const out: { label: string; bytes: Uint8Array }[] = [];
  const forms = [...plantForms(p, seed), ...extra.map((bytes, i) => ({ label: `sample#${i}`, bytes }) as PlantedForm)];
  for (const f of forms) {
    for (const pre of [0, 3]) {
      const pad = (n: number) => (fullword ? new Uint8Array(n).fill(f.pad ?? 0) : randBytes(r, n));
      out.push({ label: `${f.label}/+${pre}`, bytes: concat(pad(pre), f.bytes, pad(randInt(r, 1, 5))) });
    }
  }
  return out;
}
