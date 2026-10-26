// Modifier compatibility matrix, YARA-X semantics (verified against yr 1.21).
import type { Modifier, ModifierKind, Pattern } from './ir.ts';
import { getMod, hasMod } from './ir.ts';
import { type Diagnostic, diag } from './diagnostics.ts';
import { STD_B64 } from './bytes.ts';

export interface CompatRule {
  a: ModifierKind;
  b: ModifierKind;
  status: 'blocked' | 'warn';
  reason: string;
}

/** Pairs YARA-X rejects (E019) or where semantics need a warning. Exported for UIs. */
export const COMPAT_MATRIX: readonly CompatRule[] = [
  { a: 'nocase', b: 'xor', status: 'blocked', reason: 'YARA-X rejects nocase with xor (E019). Enumerate case variants explicitly if needed.' },
  { a: 'nocase', b: 'base64', status: 'blocked', reason: 'YARA-X rejects nocase with base64 (E019).' },
  { a: 'nocase', b: 'base64wide', status: 'blocked', reason: 'YARA-X rejects nocase with base64wide (E019).' },
  { a: 'fullword', b: 'base64', status: 'blocked', reason: 'YARA-X rejects fullword with base64 (E019).' },
  { a: 'fullword', b: 'base64wide', status: 'blocked', reason: 'YARA-X rejects fullword with base64wide (E019).' },
  { a: 'xor', b: 'base64', status: 'blocked', reason: 'YARA-X rejects xor with base64 (E019).' },
  { a: 'xor', b: 'base64wide', status: 'blocked', reason: 'YARA-X rejects xor with base64wide (E019).' },
  {
    a: 'xor',
    b: 'fullword',
    status: 'warn',
    reason: 'YARA-X checks fullword delimiters on the XOR-decoded bytes around the match, which differs from classic YARA.',
  },
];

/** Modifiers allowed per pattern kind. */
export const ALLOWED_MODS: Record<Pattern['kind'], readonly ModifierKind[]> = {
  text: ['ascii', 'wide', 'nocase', 'fullword', 'private', 'xor', 'base64', 'base64wide'],
  hex: ['private'],
  regex: ['ascii', 'wide', 'nocase', 'fullword', 'private'],
};

export interface CompatContext {
  /** A transform in the pipeline produces case-sensitive output (opcodes, keyed bytes). */
  caseSensitive?: string;
  /** A case-variant transform is in the pipeline (nocase would make it redundant). */
  caseVariant?: string;
}

/** Input-independent checks on a modifier set (run once per pipeline). */
export function checkModifiers(kind: Pattern['kind'], mods: Modifier[], ctx: CompatContext = {}): Diagnostic[] {
  const out: Diagnostic[] = [];
  const kinds = mods.map((m) => m.kind);
  const p = { mods };

  const seen = new Set<ModifierKind>();
  for (const k of kinds) {
    if (seen.has(k)) out.push(diag('error', 'compat/duplicate-modifier', `modifier ${k} is applied twice`));
    seen.add(k);
  }

  for (const k of kinds) {
    if (!ALLOWED_MODS[kind].includes(k)) out.push(diag('error', 'compat/blocked', `modifier ${k} can't be applied to a ${kind} pattern`));
  }

  for (const r of COMPAT_MATRIX) {
    if (seen.has(r.a) && seen.has(r.b)) out.push(diag(r.status === 'blocked' ? 'error' : 'warning', r.status === 'blocked' ? 'compat/blocked' : 'compat/xor-fullword', r.reason));
  }

  const xor = getMod(p, 'xor');
  if (xor && (!Number.isInteger(xor.min) || !Number.isInteger(xor.max) || xor.min < 0 || xor.max > 255 || xor.min > xor.max)) {
    out.push(diag('error', 'compat/xor-range', `invalid xor range ${xor.min}-${xor.max}; keys must be 0–255 with min ≤ max`));
  }

  for (const m of mods) {
    if ((m.kind === 'base64' || m.kind === 'base64wide') && m.alphabet !== undefined) {
      const a = m.alphabet;
      if (a.length !== 64 || new Set(a).size !== 64 || /[^\x20-\x7e]/.test(a)) {
        out.push(diag('error', 'compat/base64-alphabet', `${m.kind} alphabet must be 64 distinct printable ASCII characters (got ${a.length})`));
      } else if (a === STD_B64) {
        out.push(diag('info', 'compat/base64-alphabet', `${m.kind} alphabet is the standard one; it can be omitted`));
      }
    }
  }

  if (hasMod(p, 'nocase') && ctx.caseSensitive) {
    out.push(diag('error', 'compat/case-sensitive', `${ctx.caseSensitive} output is case-sensitive; nocase would match unintended bytes`));
  }
  if (hasMod(p, 'nocase') && ctx.caseVariant) {
    out.push(diag('info', 'compat/redundant-case', `${ctx.caseVariant} is redundant with nocase`));
  }
  return out;
}

/** Checks that depend on the pattern's value (length limits). */
export function checkValue(p: Pattern): Diagnostic[] {
  if (p.kind !== 'text') return [];
  if (p.value.length === 0) return [diag('error', 'pattern/empty', 'pattern is empty')];
  if ((hasMod(p, 'base64') || hasMod(p, 'base64wide')) && p.value.length < 3) {
    return [diag('error', 'compat/base64-short', `base64 needs at least 3 bytes (got ${p.value.length})`)];
  }
  if (p.value.length < 4) return [diag('warning', 'pattern/short', `pattern is only ${p.value.length} byte(s); YARA-X will flag it as slow and it will be noisy`)];
  return [];
}

export function checkPattern(p: Pattern, ctx: CompatContext = {}): Diagnostic[] {
  return [...checkModifiers(p.kind, p.mods, ctx), ...checkValue(p)];
}

export class PipelineOrderError extends Error {}

export type ModifierStep = { modifier: Modifier; id: string };

/**
 * Fold ordered modifier steps into a modifier set. Order matters only where YARA-X
 * semantics do: `wide | base64` → `wide base64` (widen, then encode), while
 * `base64 | wide` → `base64wide` (encode, then widen). `xor | wide` has no native
 * form (YARA-X `wide xor` XORs the widened bytes), so it's rejected.
 */
export function foldModifiers(steps: ModifierStep[]): Modifier[] {
  const mods: Modifier[] = [];
  const find = (k: ModifierKind) => mods.findIndex((m) => m.kind === k);
  for (const { modifier } of steps) {
    if (modifier.kind === 'wide') {
      const b64 = find('base64');
      if (b64 >= 0) {
        if (find('base64wide') >= 0) throw new PipelineOrderError('base64 | wide: the pattern already has base64wide');
        const m = mods[b64] as Extract<Modifier, { kind: 'base64' }>;
        mods[b64] = m.alphabet === undefined ? { kind: 'base64wide' } : { kind: 'base64wide', alphabet: m.alphabet };
        continue;
      }
      if (find('base64wide') >= 0) throw new PipelineOrderError('base64wide | wide: already widened after encoding');
      if (find('xor') >= 0) throw new PipelineOrderError('xor | wide has no native YARA-X form (wide xor XORs the widened bytes); use wide | xor');
    }
    if (find(modifier.kind) >= 0) throw new PipelineOrderError(`modifier ${modifier.kind} is applied twice`);
    mods.push(modifier);
  }
  return mods;
}
