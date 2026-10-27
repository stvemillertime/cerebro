// Pipelines: an ordered list of transform steps, e.g. `utf16swap | reverse | base64`.
//
// DSL:  pipeline := step ('|' step)*
//       step     := id ( '(' arg (',' arg)* ')' )?
//       arg      := (name '=')? value       value := int | int-int | "string" | bareword
// Several pipelines can be given in one string separated by top-level commas:
//       `flipflop, reverse|base64, caesar(n=3)`
import type { Modifier, Pattern } from './ir.ts';
import { sortMods } from './ir.ts';
import { type CompatContext, PipelineOrderError, checkModifiers, checkPattern, checkValue, foldModifiers } from './compat.ts';
import { type Diagnostic, diag } from './diagnostics.ts';
import { getTransform } from './transforms/index.ts';
import { shortHash } from './bytes.ts';
import type { Family, ParamSpec, ParamValue, Params, PatternRole, Transform } from './transforms/types.ts';

export type RawParams = Record<string, ParamValue | string>;

export interface StepSpec {
  id: string;
  params?: RawParams;
  /** Positional args from the DSL, mapped onto the transform's params in order. */
  positional?: (ParamValue | string)[];
}

export interface ResolvedStep {
  transform: Transform;
  params: Params;
  /** Canonical text, e.g. `caesar(n=3)`. */
  text: string;
  /** Identifier fragment, e.g. `caesar3`. */
  ident: string;
}

export interface ResolvedPipeline {
  steps: ResolvedStep[];
  /** Native modifiers, folded from the modifier steps in order. */
  mods: Modifier[];
  /** Canonical DSL text; stable, used in meta so a rule can be regenerated. */
  text: string;
  /** Identifier fragment, e.g. `reverse_base64`. */
  ident: string;
  /** Family of the last non-modifier step (`modifier` for modifier-only pipelines); drives per-family grouping and conditions. */
  family: Family;
  name?: string;
}

export class PipelineSyntaxError extends Error {}

/** Split on a separator character outside parentheses and quotes. */
export function splitTopLevel(s: string, sep: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote = false;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      cur += c;
      if (c === '\\') cur += s[++i] ?? '';
      else if (c === '"') quote = false;
      continue;
    }
    if (c === '"') quote = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    if (c === sep && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (quote) throw new PipelineSyntaxError(`unterminated string in ${JSON.stringify(s)}`);
  if (depth !== 0) throw new PipelineSyntaxError(`unbalanced parentheses in ${JSON.stringify(s)}`);
  out.push(cur);
  return out;
}

function parseValue(raw: string): ParamValue | string {
  const v = raw.trim();
  if (v.startsWith('"')) {
    try {
      return JSON.parse(v) as string;
    } catch {
      throw new PipelineSyntaxError(`bad string literal ${v}`);
    }
  }
  return v;
}

export function parseStep(text: string): StepSpec {
  const t = text.trim();
  const m = /^([A-Za-z][A-Za-z0-9_-]*)\s*(?:\((.*)\))?$/s.exec(t);
  if (!m) throw new PipelineSyntaxError(`bad step ${JSON.stringify(t)}; expected id or id(args)`);
  const step: StepSpec = { id: m[1]!.toLowerCase() };
  if (m[2] !== undefined && m[2].trim() !== '') {
    for (const arg of splitTopLevel(m[2], ',')) {
      const kv = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/s.exec(arg);
      if (kv) (step.params ??= {})[kv[1]!] = parseValue(kv[2]!);
      else (step.positional ??= []).push(parseValue(arg));
    }
  }
  return step;
}

export function parsePipeline(text: string): StepSpec[] {
  const parts = splitTopLevel(text, '|').map((s) => s.trim());
  if (parts.some((p) => p === '')) throw new PipelineSyntaxError(`empty step in pipeline ${JSON.stringify(text)}`);
  return parts.map(parseStep);
}

/** `-t flipflop,reverse|base64` → two pipelines. */
export function parsePipelineList(text: string): StepSpec[][] {
  return splitTopLevel(text, ',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map(parsePipeline);
}

function parseIntStrict(s: string): number {
  if (!/^(0x[0-9a-f]+|\d+)$/i.test(s)) throw new Error(`not an integer: ${JSON.stringify(s)}`);
  return Number(s);
}

function coerce(spec: ParamSpec, raw: ParamValue | string): ParamValue {
  const bounds = (n: number) => {
    if ((spec.min !== undefined && n < spec.min) || (spec.max !== undefined && n > spec.max)) {
      throw new Error(`${spec.name}=${n} is out of range ${spec.min ?? '-∞'}–${spec.max ?? '∞'}`);
    }
    return n;
  };
  switch (spec.type) {
    case 'int': {
      const n = typeof raw === 'number' ? raw : typeof raw === 'string' ? parseIntStrict(raw) : NaN;
      if (!Number.isInteger(n)) throw new Error(`${spec.name} must be an integer`);
      return bounds(n);
    }
    case 'range': {
      if (typeof raw === 'number') return bounds(raw);
      if (typeof raw === 'object' && raw !== null) {
        bounds(raw.min);
        bounds(raw.max);
        if (raw.min > raw.max) throw new Error(`${spec.name} range ${raw.min}-${raw.max} has min > max`);
        return raw;
      }
      if (typeof raw !== 'string') throw new Error(`${spec.name} must be a number or range`);
      const r = /^\s*(0x[0-9a-f]+|\d+)\s*-\s*(0x[0-9a-f]+|\d+)\s*$/i.exec(raw);
      if (!r) return bounds(parseIntStrict(raw.trim()));
      const range = { min: bounds(Number(r[1])), max: bounds(Number(r[2])) };
      if (range.min > range.max) throw new Error(`${spec.name} range ${raw} has min > max`);
      return range.min === range.max ? range.min : range;
    }
    case 'enum':
      if (typeof raw !== 'string' || !spec.values?.includes(raw)) throw new Error(`${spec.name} must be one of ${spec.values?.join(', ')}`);
      return raw;
    case 'bool':
      if (typeof raw === 'boolean') return raw;
      if (raw === 'true' || raw === 'false') return raw === 'true';
      throw new Error(`${spec.name} must be true or false`);
    case 'string':
      if (typeof raw !== 'string') throw new Error(`${spec.name} must be a string`);
      return raw;
  }
}

const fmtParam = (v: ParamValue): string =>
  typeof v === 'object' ? `${v.min}-${v.max}` : typeof v === 'string' ? (/^[A-Za-z0-9_.]+$/.test(v) ? v : JSON.stringify(v)) : String(v);

const sameValue = (a: ParamValue | undefined, b: ParamValue | undefined) => JSON.stringify(a) === JSON.stringify(b);

export function resolveStep(step: StepSpec): ResolvedStep {
  const transform = getTransform(step.id);
  if (!transform) throw new Error(`unknown transform ${JSON.stringify(step.id)} (see \`cerebro transforms\`)`);
  const raw: RawParams = {};
  (step.positional ?? []).forEach((v, i) => {
    const spec = transform.params[i];
    if (!spec) throw new Error(`${transform.id} takes ${transform.params.length} parameter(s), got ${i + 1}`);
    raw[spec.name] = v;
  });
  for (const [k, v] of Object.entries(step.params ?? {})) {
    if (k in raw) throw new Error(`${transform.id}: parameter ${k} given twice`);
    raw[k] = v;
  }
  const params: Params = {};
  for (const spec of transform.params) {
    if (spec.name in raw) params[spec.name] = coerce(spec, raw[spec.name]!);
    else if (spec.default !== undefined) params[spec.name] = spec.default;
    else if (spec.required) throw new Error(`${transform.id} requires parameter ${spec.name} (${spec.description})`);
  }
  for (const k of Object.keys(raw)) {
    if (!transform.params.some((p) => p.name === k)) throw new Error(`${transform.id} has no parameter ${JSON.stringify(k)}`);
  }
  const explicit = transform.params.filter((p) => p.name in params && !sameValue(params[p.name], p.default));
  const text = explicit.length ? `${transform.id}(${explicit.map((p) => `${p.name}=${fmtParam(params[p.name]!)}`).join(',')})` : transform.id;
  const ident =
    transform.id +
    explicit
      .map((p) => {
        const v = params[p.name]!;
        if (typeof v === 'object') return `${v.min}_${v.max}`;
        if (typeof v === 'string') return /^[A-Za-z0-9]{1,8}$/.test(v) ? `_${v}` : `_${shortHash(v)}`;
        return String(v);
      })
      .join('');
  return { transform, params, text, ident };
}

export function resolvePipeline(steps: StepSpec[], name?: string): ResolvedPipeline {
  if (steps.length === 0) throw new Error('pipeline has no steps');
  const resolved = steps.map(resolveStep);
  let phase: 'bytes' | 'emitted' | 'mods' = 'bytes';
  for (const s of resolved) {
    const k = s.transform.kind;
    if (k === 'bytes' && phase !== 'bytes') {
      throw new PipelineOrderError(`${s.text} can't follow ${phase === 'mods' ? 'a native modifier' : 'a code-pattern step'}: modifiers run last`);
    }
    if (k === 'emitter') {
      if (phase !== 'bytes') throw new PipelineOrderError(`${s.text} must come before modifiers and only once`);
      phase = 'emitted';
    }
    if (k === 'modifier') phase = 'mods';
  }
  const mods = sortMods(
    foldModifiers(resolved.flatMap((s) => (s.transform.kind === 'modifier' ? [{ modifier: s.transform.modifier(s.params), id: s.transform.id }] : []))),
  );
  return {
    steps: resolved,
    mods,
    text: resolved.map((s) => s.text).join(' | '),
    ident: resolved.map((s) => s.ident).join('_'),
    family: resolved.findLast((s) => s.transform.kind !== 'modifier')?.transform.family ?? 'modifier',
    ...(name ? { name } : {}),
  };
}

export interface PipelineOutput {
  pattern: Pattern;
  /** The bytes after byte transforms (text patterns), before native modifiers. */
  bytes?: Uint8Array;
  variant?: string;
  samples?: Uint8Array[];
  role?: PatternRole;
  diagnostics: Diagnostic[];
}

function compatContext(pipeline: ResolvedPipeline): CompatContext {
  const ctx: CompatContext = {};
  for (const { transform: t } of pipeline.steps) {
    if (t.kind !== 'bytes') continue;
    if (t.caseSensitive) ctx.caseSensitive ??= t.id;
    if (t.family === 'case') ctx.caseVariant ??= t.id;
  }
  return ctx;
}

/**
 * Input-independent checks (modifier compatibility). Run once per pipeline; an error
 * means the pipeline can never produce a valid pattern. Emitter pipelines are checked
 * per pattern instead, since the pattern kind is only known after emitting.
 */
export function checkPipeline(pipeline: ResolvedPipeline): Diagnostic[] {
  if (pipeline.steps.some((s) => s.transform.kind === 'emitter')) return [];
  return checkModifiers('text', pipeline.mods, compatContext(pipeline));
}

/** Run a resolved pipeline on one input. Value-level problems become diagnostics on each output. */
export function runPipeline(input: Uint8Array, pipeline: ResolvedPipeline): { outputs: PipelineOutput[]; diagnostics: Diagnostic[] } {
  let current: { bytes: Uint8Array; variants: string[] }[] = [{ bytes: input, variants: [] }];
  let emitted: { pattern: Pattern; variants: string[]; samples?: Uint8Array[]; role?: PatternRole }[] | undefined;

  for (const step of pipeline.steps) {
    const t = step.transform;
    try {
      if (t.kind === 'bytes') {
        current = current.flatMap((c) => {
          if (t.minLen && c.bytes.length < t.minLen) throw new Error(`${t.id} needs at least ${t.minLen} bytes`);
          return t.apply(c.bytes, step.params).map((v) => ({ bytes: v.bytes, variants: v.variant ? [...c.variants, v.variant] : c.variants }));
        });
      } else if (t.kind === 'emitter') {
        emitted = current.flatMap((c) =>
          t.emit(c.bytes, step.params).map((e) => ({
            pattern: e.pattern,
            variants: e.variant ? [...c.variants, e.variant] : c.variants,
            ...(e.samples ? { samples: e.samples } : {}),
            ...(e.role ? { role: e.role } : {}),
          })),
        );
      }
    } catch (e) {
      return { outputs: [], diagnostics: [diag('error', 'pipeline/apply', `${step.text}: ${(e as Error).message}`)] };
    }
  }

  const mods = pipeline.mods;
  const outputs = emitted
    ? emitted.map((e) => {
        const pattern = { ...e.pattern, mods: sortMods([...e.pattern.mods, ...mods]) } as Pattern;
        const out: PipelineOutput = { pattern, diagnostics: checkPattern(pattern, compatContext(pipeline)) };
        if (e.variants.length) out.variant = e.variants.join('_');
        if (e.samples) out.samples = e.samples;
        if (e.role) out.role = e.role;
        return out;
      })
    : current.map((c) => {
        const pattern: Pattern = { kind: 'text', value: c.bytes, mods };
        const out: PipelineOutput = { pattern, bytes: c.bytes, diagnostics: checkValue(pattern) };
        if (c.variants.length) out.variant = c.variants.join('_');
        return out;
      });
  return { outputs, diagnostics: [] };
}
