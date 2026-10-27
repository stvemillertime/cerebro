// Spec → rules. `build` is pure and synchronous apart from list resolution; `generate`
// also compiles with YARA-X and runs planted-sample self-tests through injected validators.
import { type InputEncoding, EncodingError, encodeInput, fromHex, preview, toHex } from './bytes.ts';
import { type Diagnostic, diag } from './diagnostics.ts';
import type { Pattern } from './ir.ts';
import { NameAllocator, ruleName, sanitize } from './names.ts';
import { type ResolvedPipeline, type StepSpec, checkPipeline, parsePipeline, resolvePipeline, runPipeline } from './pipeline.ts';
import { type MetaValue, type RenderRule, renderModifier, renderPattern, renderRuleset } from './render/yara.ts';
import { type NoiseScore, qualityRank, score } from './score.ts';
import { type Grouping, type SpecV1, validateSpec } from './spec.ts';
import { conditionText, unusedId } from './conditions.ts';
import { DEFAULT_DESCRIPTION, HASH_PLACEHOLDER, describeRule } from './meta.ts';
import type { Family, PatternRole } from './transforms/types.ts';
import { CEREBRO_VERSION } from './version.ts';
import { plantSamples } from './validate/plant.ts';

export interface Validator {
  name: string;
  /** Compile `source` and return YARA-X diagnostics (errors and warnings). */
  check(source: string): Diagnostic[] | Promise<Diagnostic[]>;
}

export interface ScanMatch {
  rule: string;
  patterns: string[];
}

export interface Scanner {
  scan(data: Uint8Array): ScanMatch[];
  dispose?(): void;
}

export interface ScannerFactory {
  name: string;
  compile(source: string): Scanner | Promise<Scanner>;
}

export interface GenerateOptions {
  /** Resolve `{list: ref}` inputs to lines. The core has no filesystem access. */
  resolveList?: (ref: string) => string[] | Promise<string[]>;
  validator?: Validator;
  scanner?: ScannerFactory;
  /** Planted-sample self-test (default: on when a scanner is given). */
  selfTest?: boolean;
  now?: Date;
}

export interface ResolvedInput {
  value: string;
  name: string;
  encoding: InputEncoding;
  bytes: Uint8Array;
}

export interface PatternRecord {
  id: string;
  rule: string;
  input: { value: string; name: string; encoding: InputEncoding };
  pipeline: string;
  /** Transform family of the pipeline (see ResolvedPipeline.family). */
  family: Family;
  /** Part this pattern plays in an `adjacent` condition. */
  role?: PatternRole;
  variant?: string;
  kind: Pattern['kind'];
  /** Bytes before native modifiers (text patterns). */
  bytesHex?: string;
  preview?: string;
  rendered: string;
  modifiers: string[];
  noise: NoiseScore;
  /** Every (input, pipeline) that produced this exact pattern in this rule. */
  sources: { input: string; pipeline: string }[];
  line?: number;
  pattern: Pattern;
  samples?: Uint8Array[];
}

export interface RuleRecord {
  name: string;
  patterns: string[];
  condition: string;
  meta: [string, MetaValue][];
}

export interface SelfTestReport {
  scanner: string;
  samples: number;
  passed: number;
  failed: { pattern: string; rule: string; label: string; sampleHex: string }[];
}

export interface GenerateResult {
  cerebroVersion: string;
  spec?: SpecV1;
  rules: RuleRecord[];
  patterns: PatternRecord[];
  diagnostics: Diagnostic[];
  /** The rendered .yar text. */
  source: string;
  validation?: { validator?: string; compiled?: boolean; selfTest?: SelfTestReport };
  /** Internal: what was rendered, for re-rendering the self-test variant. */
  renderRules: RenderRule[];
  lines: Map<number, { rule: string; pattern?: string }>;
}

const today = (now: Date) => now.toISOString().slice(0, 10);

async function resolveInputs(spec: SpecV1, opts: GenerateOptions, diags: Diagnostic[]): Promise<ResolvedInput[]> {
  const out: ResolvedInput[] = [];
  const defaultEnc = spec.encoding ?? 'ascii';
  const add = (value: string, encoding: InputEncoding, name?: string, hex?: string) => {
    try {
      const bytes = hex !== undefined ? fromHex(hex) : encodeInput(value, encoding);
      if (bytes.length === 0) throw new EncodingError('empty input');
      out.push({ value, name: name ?? value, encoding: hex !== undefined ? 'hex' : encoding, bytes });
    } catch (e) {
      diags.push(diag('error', 'input/encoding', `${JSON.stringify(value)}: ${(e as Error).message}`, { input: value }));
    }
  };
  for (const i of spec.inputs) {
    if (typeof i === 'string') add(i, defaultEnc);
    else if ('value' in i) add(i.value, i.encoding ?? defaultEnc, i.name);
    else if ('hex' in i) add(i.hex, 'hex', i.name ?? `hex_${i.hex.replace(/[^0-9a-f]/gi, '').slice(0, 16)}`, i.hex);
    else {
      if (!opts.resolveList) {
        diags.push(diag('error', 'input/list-unresolved', `list ${JSON.stringify(i.list)} can't be resolved here (no list resolver)`));
        continue;
      }
      let lines: string[];
      try {
        lines = await opts.resolveList(i.list);
      } catch (e) {
        diags.push(diag('error', 'input/list-unresolved', `list ${JSON.stringify(i.list)}: ${(e as Error).message}`));
        continue;
      }
      for (const raw of lines) {
        const v = raw.trim();
        if (v && !v.startsWith('#')) add(v, i.encoding ?? defaultEnc);
      }
    }
  }
  return out;
}

function resolvePipelines(spec: SpecV1, diags: Diagnostic[]): ResolvedPipeline[] {
  const out: ResolvedPipeline[] = [];
  spec.pipelines.forEach((p, i) => {
    const label = typeof p === 'string' ? p : (p.name ?? `pipelines[${i}]`);
    try {
      const steps: StepSpec[] =
        typeof p === 'string'
          ? parsePipeline(p)
          : p.steps.flatMap((s) => (typeof s === 'string' ? parsePipeline(s) : [{ id: s.id.toLowerCase(), ...(s.params ? { params: s.params } : {}) }]));
      const pl = resolvePipeline(steps, typeof p === 'string' ? undefined : p.name);
      const found = checkPipeline(pl).map((d) => ({ ...d, pipeline: pl.text }));
      diags.push(...found);
      if (!found.some((d) => d.severity === 'error')) out.push(pl);
    } catch (e) {
      diags.push(diag('error', 'pipeline/invalid', (e as Error).message, { pipeline: label }));
    }
  });
  return out;
}

/** Turn a spec into rules (no YARA-X involved). */
export async function build(specInput: unknown, opts: GenerateOptions = {}): Promise<GenerateResult> {
  const result: GenerateResult = { cerebroVersion: CEREBRO_VERSION, rules: [], patterns: [], diagnostics: [], source: '', renderRules: [], lines: new Map() };
  const { spec, diagnostics } = validateSpec(specInput);
  result.diagnostics.push(...diagnostics);
  if (!spec) return result;
  result.spec = spec;
  const diags = result.diagnostics;

  const inputs = await resolveInputs(spec, opts, diags);
  const pipelines = resolvePipelines(spec, diags);
  const r = spec.rules ?? {};
  const grouping: Grouping = r.grouping ?? 'per-pipeline';
  const prefix = r.prefix ?? 'cerebro';
  const dedupe = spec.options?.dedupe ?? true;
  const maxPatterns = spec.options?.maxPatternsPerRule ?? 1000;
  const comments = r.comments ?? true;
  const minQuality = spec.options?.minQuality;

  // Group (input, pipeline) pairs into rules, in a stable order.
  type Job = { input: ResolvedInput; pipeline: ResolvedPipeline };
  const groups = new Map<string, { base: string; jobs: Job[] }>();
  const group = (key: string, base: string) => groups.get(key) ?? groups.set(key, { base, jobs: [] }).get(key)!;
  if (grouping === 'per-pipeline') {
    pipelines.forEach((pl, pi) => {
      const g = group(`p${pi}`, `${prefix}_${pl.name ?? pl.ident}`);
      for (const input of inputs) g.jobs.push({ input, pipeline: pl });
    });
  } else if (grouping === 'per-family') {
    for (const pl of pipelines) {
      const g = group(`f${pl.family}`, `${prefix}_${pl.family}`);
      for (const input of inputs) g.jobs.push({ input, pipeline: pl });
    }
  } else if (grouping === 'per-input') {
    inputs.forEach((input, ii) => {
      const g = group(`i${ii}`, `${prefix}_${sanitize(input.name)}`);
      for (const pipeline of pipelines) g.jobs.push({ input, pipeline });
    });
  } else {
    const g = group('all', r.name ?? prefix);
    for (const input of inputs) for (const pipeline of pipelines) g.jobs.push({ input, pipeline });
  }

  const ruleNames = new NameAllocator();
  const date = r.date ?? today(opts.now ?? new Date());

  for (const { base, jobs } of groups.values()) {
    const name = ruleNames.allocate(ruleName(base));
    const ids = new NameAllocator();
    const seen = new Map<string, PatternRecord>();
    const records: PatternRecord[] = [];
    const usedPipelines = new Set<ResolvedPipeline>();

    for (const { input, pipeline } of jobs) {
      const ctx = { input: input.value, pipeline: pipeline.text, rule: name };
      const run = runPipeline(input.bytes, pipeline);
      for (const d of run.diagnostics) diags.push({ ...ctx, ...d });
      for (const out of run.outputs) {
        const errors = out.diagnostics.filter((d) => d.severity === 'error');
        let rendered: string;
        try {
          rendered = renderPattern(out.pattern);
        } catch (e) {
          errors.push(diag('error', 'render/hex', (e as Error).message));
          rendered = '';
        }
        if (errors.length) {
          for (const d of out.diagnostics.filter((d) => d.severity !== 'error').concat(errors)) diags.push({ ...ctx, ...d });
          continue;
        }
        const noise = score(out.pattern, input.value);
        if (minQuality && qualityRank(noise.quality) < qualityRank(minQuality)) {
          diags.push(diag('info', 'pattern/low-quality', `${noise.quality} pattern dropped (min quality ${minQuality})${noise.reasons.length ? `: ${noise.reasons.join('; ')}` : ''}`, { ...ctx, ...(out.variant ? { variant: out.variant } : {}) }));
          continue;
        }
        const key = dedupeKey(out.pattern, rendered);
        const dup = dedupe ? seen.get(key) : undefined;
        if (dup) {
          dup.sources.push({ input: input.value, pipeline: pipeline.text });
          diags.push(diag('info', 'pattern/duplicate', `same pattern as ${dup.id}; merged`, { ...ctx, pattern: dup.id }));
          continue;
        }
        const id = ids.allocate(`$${sanitize(input.name)}_${pipeline.ident}${out.variant ? `_${out.variant}` : ''}`);
        for (const d of out.diagnostics) diags.push({ ...ctx, ...d, pattern: id });
        const rec: PatternRecord = {
          id,
          rule: name,
          input: { value: input.value, name: input.name, encoding: input.encoding },
          pipeline: pipeline.text,
          family: pipeline.family,
          kind: out.pattern.kind,
          rendered,
          modifiers: out.pattern.mods.map(renderModifier),
          noise,
          sources: [{ input: input.value, pipeline: pipeline.text }],
          pattern: out.pattern,
          ...(out.variant ? { variant: out.variant } : {}),
          ...(out.bytes ? { bytesHex: toHex(out.bytes), preview: preview(out.bytes) } : {}),
          ...(out.samples ? { samples: out.samples } : {}),
          ...(out.role ? { role: out.role } : {}),
        };
        seen.set(key, rec);
        records.push(rec);
        usedPipelines.add(pipeline);
      }
    }

    if (records.length === 0) {
      diags.push(diag('warning', 'rule/empty', `no valid patterns${minQuality ? ` at quality ${minQuality} or better` : ''}; rule skipped`, { rule: name }));
      continue;
    }
    if (records.length > maxPatterns) {
      diags.push(diag('warning', 'rule/too-many-patterns', `${records.length} patterns (limit ${maxPatterns}); split the input or use per-input grouping`, { rule: name }));
    }

    const pipelineTexts = [...usedPipelines].map((p) => p.text);
    const refs = [...new Set([...usedPipelines].flatMap((p) => p.steps.flatMap((s) => s.transform.refs)))];
    const inputValues = [...new Set(records.flatMap((rec) => rec.sources.map((s) => s.input)))];
    const meta: [string, MetaValue][] = [];
    if (r.author) meta.push(['author', r.author]);
    meta.push(['description', describeRule(r.description ?? DEFAULT_DESCRIPTION, { inputs: inputValues, pipelines: [...usedPipelines], pe: !!r.gates?.pe })]);
    meta.push(['date', date]);
    const hashes = r.hash === undefined ? [] : typeof r.hash === 'string' ? [r.hash] : r.hash;
    for (const h of hashes) meta.push(['hash', h.toLowerCase()]);
    if (hashes.length === 0 && r.hashPlaceholder) meta.push(['hash', HASH_PLACEHOLDER]);
    for (const ref of refs) meta.push(['reference', ref]);
    for (const [k, v] of Object.entries(r.meta ?? {})) meta.push([k, v]);
    meta.push(['cerebro_version', CEREBRO_VERSION]);
    meta.push(['cerebro_pipeline', pipelineTexts.join('; ')]);

    const cond = conditionText(r.condition, r.gates, records, name, diags);
    if (cond === undefined) continue;
    const condition = cond.text;
    for (const rec of records) if (cond.unused.includes(rec.id)) rec.id = unusedId(rec.id);
    result.renderRules.push({
      name,
      ...(r.tags?.length ? { tags: r.tags } : {}),
      meta,
      condition,
      strings: records.map((rec) => {
        const extra = rec.sources.length > 1 ? ` (+${rec.sources.length - 1} merged)` : '';
        const chip = rec.noise.quality === 'weak' && rec.noise.reasons.length ? `weak: ${rec.noise.reasons[0]}` : rec.noise.quality;
        return { id: rec.id, pattern: rec.pattern, ...(comments ? { comment: `${rec.input.value} | ${rec.pipeline}${extra} [${chip}]` } : {}) };
      }),
    });
    result.rules.push({ name, patterns: records.map((rec) => rec.id), condition, meta });
    result.patterns.push(...records);
  }

  if (result.renderRules.length === 0) return result;
  const rendered = renderRuleset(result.renderRules, { header: [`Generated by Cerebro ${CEREBRO_VERSION} for YARA-X. Regenerate from the spec rather than editing by hand.`] });
  result.source = rendered.text;
  result.lines = rendered.lines;
  for (const [line, at] of rendered.lines) {
    if (!at.pattern) continue;
    const rec = result.patterns.find((p) => p.rule === at.rule && p.id === at.pattern);
    if (rec) rec.line = line;
  }
  return result;
}

/** nocase patterns that differ only in ASCII case are the same pattern. */
function dedupeKey(p: Pattern, rendered: string): string {
  if (p.kind === 'text' && p.mods.some((m) => m.kind === 'nocase')) return rendered.toLowerCase();
  return rendered;
}

/** Compile with YARA-X and run planted-sample self-tests. Mutates and returns `result`. */
export async function validate(result: GenerateResult, opts: GenerateOptions): Promise<GenerateResult> {
  if (!result.source || result.rules.length === 0) return result;
  const v: NonNullable<GenerateResult['validation']> = (result.validation ??= {});
  if (opts.validator) {
    const found = await opts.validator.check(result.source);
    for (const d of found) {
      const at = d.line !== undefined ? result.lines.get(d.line) : undefined;
      result.diagnostics.push({ ...d, ...(at?.rule ? { rule: at.rule } : {}), ...(at?.pattern ? { pattern: at.pattern } : {}) });
    }
    v.validator = opts.validator.name;
    v.compiled = !found.some((d) => d.severity === 'error');
  }
  if (opts.scanner && opts.selfTest !== false && v.compiled !== false) {
    v.selfTest = await selfTest(result, opts.scanner);
  }
  return result;
}

const hashId = (s: string) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619) >>> 0;
  return h;
};

async function selfTest(result: GenerateResult, factory: ScannerFactory): Promise<SelfTestReport> {
  // Every rule's condition becomes `any of them`, so one planted pattern is enough to fire it.
  const src = renderRuleset(result.renderRules, { conditionOverride: 'any of them' }).text;
  const scanner = await factory.compile(src);
  const report: SelfTestReport = { scanner: factory.name, samples: 0, passed: 0, failed: [] };
  try {
    for (const rec of result.patterns) {
      const samples = plantSamples(rec.pattern, hashId(`${rec.rule}${rec.id}`), rec.samples);
      if (samples.length === 0) {
        result.diagnostics.push(diag('info', 'selftest/no-sample', 'no planted sample available for this pattern', { rule: rec.rule, pattern: rec.id }));
      }
      for (const s of samples) {
        report.samples++;
        const hit = scanner.scan(s.bytes).some((m) => m.rule === rec.rule && m.patterns.includes(rec.id));
        if (hit) report.passed++;
        else {
          const sampleHex = toHex(s.bytes.subarray(0, 96));
          report.failed.push({ pattern: rec.id, rule: rec.rule, label: s.label, sampleHex });
          result.diagnostics.push(
            diag('error', 'selftest/miss', `planted sample (${s.label}) did not match: ${sampleHex}${s.bytes.length > 96 ? '…' : ''}`, {
              rule: rec.rule,
              pattern: rec.id,
              input: rec.input.value,
              pipeline: rec.pipeline,
            }),
          );
        }
      }
    }
  } finally {
    scanner.dispose?.();
  }
  return report;
}

/** build + validate. */
export async function generate(spec: unknown, opts: GenerateOptions = {}): Promise<GenerateResult> {
  return validate(await build(spec, opts), opts);
}

/** 0 ok · 1 YARA-X compile errors · 2 validation failures (spec, pipeline, compat, self-test; warnings with `strict`). */
export function exitCode(result: GenerateResult, opts: { strict?: boolean } = {}): 0 | 1 | 2 {
  if (result.diagnostics.some((d) => d.origin === 'yara-x' && d.severity === 'error')) return 1;
  if (result.diagnostics.some((d) => d.severity === 'error')) return 2;
  if (result.rules.length === 0) return 2;
  if (opts.strict && result.diagnostics.some((d) => d.severity === 'warning')) return 2;
  return 0;
}

/** JSON-safe report (what `--format json` prints). */
export function report(result: GenerateResult) {
  return {
    cerebroVersion: result.cerebroVersion,
    exitCode: exitCode(result),
    ...(result.validation ? { validation: result.validation } : {}),
    rules: result.rules.map((r) => ({ name: r.name, condition: r.condition, meta: Object.fromEntries(groupMeta(r.meta)), patterns: r.patterns })),
    patterns: result.patterns.map(patternJson),
    diagnostics: result.diagnostics,
    yar: result.source,
  };
}

export function patternJson(p: PatternRecord) {
  const { pattern: _p, samples: _s, ...rest } = p;
  return rest;
}

/** Repeated meta keys (reference) become arrays in JSON. */
function groupMeta(meta: [string, MetaValue][]): [string, MetaValue | MetaValue[]][] {
  const m = new Map<string, MetaValue[]>();
  for (const [k, v] of meta) m.set(k, [...(m.get(k) ?? []), v]);
  return [...m].map(([k, vs]) => [k, vs.length === 1 ? vs[0]! : vs]);
}
