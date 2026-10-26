// Spec v1: the automation contract. Mirrors schema/spec.v1.json; a test keeps the two in sync.
import { INPUT_ENCODINGS, type InputEncoding } from './bytes.ts';
import { type Diagnostic, diag } from './diagnostics.ts';
import type { ParamValue } from './transforms/types.ts';

export const SPEC_SCHEMA_ID = 'https://raw.githubusercontent.com/stvemillertime/Cerebro/main/schema/spec.v1.json';

export type InputSpec =
  | string
  | { value: string; encoding?: InputEncoding; name?: string }
  | { hex: string; name?: string }
  | { list: string; encoding?: InputEncoding };

export type StepObject = { id: string; params?: Record<string, ParamValue | string> };

export type PipelineSpec = string | { name?: string; steps: (string | StepObject)[] };

export type ConditionSpec =
  | { template: 'any' }
  | { template: 'all' }
  | { template: 'n_of'; n: number }
  | { template: 'raw'; expr: string };

export type Grouping = 'per-pipeline' | 'per-input' | 'combined';

export const GROUPINGS: readonly Grouping[] = ['per-pipeline', 'per-input', 'combined'];

export interface RulesSpec {
  grouping?: Grouping;
  /** Rule name prefix (default `cerebro`). For `combined`, the whole name unless `name` is set. */
  prefix?: string;
  name?: string;
  condition?: ConditionSpec;
  tags?: string[];
  author?: string;
  description?: string;
  /** YYYY-MM-DD. Defaults to today; pin it for reproducible output. */
  date?: string;
  meta?: Record<string, string | number | boolean>;
  /** Comment each pattern line with its source value and pipeline (default true). */
  comments?: boolean;
}

export interface OptionsSpec {
  /** Drop identical patterns within a rule (default true). */
  dedupe?: boolean;
  /** Warn above this many patterns in one rule (default 1000). */
  maxPatternsPerRule?: number;
}

export interface SpecV1 {
  $schema?: string;
  version: 1;
  encoding?: InputEncoding;
  inputs: InputSpec[];
  pipelines: PipelineSpec[];
  rules?: RulesSpec;
  options?: OptionsSpec;
}

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Structural validation (same rules as the JSON Schema). Semantic checks — unknown
 * transforms, bad params, modifier compatibility — happen during generation.
 */
export function validateSpec(input: unknown): { spec?: SpecV1; diagnostics: Diagnostic[] } {
  const errs: Diagnostic[] = [];
  const err = (path: string, msg: string) => errs.push(diag('error', 'spec/invalid', `${path}: ${msg}`));
  const only = (o: Obj, path: string, keys: string[]) => {
    for (const k of Object.keys(o)) if (!keys.includes(k)) err(`${path}.${k}`, 'unknown property');
  };
  const str = (v: unknown, path: string, nonEmpty = true) => {
    if (typeof v !== 'string' || (nonEmpty && v === '')) err(path, nonEmpty ? 'must be a non-empty string' : 'must be a string');
  };
  const enc = (v: unknown, path: string) => {
    if (v !== undefined && !INPUT_ENCODINGS.includes(v as InputEncoding)) err(path, `must be one of ${INPUT_ENCODINGS.join(', ')}`);
  };

  if (!isObj(input)) {
    err('$', 'spec must be a JSON object');
    return { diagnostics: errs };
  }
  only(input, '$', ['$schema', 'version', 'encoding', 'inputs', 'pipelines', 'rules', 'options']);
  if (input['$schema'] !== undefined) str(input['$schema'], '$.$schema');
  if (input['version'] !== 1) err('$.version', 'must be 1');
  enc(input['encoding'], '$.encoding');

  const inputs = input['inputs'];
  if (!Array.isArray(inputs) || inputs.length === 0) err('$.inputs', 'must be a non-empty array');
  else
    inputs.forEach((v, i) => {
      const p = `$.inputs[${i}]`;
      if (typeof v === 'string') return str(v, p);
      if (!isObj(v)) return err(p, 'must be a string or object');
      if ('value' in v) {
        only(v, p, ['value', 'encoding', 'name']);
        str(v['value'], `${p}.value`);
        enc(v['encoding'], `${p}.encoding`);
      } else if ('hex' in v) {
        only(v, p, ['hex', 'name']);
        str(v['hex'], `${p}.hex`);
      } else if ('list' in v) {
        only(v, p, ['list', 'encoding']);
        str(v['list'], `${p}.list`);
        enc(v['encoding'], `${p}.encoding`);
      } else return err(p, 'needs one of value, hex, list');
      if (v['name'] !== undefined) str(v['name'], `${p}.name`);
    });

  const pipelines = input['pipelines'];
  if (!Array.isArray(pipelines) || pipelines.length === 0) err('$.pipelines', 'must be a non-empty array');
  else
    pipelines.forEach((v, i) => {
      const p = `$.pipelines[${i}]`;
      if (typeof v === 'string') return str(v, p);
      if (!isObj(v)) return err(p, 'must be a string or object');
      only(v, p, ['name', 'steps']);
      if (v['name'] !== undefined) str(v['name'], `${p}.name`);
      const steps = v['steps'];
      if (!Array.isArray(steps) || steps.length === 0) return err(`${p}.steps`, 'must be a non-empty array');
      steps.forEach((s, j) => {
        const sp = `${p}.steps[${j}]`;
        if (typeof s === 'string') return str(s, sp);
        if (!isObj(s)) return err(sp, 'must be a string or object');
        only(s, sp, ['id', 'params']);
        str(s['id'], `${sp}.id`);
        if (s['params'] !== undefined) {
          if (!isObj(s['params'])) return err(`${sp}.params`, 'must be an object');
          for (const [k, pv] of Object.entries(s['params'])) {
            const ok =
              typeof pv === 'string' ||
              typeof pv === 'number' ||
              typeof pv === 'boolean' ||
              (isObj(pv) && Object.keys(pv).sort().join() === 'max,min' && Number.isInteger(pv['min']) && Number.isInteger(pv['max']));
            if (!ok) err(`${sp}.params.${k}`, 'must be a string, number, boolean or {min, max}');
          }
        }
      });
    });

  const rules = input['rules'];
  if (rules !== undefined) {
    if (!isObj(rules)) err('$.rules', 'must be an object');
    else {
      only(rules, '$.rules', ['grouping', 'prefix', 'name', 'condition', 'tags', 'author', 'description', 'date', 'meta', 'comments']);
      if (rules['grouping'] !== undefined && !GROUPINGS.includes(rules['grouping'] as Grouping)) err('$.rules.grouping', `must be one of ${GROUPINGS.join(', ')}`);
      for (const k of ['prefix', 'name', 'author', 'description'] as const) if (rules[k] !== undefined) str(rules[k], `$.rules.${k}`);
      if (rules['date'] !== undefined && (typeof rules['date'] !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(rules['date']))) err('$.rules.date', 'must be YYYY-MM-DD');
      if (rules['comments'] !== undefined && typeof rules['comments'] !== 'boolean') err('$.rules.comments', 'must be a boolean');
      const tags = rules['tags'];
      if (tags !== undefined && (!Array.isArray(tags) || tags.some((t) => typeof t !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(t)))) {
        err('$.rules.tags', 'must be an array of identifiers');
      }
      const meta = rules['meta'];
      if (meta !== undefined) {
        if (!isObj(meta)) err('$.rules.meta', 'must be an object');
        else
          for (const [k, mv] of Object.entries(meta)) {
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) err(`$.rules.meta.${k}`, 'key must be an identifier');
            if (!['string', 'number', 'boolean'].includes(typeof mv) || (typeof mv === 'number' && !Number.isInteger(mv))) {
              err(`$.rules.meta.${k}`, 'must be a string, integer or boolean');
            }
          }
      }
      const c = rules['condition'];
      if (c !== undefined) {
        if (!isObj(c)) err('$.rules.condition', 'must be an object');
        else if (c['template'] === 'any' || c['template'] === 'all') only(c, '$.rules.condition', ['template']);
        else if (c['template'] === 'n_of') {
          only(c, '$.rules.condition', ['template', 'n']);
          if (!Number.isInteger(c['n']) || (c['n'] as number) < 1) err('$.rules.condition.n', 'must be an integer ≥ 1');
        } else if (c['template'] === 'raw') {
          only(c, '$.rules.condition', ['template', 'expr']);
          str(c['expr'], '$.rules.condition.expr');
        } else err('$.rules.condition.template', 'must be one of any, all, n_of, raw');
      }
    }
  }

  const options = input['options'];
  if (options !== undefined) {
    if (!isObj(options)) err('$.options', 'must be an object');
    else {
      only(options, '$.options', ['dedupe', 'maxPatternsPerRule']);
      if (options['dedupe'] !== undefined && typeof options['dedupe'] !== 'boolean') err('$.options.dedupe', 'must be a boolean');
      const m = options['maxPatternsPerRule'];
      if (m !== undefined && (!Number.isInteger(m) || (m as number) < 1)) err('$.options.maxPatternsPerRule', 'must be an integer ≥ 1');
    }
  }

  return errs.length ? { diagnostics: errs } : { spec: input as unknown as SpecV1, diagnostics: [] };
}
