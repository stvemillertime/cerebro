// Spec v1: the automation contract. Mirrors schema/spec.v1.json; a test keeps the two in sync.
import { INPUT_ENCODINGS, type InputEncoding } from './bytes.ts';
import { type Diagnostic, diag } from './diagnostics.ts';
import { HASH_RE } from './meta.ts';
import { QUALITIES, type Quality } from './score.ts';
import { FAMILIES, type Family, type ParamValue } from './transforms/types.ts';

export const SPEC_SCHEMA_ID = 'https://raw.githubusercontent.com/stvemillertime/cerebro/main/archive/typescript/schema/spec.v1.json';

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
  /** N of the rule's patterns, or of one transform family's. */
  | { template: 'n_of'; n: number; family?: Family }
  /** Total match count: `(#a + #b + …) > n`. */
  | { template: 'count'; n: number; family?: Family }
  /** At least `n` (default 1) patterns of every family present in the rule. */
  | { template: 'each_family'; n?: number }
  /** An anchor pattern immediately followed by a follower `distance` bytes later (bobstack-style). */
  | { template: 'adjacent'; distance?: number }
  | { template: 'raw'; expr: string };

export const CONDITION_TEMPLATES = ['any', 'all', 'n_of', 'count', 'each_family', 'adjacent', 'raw'] as const;

/** Prerequisites ANDed in front of any condition template. */
export interface GatesSpec {
  /** Only PE files: `uint16(0) == 0x5a4d`. */
  pe?: boolean;
  /** `filesize < N`: bytes, or a string like `5MB` / `512KB`. */
  filesize?: number | string;
}

export type Grouping = 'per-pipeline' | 'per-input' | 'per-family' | 'combined';

export const GROUPINGS: readonly Grouping[] = ['per-pipeline', 'per-input', 'per-family', 'combined'];

export const FILESIZE_RE = /^[1-9]\d*(KB|MB)?$/;

export interface RulesSpec {
  grouping?: Grouping;
  /** Rule name prefix (default `cerebro`). For `combined`, the whole name unless `name` is set. */
  prefix?: string;
  name?: string;
  condition?: ConditionSpec;
  gates?: GatesSpec;
  tags?: string[];
  author?: string;
  /** Rule description; may use {target} {inputs} {count} {stories} (default: a Stairwell-style template). */
  description?: string;
  /** Sample hash(es) for `hash` meta: MD5, SHA-1 or SHA-256 hex. */
  hash?: string | string[];
  /** Write a `hash` placeholder to fill in when no hash is given. */
  hashPlaceholder?: boolean;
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
  /** Drop patterns whose noise score is below this quality. */
  minQuality?: Quality;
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
      only(rules, '$.rules', ['grouping', 'prefix', 'name', 'condition', 'gates', 'tags', 'author', 'description', 'hash', 'hashPlaceholder', 'date', 'meta', 'comments']);
      if (rules['grouping'] !== undefined && !GROUPINGS.includes(rules['grouping'] as Grouping)) err('$.rules.grouping', `must be one of ${GROUPINGS.join(', ')}`);
      for (const k of ['prefix', 'name', 'author', 'description'] as const) if (rules[k] !== undefined) str(rules[k], `$.rules.${k}`);
      if (rules['date'] !== undefined && (typeof rules['date'] !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(rules['date']))) err('$.rules.date', 'must be YYYY-MM-DD');
      if (rules['comments'] !== undefined && typeof rules['comments'] !== 'boolean') err('$.rules.comments', 'must be a boolean');
      if (rules['hashPlaceholder'] !== undefined && typeof rules['hashPlaceholder'] !== 'boolean') err('$.rules.hashPlaceholder', 'must be a boolean');
      const hash = rules['hash'];
      const isHash = (h: unknown) => typeof h === 'string' && HASH_RE.test(h);
      if (hash !== undefined && !(isHash(hash) || (Array.isArray(hash) && hash.length > 0 && hash.every(isHash)))) {
        err('$.rules.hash', 'must be an MD5/SHA-1/SHA-256 hex string or a non-empty array of them');
      }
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
        const cp = '$.rules.condition';
        const intMin = (k: string, min: number, required: boolean) => {
          if (c === undefined || !isObj(c)) return;
          if (c[k] === undefined && !required) return;
          if (!Number.isInteger(c[k]) || (c[k] as number) < min) err(`${cp}.${k}`, `must be an integer ≥ ${min}`);
        };
        const family = () => {
          if (isObj(c) && c['family'] !== undefined && !FAMILIES.includes(c['family'] as Family)) err(`${cp}.family`, `must be one of ${FAMILIES.join(', ')}`);
        };
        if (!isObj(c)) err(cp, 'must be an object');
        else if (c['template'] === 'any' || c['template'] === 'all') only(c, cp, ['template']);
        else if (c['template'] === 'n_of') {
          only(c, cp, ['template', 'n', 'family']);
          intMin('n', 1, true);
          family();
        } else if (c['template'] === 'count') {
          only(c, cp, ['template', 'n', 'family']);
          intMin('n', 0, true);
          family();
        } else if (c['template'] === 'each_family') {
          only(c, cp, ['template', 'n']);
          intMin('n', 1, false);
        } else if (c['template'] === 'adjacent') {
          only(c, cp, ['template', 'distance']);
          intMin('distance', 1, false);
        } else if (c['template'] === 'raw') {
          only(c, cp, ['template', 'expr']);
          str(c['expr'], `${cp}.expr`);
        } else err(`${cp}.template`, `must be one of ${CONDITION_TEMPLATES.join(', ')}`);
      }
      const gates = rules['gates'];
      if (gates !== undefined) {
        if (!isObj(gates)) err('$.rules.gates', 'must be an object');
        else {
          only(gates, '$.rules.gates', ['pe', 'filesize']);
          if (gates['pe'] !== undefined && typeof gates['pe'] !== 'boolean') err('$.rules.gates.pe', 'must be a boolean');
          const fs = gates['filesize'];
          if (fs !== undefined && !((Number.isInteger(fs) && (fs as number) >= 1) || (typeof fs === 'string' && FILESIZE_RE.test(fs)))) {
            err('$.rules.gates.filesize', 'must be an integer ≥ 1 or a size like 5MB / 512KB');
          }
        }
      }
    }
  }

  const options = input['options'];
  if (options !== undefined) {
    if (!isObj(options)) err('$.options', 'must be an object');
    else {
      only(options, '$.options', ['dedupe', 'maxPatternsPerRule', 'minQuality']);
      if (options['minQuality'] !== undefined && !QUALITIES.includes(options['minQuality'] as Quality)) err('$.options.minQuality', `must be one of ${QUALITIES.join(', ')}`);
      if (options['dedupe'] !== undefined && typeof options['dedupe'] !== 'boolean') err('$.options.dedupe', 'must be a boolean');
      const m = options['maxPatternsPerRule'];
      if (m !== undefined && (!Number.isInteger(m) || (m as number) < 1)) err('$.options.maxPatternsPerRule', 'must be an integer ≥ 1');
    }
  }

  return errs.length ? { diagnostics: errs } : { spec: input as unknown as SpecV1, diagnostics: [] };
}
