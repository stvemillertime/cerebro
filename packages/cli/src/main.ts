// cerebro — generate validated YARA-X rules from string mutations.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  CEREBRO_VERSION,
  type ConditionSpec,
  type Diagnostic,
  type Family,
  type GenerateResult,
  type Grouping,
  type InputEncoding,
  type InputSpec,
  type PipelineSpec,
  type Quality,
  type SpecV1,
  FAMILIES,
  FILESIZE_RE,
  GROUPINGS,
  HASH_RE,
  INPUT_ENCODINGS,
  QUALITIES,
  build,
  describeTransforms,
  exitCode,
  patternJson,
  report,
  splitTopLevel,
  validate,
} from '@cerebro/core';
import { REPO_ROOT, listResolver } from './lists.ts';
import { type ValidatorChoice, pickValidator, wasmScanner } from './yarax.ts';

const HELP = `cerebro ${CEREBRO_VERSION} — string mutations → validated YARA-X rules

Usage:
  cerebro gen [options]            generate rules
  cerebro transforms [--json]      list available transforms
  cerebro check FILE...            compile .yar files with YARA-X
  cerebro schema                   print the spec v1 JSON Schema
  cerebro --version

gen inputs (combine freely; with none given, values are read from stdin, one per line):
  -s, --string VALUE       a value to mutate (repeatable)
  -f, --file PATH          file with one value per line, '-' for stdin (repeatable)
  -l, --list NAME          a list bucket (lists/NAME.txt) or path (repeatable)
      --hex HEX            raw bytes as hex (repeatable)
  -e, --encoding ENC       ${INPUT_ENCODINGS.join('|')} (default ascii)
      --spec PATH          spec file (JSON, see \`cerebro schema\`), '-' for stdin

gen transforms:
  -t, --transforms LIST    comma-separated pipelines: flipflop,reverse|base64,caesar(n=3)
  -p, --pipeline PIPE      one pipeline, e.g. "utf16swap | reverse | base64" (repeatable)
  -m, --mods LIST          modifiers appended to every pipeline, e.g. ascii,wide

gen rules:
  -g, --grouping G         ${GROUPINGS.join('|')} (default per-pipeline)
      --prefix P           rule name prefix (default cerebro)
      --name N             rule name for --grouping combined
      --condition C        any | all | N (N of them) | each[:N] (N of every family)
                           | adjacent[:D] (anchor, then follower D bytes later; default 8)
      --count N            total matches above N: (#a + #b + …) > N
      --family F           scope N / --count to one family: ${FAMILIES.join('|')}
      --condition-raw EXPR raw condition expression
      --pe                 gate: PE files only (uint16(0) == 0x5a4d)
      --max-filesize SIZE  gate: filesize < SIZE (bytes, or e.g. 5MB, 512KB)
      --author A  --date YYYY-MM-DD
      --description D      may use {target} {inputs} {count} {stories}
      --hash H             sample hash for meta (MD5/SHA-1/SHA-256, repeatable)
      --hash-placeholder   write a hash = "TODO…" line to fill in
      --tag T              rule tag (repeatable)
      --meta K=V           extra meta (repeatable)
      --no-comments        don't annotate pattern lines
      --no-dedupe          keep identical patterns
      --min-quality Q      drop patterns scored below Q: weak | ok | good (see [chip] comments)

gen output and validation:
  -F, --format FMT         yar | json | jsonl (default yar)
  -o, --output PATH        write to a file instead of stdout
      --validator V        auto | yr | wasm | none (default auto: yr if installed, else wasm;
                           none skips compiling and the self-test)
      --no-self-test       skip planted-sample scans (YARA-X WASM)
      --strict             warnings fail validation (exit 2)
      --emit-spec          print the effective spec as JSON and exit
  -q, --quiet              no diagnostics on stderr
  -v, --verbose            also print info diagnostics

Exit codes: 0 ok · 1 YARA-X compile errors · 2 validation failures (bad spec or
pipeline, incompatible modifiers, planted-sample misses, warnings with --strict)
`;

class UsageError extends Error {}

function readStdin(): string {
  try {
    return readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

function parseFamily(f: string | undefined): Family | undefined {
  if (f === undefined) return undefined;
  if (!FAMILIES.includes(f as Family)) throw new UsageError(`--family must be one of ${FAMILIES.join(', ')}`);
  return f as Family;
}

function parseCondition(c: string, family: Family | undefined): ConditionSpec {
  if (c === 'any' || c === 'all') return { template: c };
  if (/^\d+$/.test(c) && Number(c) >= 1) return { template: 'n_of', n: Number(c), ...(family ? { family } : {}) };
  const m = /^(each|adjacent)(?::(\d+))?$/.exec(c);
  if (m && (m[2] === undefined || Number(m[2]) >= 1)) {
    if (m[1] === 'each') return m[2] ? { template: 'each_family', n: Number(m[2]) } : { template: 'each_family' };
    return m[2] ? { template: 'adjacent', distance: Number(m[2]) } : { template: 'adjacent' };
  }
  throw new UsageError(`--condition must be any, all, a number, each[:N] or adjacent[:D] (got ${JSON.stringify(c)})`);
}

function parseMetaValue(v: string): string | number | boolean {
  if (v === 'true' || v === 'false') return v === 'true';
  if (/^-?\d+$/.test(v)) return Number(v);
  return v;
}

/** Build the effective spec from --spec plus flags. Returns the spec and the dir lists resolve against. */
function specFromArgs(values: Record<string, unknown>): { spec: SpecV1; baseDir: string } {
  const v = values as Record<string, string | string[] | boolean | undefined>;
  const arr = (k: string) => (v[k] as string[] | undefined) ?? [];
  let spec: SpecV1 = { version: 1, inputs: [], pipelines: [] };
  let baseDir = process.cwd();
  let stdinUsed = false;

  if (typeof v['spec'] === 'string') {
    const text = v['spec'] === '-' ? ((stdinUsed = true), readStdin()) : readFileSync(v['spec'], 'utf8');
    if (v['spec'] !== '-') baseDir = dirname(resolve(v['spec']));
    try {
      spec = JSON.parse(text) as SpecV1;
    } catch (e) {
      throw new UsageError(`--spec: invalid JSON: ${(e as Error).message}`);
    }
    if (typeof spec !== 'object' || spec === null || Array.isArray(spec)) throw new UsageError('--spec: must be a JSON object');
    spec.inputs ??= [];
    spec.pipelines ??= [];
  }

  const enc = v['encoding'] as string | undefined;
  if (enc !== undefined && !INPUT_ENCODINGS.includes(enc as InputEncoding)) throw new UsageError(`--encoding must be one of ${INPUT_ENCODINGS.join(', ')}`);
  if (enc) spec.encoding = enc as InputEncoding;

  const inputs: InputSpec[] = [];
  inputs.push(...arr('string'));
  for (const f of arr('file')) {
    if (f === '-') stdinUsed = true;
    inputs.push(...lines(f === '-' ? readStdin() : readFileSync(f, 'utf8')));
  }
  inputs.push(...arr('list').map((list) => ({ list })));
  inputs.push(...arr('hex').map((hex) => ({ hex })));
  if (inputs.length === 0 && (spec.inputs?.length ?? 0) === 0 && !stdinUsed && !process.stdin.isTTY) {
    inputs.push(...lines(readStdin()));
  }
  spec.inputs = [...(spec.inputs ?? []), ...inputs];

  const pipelines: PipelineSpec[] = [];
  for (const t of arr('transforms')) pipelines.push(...splitTopLevel(t, ',').map((s) => s.trim()).filter(Boolean));
  pipelines.push(...arr('pipeline'));
  spec.pipelines = [...(spec.pipelines ?? []), ...pipelines];

  const mods = arr('mods').flatMap((m) => splitTopLevel(m, ',').map((s) => s.trim()).filter(Boolean));
  if (mods.length) {
    spec.pipelines = spec.pipelines.map((p) => (typeof p === 'string' ? [p, ...mods].join(' | ') : { ...p, steps: [...p.steps, ...mods] }));
  }

  const rules = { ...(spec.rules ?? {}) };
  const g = v['grouping'] as string | undefined;
  if (g !== undefined) {
    if (!GROUPINGS.includes(g as Grouping)) throw new UsageError(`--grouping must be one of ${GROUPINGS.join(', ')}`);
    rules.grouping = g as Grouping;
  }
  for (const k of ['prefix', 'name', 'author', 'description', 'date'] as const) {
    if (typeof v[k] === 'string') rules[k] = v[k] as string;
  }
  const family = parseFamily(v['family'] as string | undefined);
  const condFlags = ['condition', 'count', 'condition-raw'].filter((k) => typeof v[k] === 'string');
  if (condFlags.length > 1) throw new UsageError(`use only one of ${condFlags.map((k) => `--${k}`).join(', ')}`);
  if (typeof v['condition'] === 'string') rules.condition = parseCondition(v['condition'], family);
  if (typeof v['count'] === 'string') {
    if (!/^\d+$/.test(v['count'])) throw new UsageError(`--count must be a whole number (got ${JSON.stringify(v['count'])})`);
    rules.condition = { template: 'count', n: Number(v['count']), ...(family ? { family } : {}) };
  }
  if (typeof v['condition-raw'] === 'string') rules.condition = { template: 'raw', expr: v['condition-raw'] };
  if (family && !(rules.condition && (rules.condition.template === 'n_of' || rules.condition.template === 'count'))) {
    throw new UsageError('--family needs --condition N or --count N');
  }
  if (v['pe'] || typeof v['max-filesize'] === 'string') {
    const gates = { ...(rules.gates ?? {}) };
    if (v['pe']) gates.pe = true;
    const fs = v['max-filesize'] as string | undefined;
    if (fs !== undefined) {
      if (!FILESIZE_RE.test(fs)) throw new UsageError(`--max-filesize must be bytes or a size like 5MB / 512KB (got ${JSON.stringify(fs)})`);
      gates.filesize = /^\d+$/.test(fs) ? Number(fs) : fs;
    }
    rules.gates = gates;
  }
  if (arr('tag').length) rules.tags = [...(rules.tags ?? []), ...arr('tag')];
  for (const kv of arr('meta')) {
    const i = kv.indexOf('=');
    if (i < 1) throw new UsageError(`--meta expects KEY=VALUE (got ${JSON.stringify(kv)})`);
    rules.meta = { ...(rules.meta ?? {}), [kv.slice(0, i)]: parseMetaValue(kv.slice(i + 1)) };
  }
  if (v['no-comments']) rules.comments = false;
  for (const h of arr('hash')) if (!HASH_RE.test(h)) throw new UsageError(`--hash must be MD5, SHA-1 or SHA-256 hex (got ${JSON.stringify(h)})`);
  if (arr('hash').length) rules.hash = [...(rules.hash === undefined ? [] : typeof rules.hash === 'string' ? [rules.hash] : rules.hash), ...arr('hash')];
  if (v['hash-placeholder']) rules.hashPlaceholder = true;
  if (Object.keys(rules).length) spec.rules = rules;
  if (v['no-dedupe']) spec.options = { ...(spec.options ?? {}), dedupe: false };
  const mq = v['min-quality'] as string | undefined;
  if (mq !== undefined) {
    if (!QUALITIES.includes(mq as Quality)) throw new UsageError(`--min-quality must be one of ${QUALITIES.join(', ')}`);
    spec.options = { ...(spec.options ?? {}), minQuality: mq as Quality };
  }

  return { spec, baseDir };
}

function formatDiag(d: Diagnostic): string {
  const where = [d.rule, d.pattern].filter(Boolean).join(' ');
  const ctx = !d.pattern && d.input ? ` (${d.input}${d.pipeline ? ` | ${d.pipeline}` : ''})` : !d.pattern && d.pipeline ? ` (${d.pipeline})` : '';
  return `${d.severity}[${d.code}]${where ? ` ${where}` : ''}${ctx}: ${d.message}`;
}

function printDiagnostics(result: GenerateResult, verbose: boolean) {
  for (const d of result.diagnostics) {
    if (d.severity === 'info' && !verbose) continue;
    process.stderr.write(`${formatDiag(d)}\n`);
    if (d.origin === 'yara-x' && verbose && d.raw) process.stderr.write(`${d.raw}\n`);
  }
}

function summary(result: GenerateResult, code: number): string {
  const n = (s: string) => result.diagnostics.filter((d) => d.severity === s).length;
  const st = result.validation?.selfTest;
  const parts = [
    `${result.rules.length} rule(s), ${result.patterns.length} pattern(s)`,
    result.validation?.validator ? `${result.validation.validator}: ${result.validation.compiled ? 'compiled' : 'FAILED'}` : 'not compiled',
    st ? `self-test ${st.passed}/${st.samples}` : undefined,
    `${n('error')} error(s), ${n('warning')} warning(s)`,
    `exit ${code}`,
  ];
  return `cerebro: ${parts.filter(Boolean).join(' · ')}\n`;
}

async function cmdGen(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    options: {
      string: { type: 'string', short: 's', multiple: true },
      file: { type: 'string', short: 'f', multiple: true },
      list: { type: 'string', short: 'l', multiple: true },
      hex: { type: 'string', multiple: true },
      encoding: { type: 'string', short: 'e' },
      spec: { type: 'string' },
      transforms: { type: 'string', short: 't', multiple: true },
      pipeline: { type: 'string', short: 'p', multiple: true },
      mods: { type: 'string', short: 'm', multiple: true },
      grouping: { type: 'string', short: 'g' },
      prefix: { type: 'string' },
      name: { type: 'string' },
      condition: { type: 'string' },
      'condition-raw': { type: 'string' },
      count: { type: 'string' },
      family: { type: 'string' },
      pe: { type: 'boolean' },
      'max-filesize': { type: 'string' },
      author: { type: 'string' },
      description: { type: 'string' },
      date: { type: 'string' },
      tag: { type: 'string', multiple: true },
      meta: { type: 'string', multiple: true },
      'no-comments': { type: 'boolean' },
      hash: { type: 'string', multiple: true },
      'hash-placeholder': { type: 'boolean' },
      'no-dedupe': { type: 'boolean' },
      'min-quality': { type: 'string' },
      format: { type: 'string', short: 'F', default: 'yar' },
      output: { type: 'string', short: 'o' },
      validator: { type: 'string', default: 'auto' },
      'no-self-test': { type: 'boolean' },
      strict: { type: 'boolean' },
      'emit-spec': { type: 'boolean' },
      quiet: { type: 'boolean', short: 'q' },
      verbose: { type: 'boolean', short: 'v' },
      'lists-dir': { type: 'string', multiple: true },
    },
  });
  const format = values.format!;
  if (!['yar', 'json', 'jsonl'].includes(format)) throw new UsageError('--format must be yar, json or jsonl');
  const validatorChoice = values.validator as ValidatorChoice;
  if (!['auto', 'yr', 'wasm', 'none'].includes(validatorChoice)) throw new UsageError('--validator must be auto, yr, wasm or none');

  const { spec, baseDir } = specFromArgs(values);
  if (values['emit-spec']) {
    process.stdout.write(`${JSON.stringify(spec, null, 2)}\n`);
    return 0;
  }
  // With --spec, the core validates the spec and reports precise errors instead.
  if (values.spec === undefined) {
    if (spec.inputs.length === 0) throw new UsageError('no inputs: use -s, -f, -l, --hex, --spec, or pipe values on stdin');
    if (spec.pipelines.length === 0) throw new UsageError('no transforms: use -t or -p (see `cerebro transforms`)');
  }

  const opts = {
    resolveList: listResolver(baseDir, (values['lists-dir'] ?? []).map((d) => resolve(d))),
    ...(validatorChoice !== 'none' ? { validator: pickValidator(validatorChoice)!, scanner: wasmScanner() } : {}),
    selfTest: !values['no-self-test'],
  };
  const result = await validate(await build(spec, opts), opts);
  const code = exitCode(result, { strict: !!values.strict });

  let out: string;
  if (format === 'yar') out = result.source;
  else if (format === 'json') out = `${JSON.stringify({ ...report(result), exitCode: code }, null, 2)}\n`;
  else {
    const rows: unknown[] = [
      ...result.rules.map((r) => ({ type: 'rule', name: r.name, condition: r.condition, patterns: r.patterns })),
      ...result.patterns.map((p) => ({ type: 'pattern', ...patternJson(p) })),
      ...result.diagnostics.map((d) => ({ type: 'diagnostic', ...d })),
      { type: 'summary', cerebroVersion: result.cerebroVersion, exitCode: code, validation: result.validation ?? null, yar: result.source },
    ];
    out = rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
  }
  if (values.output) writeFileSync(values.output, out);
  else process.stdout.write(out);

  if (!values.quiet) {
    if (format === 'yar' || values.verbose) printDiagnostics(result, !!values.verbose);
    process.stderr.write(summary(result, code));
  }
  return code;
}

function cmdTransforms(argv: string[]): number {
  const { values } = parseArgs({ args: argv, options: { json: { type: 'boolean' } } });
  const all = describeTransforms();
  if (values.json) {
    process.stdout.write(`${JSON.stringify(all, null, 2)}\n`);
    return 0;
  }
  for (const tier of [...new Set(all.map((t) => t.tier))]) {
    process.stdout.write(`\nTier ${tier}${tier === 0 ? ' — native modifiers (emitted, not expanded)' : ''}\n`);
    for (const t of all.filter((x) => x.tier === tier)) {
      const params = t.params.map((p) => `${p.name}${p.required ? '' : '?'}`).join(',');
      process.stdout.write(`  ${(t.id + (params ? `(${params})` : '')).padEnd(22)} ${t.description}\n`);
    }
  }
  process.stdout.write('\nChain steps with |, e.g. -p "reverse | wide | base64". Modifiers always run last.\n');
  return 0;
}

async function cmdCheck(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: { validator: { type: 'string', default: 'auto' } } });
  if (positionals.length === 0) throw new UsageError('check: give one or more .yar files');
  const validator = pickValidator(values.validator as ValidatorChoice);
  if (!validator) throw new UsageError('check: --validator none makes no sense here');
  let code = 0;
  for (const f of positionals) {
    const found = await validator.check(readFileSync(f, 'utf8'));
    const errors = found.filter((d) => d.severity === 'error').length;
    for (const d of found) process.stderr.write(`${d.raw ?? formatDiag(d)}\n`);
    process.stdout.write(`[ ${errors ? 'FAIL' : found.length ? 'WARN' : 'PASS'} ] ${f}\n`);
    if (errors) code = 1;
  }
  return code;
}

export async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  try {
    switch (cmd) {
      case 'gen':
        return await cmdGen(rest);
      case 'transforms':
        return cmdTransforms(rest);
      case 'check':
        return await cmdCheck(rest);
      case 'schema':
        process.stdout.write(readFileSync(join(REPO_ROOT, 'schema', 'spec.v1.json'), 'utf8'));
        return 0;
      case '--version':
      case 'version':
        process.stdout.write(`${CEREBRO_VERSION}\n`);
        return 0;
      case undefined:
      case '-h':
      case '--help':
      case 'help':
        process.stdout.write(HELP);
        return cmd === undefined ? 2 : 0;
      default:
        throw new UsageError(`unknown command ${JSON.stringify(cmd)}`);
    }
  } catch (e) {
    if (e instanceof UsageError || (e as { code?: string }).code?.startsWith('ERR_PARSE_ARGS')) {
      process.stderr.write(`cerebro: ${(e as Error).message}\nRun \`cerebro --help\` for usage.\n`);
      return 2;
    }
    throw e;
  }
}
