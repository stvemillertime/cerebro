// Test helpers: YARA-X via the pinned WASM build, and `yr check` (yara-x-cli) when installed.
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import assert from 'node:assert/strict';
import * as yx from '@virustotal/yara-x';
import { type Diagnostic, type GenerateOptions, type GenerateResult, type Scanner, generate, parseYaraXReport, yaraXScanner, yaraXValidator } from '../src/index.ts';

const entry = createRequire(import.meta.url).resolve('@virustotal/yara-x');
yx.initSync({ module: readFileSync(join(dirname(entry), 'yara_x_js_bg.wasm')) });

export const wasmValidator = yaraXValidator(yx);
export const wasmScanner = yaraXScanner(yx);

export const HAVE_YR = spawnSync('yr', ['--version']).status === 0;
if (!HAVE_YR) process.emitWarning('yr (yara-x-cli) not in PATH: `yr check` assertions are skipped');

/** `yr check` a source string; returns parsed diagnostics. */
export function yrCheck(source: string): Diagnostic[] {
  const dir = mkdtempSync(join(tmpdir(), 'cerebro-test-'));
  const file = join(dir, 'rules.yar');
  try {
    writeFileSync(file, source);
    let out: string;
    try {
      out = execFileSync('yr', ['check', file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      const err = e as { stdout?: string; stderr?: string };
      out = `${err.stdout ?? ''}\n${err.stderr ?? ''}`;
    }
    return parseYaraXReport(out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function wasmCheck(source: string): Diagnostic[] {
  return wasmValidator.check(source) as Diagnostic[];
}

/** Every generated ruleset must compile cleanly in both the WASM build and `yr check`. */
export function assertCompiles(source: string, opts: { allowWarnings?: string[] } = {}) {
  const allowed = new Set(opts.allowWarnings ?? []);
  for (const [name, found] of [['wasm', wasmCheck(source)], ...(HAVE_YR ? [['yr check', yrCheck(source)] as const] : [])] as const) {
    const bad = found.filter((d) => d.severity === 'error' || !allowed.has(d.code));
    assert.deepEqual(bad.map((d) => `${d.code}: ${d.message}`), [], `${name} reported problems:\n${bad.map((d) => d.raw).join('\n')}\n--- source ---\n${source}`);
  }
}

export const DATE = '2026-10-26';

/** generate() with WASM compile + self-test, then assert yr check agrees. */
export async function gen(spec: Record<string, unknown>, opts: GenerateOptions = {}): Promise<GenerateResult> {
  const result = await generate({ version: 1, rules: { date: DATE }, ...spec }, { validator: wasmValidator, scanner: wasmScanner, ...opts });
  if (result.source) assertCompiles(result.source, { allowWarnings: ['slow_pattern'] });
  return result;
}

export const errors = (r: GenerateResult) => r.diagnostics.filter((d) => d.severity === 'error');

export function scanMatches(source: string, data: Uint8Array): string[] {
  const scanner = wasmScanner.compile(source) as Scanner;
  try {
    return scanner.scan(data).flatMap((m) => m.patterns.map((p) => `${m.rule}:${p}`));
  } finally {
    scanner.dispose?.();
  }
}
