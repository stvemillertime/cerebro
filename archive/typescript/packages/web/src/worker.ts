/// <reference lib="webworker" />
// Engine worker: runs generate() with the pinned YARA-X WASM build, so big lists don't freeze
// the page, and scans dropped files. Nothing leaves the browser.
import { type GenerateResult, diag, generate, parseYaraXReport, renderRuleset, report, toHex, yaraXScanner, yaraXValidator } from '@cerebro/core';
import init, * as yx from '@virustotal/yara-x';
import type { PatternHit, Request, Response, ScanReport } from './protocol.ts';

declare const self: DedicatedWorkerGlobalScope;

const ready = init();
let last: GenerateResult | undefined;

const MAX_MATCHES = 50;
const SHOWN_MATCHES = 8;
const CONTEXT = 16;

async function onGenerate(msg: Extract<Request, { type: 'generate' }>): Promise<Response> {
  await ready;
  const t0 = performance.now();
  const resolveList = async (ref: string) => {
    if (!/^[A-Za-z0-9_.-]+$/.test(ref)) throw new Error('only lists/ bucket names are supported in the browser');
    const res = await fetch(new URL(`${ref.replace(/\.txt$/, '')}.txt`, msg.listsBase));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.text()).split(/\r?\n/);
  };
  const opts = { resolveList, validator: yaraXValidator(yx), scanner: yaraXScanner(yx) };
  try {
    last = await generate(msg.spec, { ...opts, selfTest: msg.selfTest });
  } catch (e) {
    if (!msg.selfTest) throw e;
    // yara-x 1.21.0 WASM can panic (`unreachable`) in Rules.scan in browsers on some many-rule
    // rulesets that scan fine in Node. Keep the compiled rule and say the self-test didn't run.
    last = await generate(msg.spec, { ...opts, selfTest: false });
    last.diagnostics.push(diag('warning', 'selftest/engine-crash', `self-test skipped: the YARA-X WASM scanner crashed in this browser (${(e as Error).message}). Try combined grouping, or run \`cerebro gen\` for a full self-test.`));
  }
  return { type: 'generate', id: msg.id, report: report(last), ms: Math.round(performance.now() - t0) };
}

type YxMatches = { identifier: string; patterns: { identifier: string; matches: { offset: number; length: number }[] }[] }[];

function scanWith(source: string, data: Uint8Array): YxMatches {
  const c = new yx.Compiler();
  try {
    c.addSource(source);
    const rules = c.build();
    const scanner = new yx.Scanner(rules);
    try {
      scanner.setMaxMatchesPerPattern(MAX_MATCHES);
      scanner.setTimeoutMs(30_000);
      return scanner.scan(data).matches as YxMatches;
    } finally {
      scanner.free();
      rules.free();
    }
  } finally {
    c.free();
  }
}

async function onScan(msg: Extract<Request, { type: 'scan' }>): Promise<Response> {
  await ready;
  const data = new Uint8Array(msg.data);
  const scan: ScanReport = { file: msg.name, size: data.length, fired: [], hits: [], diagnostics: [] };
  if (!last?.source || last.validation?.compiled === false) {
    scan.diagnostics.push(diag('error', 'scan/no-rules', 'generate a rule that compiles first'));
    return { type: 'scan', id: msg.id, scan };
  }
  try {
    scan.fired = scanWith(last.source, data).map((m) => m.identifier);
    // Same rules with `any of them`, so every pattern reports its offsets even when a gate or condition blocks the rule.
    const open = renderRuleset(last.renderRules, { conditionOverride: 'any of them' }).text;
    for (const m of scanWith(open, data)) {
      for (const p of m.patterns) {
        if (p.matches.length === 0) continue;
        const hit: PatternHit = { rule: m.identifier, pattern: p.identifier, count: p.matches.length, matches: [] };
        for (const { offset, length } of p.matches.slice(0, SHOWN_MATCHES)) {
          const hex = (a: number, b: number) => toHex(data.subarray(Math.max(0, a), Math.min(data.length, b)));
          hit.matches.push({ offset, length, before: hex(offset - CONTEXT, offset), hit: hex(offset, offset + Math.min(length, 64)), after: hex(offset + length, offset + length + CONTEXT) });
        }
        scan.hits.push(hit);
      }
    }
  } catch (e) {
    const text = String((e as Error).message ?? e);
    const parsed = parseYaraXReport(text);
    scan.diagnostics.push(...(parsed.length ? parsed : [diag('error', 'scan/failed', text)]));
  }
  return { type: 'scan', id: msg.id, scan };
}

self.onmessage = async (ev: MessageEvent<Request>) => {
  const msg = ev.data;
  let res: Response;
  try {
    res = msg.type === 'generate' ? await onGenerate(msg) : await onScan(msg);
  } catch (e) {
    res = { type: 'error', id: msg.id, message: (e as Error).message ?? String(e) };
  }
  self.postMessage(res);
};
