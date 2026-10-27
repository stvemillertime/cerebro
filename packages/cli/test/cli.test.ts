import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HAVE_YR, assertCompiles } from '../../core/test/helpers.ts';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const BIN = join(ROOT, 'packages/cli/src/bin.ts');

function cerebro(args: string[], stdin = '') {
  const r = spawnSync(process.execPath, ['--conditions=source', BIN, ...args], { cwd: ROOT, input: stdin, encoding: 'utf8' });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe('cerebro gen', () => {
  it('reads values from stdin and emits compiling .yar (exit 0)', () => {
    const r = cerebro(['gen', '-t', 'flipflop,reverse|wide|base64', '--date', '2026-10-26'], 'VirtualAlloc\nkernel32.dll\n\n# comment\n');
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /rule cerebro_flipflop \{/);
    assert.match(r.stdout, /\$kernel32_dll_reverse_wide_base64 = "lld.23lenrek" wide base64/);
    assert.match(r.stderr, /self-test \d+\/\d+/);
    if (HAVE_YR) assert.match(r.stderr, /yara-x-cli [\d.]+: compiled/, 'auto validator prefers yr');
    assertCompiles(r.stdout);
  });

  it('json output has patterns, validation and diagnostics', () => {
    const r = cerebro(['gen', '-s', 'VirtualAlloc', '-s', 'abc', '-t', 'fallchill', '-F', 'json']);
    assert.equal(r.code, 0, r.stderr);
    const j = JSON.parse(r.stdout);
    assert.equal(j.exitCode, 0);
    assert.equal(j.validation.compiled, true);
    assert.deepEqual(j.validation.selfTest.failed, []);
    assert.deepEqual(j.patterns.map((p: { preview: string }) => p.preview), ['VrigfzoAoolx', 'zyx']);
    assert.ok(j.diagnostics.some((d: { code: string }) => d.code === 'pattern/short'));
    assert.equal(typeof j.yar, 'string');
  });

  it('jsonl output is one object per line ending with a summary', () => {
    const r = cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse,rot13', '-F', 'jsonl']);
    assert.equal(r.code, 0, r.stderr);
    const rows = r.stdout.trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual([...new Set(rows.map((x) => x.type))], ['rule', 'pattern', 'summary']);
    assert.equal(rows.at(-1).exitCode, 0);
  });

  it('runs a spec file with list buckets', () => {
    const r = cerebro(['gen', '--spec', 'examples/stairwell-classic.json', '-q']);
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /rule Methodology_Mutation_flipflop/);
    assert.match(r.stdout, /\$CallNamedPipe_flipflop = "aCllaNemPdpie"/);
  });

  it('--emit-spec round-trips through --spec -', () => {
    const args = ['-s', 'VirtualAlloc', '-t', 'flipflop,caesar(n=3)', '-m', 'ascii,wide', '-g', 'combined', '--name', 'Combo', '--date', '2026-10-26', '--meta', 'tlp=clear'];
    const spec = cerebro(['gen', ...args, '--emit-spec']);
    assert.equal(spec.code, 0, spec.stderr);
    assert.deepEqual(JSON.parse(spec.stdout).pipelines, ['flipflop | ascii | wide', 'caesar(n=3) | ascii | wide']);
    const direct = cerebro(['gen', ...args, '-q']);
    const viaSpec = cerebro(['gen', '--spec', '-', '-q'], spec.stdout);
    assert.equal(viaSpec.code, 0, viaSpec.stderr);
    assert.equal(viaSpec.stdout, direct.stdout);
    assert.match(direct.stdout, /tlp = "clear"/);
  });

  it('writes to --output', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerebro-cli-'));
    try {
      const out = join(dir, 'r.yar');
      const r = cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse', '-o', out, '-q', '--validator', 'wasm']);
      assert.equal(r.code, 0, r.stderr);
      assert.equal(r.stdout, '');
      assertCompiles(readFileSync(out, 'utf8'));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exit 1 on YARA-X compile errors', () => {
    const r = cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse', '--condition-raw', '$nope']);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /error\[E\d+\] cerebro_reverse/);
  });

  it('condition, family and gate flags', () => {
    const r = cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse,flipflop,hex', '-g', 'combined', '--count', '1', '--family', 'rearrange', '--pe', '--max-filesize', '5MB', '--date', '2026-10-26']);
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /condition:\n {4}uint16\(0\) == 0x5a4d and filesize < 5MB and \(\(#VirtualAlloc_reverse \+ #VirtualAlloc_flipflop\) > 1\)/);
    assert.match(r.stdout, /\$_VirtualAlloc_hex = /);
    assertCompiles(r.stdout);
    const h = cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse', '--hash', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '-q']);
    assert.match(h.stdout, /hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/);
    assert.match(cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse', '--hash-placeholder', '-q']).stdout, /hash = "TODO/);
    const mq = cerebro(['gen', '-s', 'VirtualAlloc', '-s', 'abc', '-t', 'reverse', '--min-quality', 'ok', '-q']);
    assert.equal(mq.code, 0, mq.stderr);
    assert.match(mq.stdout, /\$VirtualAlloc_reverse/);
    assert.doesNotMatch(mq.stdout, /\$abc_reverse/);
    const each = cerebro(['gen', '-s', 'VirtualAlloc', '-s', 'kernel32.dll', '-t', 'reverse,hex', '-g', 'per-family', '--condition', 'each', '--max-filesize', '4096', '-q']);
    assert.equal(each.code, 0, each.stderr);
    assert.match(each.stdout, /rule cerebro_rearrange \{[\s\S]*filesize < 4096 and \(1 of them\)/);
    for (const bad of [
      ['--family', 'case'],
      ['--family', 'nope', '--count', '1'],
      ['--count', '1', '--condition', '2'],
      ['--count', 'x'],
      ['--condition', 'each:0'],
      ['--max-filesize', '5GB'],
      ['--hash', 'nothex'],
      ['--min-quality', 'great'],
    ]) {
      assert.equal(cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'reverse', ...bad]).code, 2, bad.join(' '));
    }
  });

  it('exit 2 on validation failures and usage errors', () => {
    assert.equal(cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'nocase|xor']).code, 2);
    assert.equal(cerebro(['gen', '-s', 'VirtualAlloc', '-t', 'nosuch']).code, 2);
    assert.equal(cerebro(['gen', '-s', 'abc', '-t', 'reverse', '--strict']).code, 2);
    assert.equal(cerebro(['gen', '--nope']).code, 2);
    assert.equal(cerebro(['gen', '-t', 'reverse'], '').code, 2);
    assert.equal(cerebro(['gen', '-s', 'x', '-t', 'reverse', '-F', 'xml']).code, 2);
    const bad = cerebro(['gen', '--spec', '-'], '{"version": 9}');
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /spec\/invalid/);
  });
});

describe('other commands', () => {
  it('transforms --json lists the registry', () => {
    const r = cerebro(['transforms', '--json']);
    assert.equal(r.code, 0);
    const ids = JSON.parse(r.stdout).map((t: { id: string }) => t.id);
    for (const id of ['wide', 'base64', 'xor', 'flipflop', 'fallchill', 'swap4', 'rot47', 'add', 'alternate']) assert.ok(ids.includes(id), id);
    assert.match(cerebro(['transforms']).stdout, /Tier 0/);
  });

  it('schema prints the spec JSON Schema', () => {
    assert.match(JSON.parse(cerebro(['schema']).stdout).$id, /spec\.v1\.json$/);
  });

  it('check compiles .yar files', () => {
    const ok = cerebro(['check', 'legacy/Methodology_Mutation_FLIPFLOP_Sample_Rules.yar', 'legacy/Methodology_Mutation_StackPush_Sample_Rules.yar']);
    assert.equal(ok.code, 0, ok.stderr);
    assert.equal((ok.stdout.match(/PASS/g) ?? []).length, 2);
    const dir = mkdtempSync(join(tmpdir(), 'cerebro-cli-'));
    try {
      writeFileSync(join(dir, 'bad.yar'), 'rule b { strings: $a = { [0-1] 41 } condition: $a }');
      const bad = cerebro(['check', join(dir, 'bad.yar')]);
      assert.equal(bad.code, 1);
      assert.match(bad.stderr, /expecting BYTE/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('--version and --help', () => {
    assert.match(cerebro(['--version']).stdout, /^2\.\d+\.\d+/);
    assert.equal(cerebro(['--help']).code, 0);
    assert.equal(cerebro([]).code, 2);
  });
});
