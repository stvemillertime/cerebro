// Web UI logic that doesn't need a DOM: share-hash codec, UI state ⇄ spec v1, presets.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as yx from '@virustotal/yara-x';
import { generate, getTransform, validateSpec, yaraXScanner, yaraXValidator } from '@cerebro/core';
import { decodeShare, encodeShare, fromBase64Url, toBase64Url } from '../src/share.ts';
import { DEFAULT_STATE, fromSpec, setArgs, singleStep, toSpec, toggleTransform } from '../src/state.ts';
import { PRESETS } from '../src/presets.ts';

const entry = createRequire(import.meta.url).resolve('@virustotal/yara-x');
yx.initSync({ module: readFileSync(join(dirname(entry), 'yara_x_js_bg.wasm')) });
const opts = { validator: yaraXValidator(yx), scanner: yaraXScanner(yx) };

const root = fileURLToPath(new URL('../../../', import.meta.url));
const specFiles = [join(root, 'examples/stairwell-classic.json'), ...readdirSync(join(root, 'tests/golden')).filter((f) => f.endsWith('.json')).map((f) => join(root, 'tests/golden', f))];
const strip = ({ $schema: _s, ...spec }: Record<string, unknown>) => spec;

describe('share codec', () => {
  it('base64url round-trips every byte value', () => {
    const bytes = Uint8Array.from({ length: 70000 }, (_, i) => (i * 7) & 0xff);
    assert.deepEqual(fromBase64Url(toBase64Url(bytes)), bytes);
    assert.match(toBase64Url(bytes), /^[A-Za-z0-9_-]+$/);
  });

  it('compresses specs into the hash and reads them back', async () => {
    const spec = toSpec({ ...DEFAULT_STATE, text: Array.from({ length: 200 }, (_, i) => `Value${i}`).join('\n'), pe: true });
    const hash = await encodeShare(spec);
    assert.match(hash, /^z=/);
    assert.ok(hash.length < JSON.stringify(spec).length / 2, 'compressed hash should be much shorter');
    assert.deepEqual(await decodeShare(`#${hash}`), spec);
  });

  it('reads the uncompressed fallback and ignores other hashes', async () => {
    const spec = { version: 1, inputs: ['a'], pipelines: ['reverse'] };
    assert.deepEqual(await decodeShare(`j=${toBase64Url(new TextEncoder().encode(JSON.stringify(spec)))}`), spec);
    assert.equal(await decodeShare(''), undefined);
    assert.equal(await decodeShare('#section-2'), undefined);
  });
});

describe('UI state ⇄ spec v1', () => {
  it('the default state is a valid spec', () => {
    assert.deepEqual(validateSpec(toSpec(DEFAULT_STATE)).diagnostics, []);
  });

  for (const f of specFiles) {
    it(`round-trips ${f.slice(root.length)}`, () => {
      const spec = JSON.parse(readFileSync(f, 'utf8'));
      assert.deepEqual(toSpec(fromSpec(spec)), strip(spec));
    });
  }

  it('keeps inputs and pipelines the UI cannot edit', () => {
    const spec = {
      version: 1,
      encoding: 'utf16le',
      inputs: ['plain', { hex: '4d5a' }, { value: 'named', name: 'n1' }, { list: 'windows_pipe_functions' }, { list: 'x', encoding: 'utf8' }],
      pipelines: ['reverse', { name: 'chain', steps: ['wide', { id: 'xor', params: { key: '1-4' } }] }],
      rules: { gates: { pe: true, filesize: '5MB' }, condition: { template: 'n_of', n: 2 } },
      options: { minQuality: 'ok', dedupe: false },
    };
    const s = fromSpec(spec);
    assert.equal(s.text, 'plain');
    assert.deepEqual(s.lists, ['windows_pipe_functions']);
    assert.equal(s.pe, true);
    assert.equal(s.minQuality, 'ok');
    assert.equal(s.extraInputs.length, 3);
    assert.equal(s.extraPipelines.length, 1);
    const back = toSpec(s);
    assert.deepEqual(back.rules, spec.rules);
    assert.deepEqual(back.options, spec.options);
    assert.equal(back.inputs.length, spec.inputs.length);
    assert.deepEqual(toSpec({ ...s, pe: false }).rules?.gates, { filesize: '5MB' });
  });

  it('rejects structurally invalid specs', () => {
    assert.throws(() => fromSpec({ version: 2 }), /version/);
  });

  it('toggles single-transform pipelines without touching chains', () => {
    let p = ['wide | base64', 'reverse'];
    p = toggleTransform(p, 'caesar', true);
    assert.deepEqual(p, ['wide | base64', 'reverse', 'caesar(n=3)']);
    p = setArgs(p, 'caesar', 'n=5');
    assert.deepEqual(singleStep(p[2]!), { id: 'caesar', args: 'n=5' });
    p = toggleTransform(p, 'reverse', false);
    assert.deepEqual(p, ['wide | base64', 'caesar(n=5)']);
    assert.equal(singleStep('wide | base64'), undefined);
    assert.equal(singleStep('nosuchthing'), undefined);
  });
});

describe('presets', () => {
  for (const preset of PRESETS) {
    it(`${preset.label} compiles and self-tests in YARA-X`, async () => {
      for (const p of preset.pipelines) for (const s of p.split('|')) assert.ok(getTransform(s.trim().replace(/\(.*$/, '')), `${preset.id}: unknown step ${s}`);
      for (const pe of [false, true]) {
        const r = await generate(toSpec({ ...DEFAULT_STATE, text: 'VirtualAlloc\nkernel32.dll\nWinExec', pipelines: preset.pipelines, pe }), opts);
        assert.deepEqual(r.diagnostics.filter((d) => d.severity === 'error').map((d) => `${d.code}: ${d.message}`), []);
        assert.equal(r.validation?.compiled, true);
        assert.deepEqual(r.validation?.selfTest?.failed, []);
        assert.equal(r.rules.length, preset.pipelines.length);
        if (pe) assert.ok(r.rules.every((rule) => rule.condition.startsWith('uint16(0) == 0x5a4d and ')));
        else assert.ok(r.rules.every((rule) => rule.condition === 'any of them'));
      }
    });
  }
});
