import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ALLOWED_MODS, COMPAT_MATRIX, MODIFIER_ORDER, checkModifiers, checkPattern, latin1 } from '../src/index.ts';
import type { Modifier, ModifierKind } from '../src/index.ts';
import { HAVE_YR, wasmCheck, yrCheck } from './helpers.ts';

const mod = (k: ModifierKind): Modifier => (k === 'xor' ? { kind: 'xor', min: 1, max: 255 } : ({ kind: k } as Modifier));
const engine = (pattern: string) => {
  const src = `rule t { strings: $a = ${pattern} condition: $a }`;
  const w = wasmCheck(src);
  if (HAVE_YR) assert.deepEqual(yrCheck(src).map((d) => d.code), w.map((d) => d.code), `yr and wasm disagree on ${pattern}`);
  return w;
};
const engineRejects = (pattern: string) => engine(pattern).some((d) => d.severity === 'error');

describe('compat matrix matches the YARA-X engine', () => {
  for (let i = 0; i < MODIFIER_ORDER.length; i++) {
    for (let j = i + 1; j < MODIFIER_ORDER.length; j++) {
      const a = MODIFIER_ORDER[i]!;
      const b = MODIFIER_ORDER[j]!;
      it(`${a} + ${b}`, () => {
        const ours = checkModifiers('text', [mod(a), mod(b)]).some((d) => d.severity === 'error');
        const theirs = engineRejects(`"abcdefgh" ${a} ${b}`);
        assert.equal(ours, theirs, `cerebro says ${ours ? 'blocked' : 'ok'}, YARA-X says ${theirs ? 'error' : 'ok'}`);
      });
    }
  }

  for (const kind of ['hex', 'regex'] as const) {
    for (const k of MODIFIER_ORDER) {
      it(`${kind} + ${k}`, () => {
        const ours = !ALLOWED_MODS[kind].includes(k);
        const pattern = kind === 'hex' ? `{ 41 42 43 44 } ${k}` : `/abcd/ ${k}`;
        assert.equal(ours, engineRejects(pattern));
      });
    }
  }

  it('every matrix entry is a real pair', () => {
    for (const r of COMPAT_MATRIX) assert.ok(MODIFIER_ORDER.includes(r.a) && MODIFIER_ORDER.includes(r.b));
  });
});

describe('value checks', () => {
  it('base64 needs ≥ 3 bytes, like YARA-X', () => {
    const p = (v: string) => ({ kind: 'text' as const, value: latin1(v), mods: [mod('base64')] });
    assert.ok(checkPattern(p('ab')).some((d) => d.code === 'compat/base64-short'));
    assert.ok(engineRejects('"ab" base64'));
    assert.ok(!checkPattern(p('abc')).some((d) => d.severity === 'error'));
    assert.ok(!engineRejects('"abc" base64'));
  });

  it('custom base64 alphabets must be 64 distinct chars', () => {
    const bad = checkModifiers('text', [{ kind: 'base64', alphabet: 'abc' }]);
    assert.ok(bad.some((d) => d.code === 'compat/base64-alphabet' && d.severity === 'error'));
    assert.ok(engineRejects('"abcd" base64("abc")'));
  });

  it('xor range must be 0–255 and ordered', () => {
    assert.ok(checkModifiers('text', [{ kind: 'xor', min: 9, max: 2 }]).some((d) => d.code === 'compat/xor-range'));
    assert.ok(engineRejects('"abcd" xor(9-2)'));
  });

  it('warns about xor + fullword semantics', () => {
    assert.ok(checkModifiers('text', [mod('xor'), mod('fullword')]).some((d) => d.code === 'compat/xor-fullword' && d.severity === 'warning'));
  });

  it('nocase on case-sensitive output is an error', () => {
    assert.ok(checkModifiers('text', [mod('nocase')], { caseSensitive: 'add' }).some((d) => d.code === 'compat/case-sensitive'));
  });
});
