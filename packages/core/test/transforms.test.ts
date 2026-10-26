import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { TRANSFORMS, describeTransforms, encodeInput, fromHex, latin1, resolveStep, rng, toHex } from '../src/index.ts';
import type { BytesTransform, Params } from '../src/index.ts';

const bytesTransforms = TRANSFORMS.filter((t): t is BytesTransform => t.kind === 'bytes');

/** A single-valued param set for transforms with required params. */
function sampleParams(t: BytesTransform): Params {
  const p: Params = {};
  for (const spec of t.params) {
    if (spec.default !== undefined) p[spec.name] = spec.default;
    else if (spec.type === 'int' || spec.type === 'range') p[spec.name] = spec.min ?? 1;
  }
  return p;
}

describe('transform registry', () => {
  it('has unique ids, labels, descriptions', () => {
    assert.equal(new Set(TRANSFORMS.map((t) => t.id)).size, TRANSFORMS.length);
    for (const t of TRANSFORMS) {
      assert.ok(t.label && t.description, t.id);
      assert.ok(t.tier === 0 || t.tier === 1, `${t.id} is Tier 0/1 in Phase 1`);
    }
  });

  it('describes itself as JSON', () => {
    const json = JSON.parse(JSON.stringify(describeTransforms()));
    assert.equal(json.length, TRANSFORMS.length);
    assert.ok(json.every((t: { id: string; params: unknown[] }) => typeof t.id === 'string' && Array.isArray(t.params)));
  });

  it('every bytes transform has known-answer examples', () => {
    for (const t of bytesTransforms) assert.ok(t.examples.length > 0, `${t.id} needs examples`);
  });
});

describe('known-answer examples', () => {
  for (const t of bytesTransforms) {
    for (const ex of t.examples) {
      it(`${t.id}(${JSON.stringify(ex.params ?? {})}) ${JSON.stringify(ex.input)}`, () => {
        const step = resolveStep({ id: t.id, ...(ex.params ? { params: ex.params as Record<string, string | number> } : {}) });
        const out = t.apply(latin1(ex.input), step.params);
        const expected = ex.outputHex !== undefined ? fromHex(ex.outputHex) : latin1(ex.output!);
        assert.equal(toHex(out[0]!.bytes), toHex(expected));
      });
    }
  }

  // Legacy bug #1: FALLCHILL skipped a and z.
  it('fallchill maps a and z (legacy off-by-one)', () => {
    const t = bytesTransforms.find((x) => x.id === 'fallchill')!;
    assert.equal(toHex(t.apply(latin1('az'), {})[0]!.bytes), toHex(latin1('za')));
  });
});

describe('round-trip decode(apply(x)) == x', () => {
  const r = rng(42);
  const inputs = [
    latin1('VirtualAlloc'),
    latin1('kernel32.dll'),
    latin1('a'),
    latin1('AbC xYz 0123 !@#'),
    encodeInput('Wöx', 'utf8'),
    ...Array.from({ length: 20 }, (_, i) => Uint8Array.from({ length: 1 + i * 3 }, () => Math.floor(r() * 256))),
  ];
  for (const t of bytesTransforms.filter((x) => x.decode)) {
    it(t.id, () => {
      const p = sampleParams(t);
      for (const input of inputs) {
        if (t.id === 'utf16swap' && input.length % 2) continue;
        for (const v of t.apply(input, p)) assert.equal(toHex(t.decode!(v.bytes, p)), toHex(input), `${t.id} on ${toHex(input)}`);
      }
    });
  }
});

describe('transforms are pure', () => {
  // Regression: an in-place reverse on a subarray mutated the caller's input.
  for (const t of bytesTransforms) {
    it(`${t.id} does not mutate its input`, () => {
      const input = latin1('VirtualAllocEx!');
      const copy = input.slice();
      const p = sampleParams(t);
      try {
        t.apply(t.id === 'utf16swap' ? input.subarray(0, 14) : input, p);
      } catch {
        /* errors are fine; mutation isn't */
      }
      assert.equal(toHex(input), toHex(copy));
    });
  }
});

describe('parameterized transforms', () => {
  it('add with a key range emits one variant per key', () => {
    const step = resolveStep({ id: 'add', params: { k: '1-3' } });
    const out = (step.transform as BytesTransform).apply(latin1('abc'), step.params);
    assert.deepEqual(
      out.map((v) => [v.variant, toHex(v.bytes)]),
      [
        ['k01', '626364'],
        ['k02', '636465'],
        ['k03', '646566'],
      ],
    );
  });

  it('rejects out-of-range and missing params', () => {
    assert.throws(() => resolveStep({ id: 'caesar' }), /requires parameter n/);
    assert.throws(() => resolveStep({ id: 'caesar', params: { n: 26 } }), /out of range/);
    assert.throws(() => resolveStep({ id: 'rol', params: { n: '0-3' } }), /out of range/);
    assert.throws(() => resolveStep({ id: 'swap4', params: { tail: 'drop' } }), /must be one of/);
    assert.throws(() => resolveStep({ id: 'reverse', params: { x: 1 } }), /no parameter/);
  });

  it('alternate emits both phases', () => {
    const t = bytesTransforms.find((x) => x.id === 'alternate')!;
    assert.deepEqual(
      t.apply(latin1('abcd'), {}).map((v) => new TextDecoder().decode(v.bytes)),
      ['aBcD', 'AbCd'],
    );
  });

  it('utf16swap needs even length', () => {
    const t = bytesTransforms.find((x) => x.id === 'utf16swap')!;
    assert.throws(() => t.apply(latin1('abc'), {}), /even/);
    assert.equal(toHex(t.apply(encodeInput('AB', 'utf16le'), {})[0]!.bytes), toHex(encodeInput('AB', 'utf16be')));
  });
});
