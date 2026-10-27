import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { STD_B64, TRANSFORMS, base64, concat, describeTransforms, encodeInput, fromHex, latin1, resolveStep, rng, toHex } from '../src/index.ts';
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
      assert.ok(t.tier >= 0 && t.tier <= 2, `${t.id} is Tier 0–2`);
      if (t.tier === 2) assert.ok(t.story, `${t.id} needs a story for rule descriptions`);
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

/** Substring on byte boundaries of two hex strings. */
const hexIncludes = (hay: string, needle: string) => {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) if (i % 2 === 0) return true;
  return false;
};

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
        for (const v of t.apply(input, p)) {
          const got = toHex(t.decode!(v.bytes, p, v.variant));
          const msg = `${t.id}${v.variant ? `/${v.variant}` : ''} on ${toHex(input)}`;
          // Offset variants only determine part of the value: what they decode must lie inside it.
          if (t.partialDecode) {
            assert.ok(hexIncludes(toHex(input), got), `${msg}: decoded ${got}`);
            if (input.length >= 10) assert.ok(got.length > 0, `${msg}: decoded nothing`);
          }
          else assert.equal(got, toHex(input), msg);
        }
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

// Independent reference encoders, so the offset variants are checked against real encodings.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function refBase32(data: Uint8Array): Uint8Array {
  let bits = '';
  for (const b of data) bits += b.toString(2).padStart(8, '0');
  let s = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) s += B32[parseInt(bits.slice(i, i + 5), 2)];
  return latin1(s);
}
function refAscii85(data: Uint8Array): Uint8Array {
  let s = '';
  for (let i = 0; i + 4 <= data.length; i += 4) {
    let n = ((data[i]! << 24) | (data[i + 1]! << 16) | (data[i + 2]! << 8) | data[i + 3]!) >>> 0;
    if (n === 0) {
      s += 'z';
      continue;
    }
    const c: string[] = [];
    for (let k = 0; k < 5; k++) {
      c.unshift(String.fromCharCode(33 + (n % 85)));
      n = Math.floor(n / 85);
    }
    s += c.join('');
  }
  return latin1(s);
}

describe('offset variants appear inside real encodings of prefix + value + suffix', () => {
  const r = rng(7);
  const rand = (n: number) => Uint8Array.from({ length: n }, () => Math.floor(r() * 256));
  const cases: [id: string, group: number, ref: (d: Uint8Array) => Uint8Array][] = [
    ['base64x', 3, (d) => base64(d, STD_B64)],
    ['base32', 5, refBase32],
    ['ascii85', 4, refAscii85],
  ];
  const values = [latin1('VirtualAlloc'), latin1('kernel32.dll'), latin1('IsDebuggerPresent'), ...Array.from({ length: 6 }, (_, i) => rand(9 + i * 2))];
  for (const [id, group, ref] of cases) {
    it(id, () => {
      const t = bytesTransforms.find((x) => x.id === id)!;
      const p = sampleParams(t);
      for (const value of values) {
        const variants = t.apply(value, p);
        assert.equal(variants.length, group, `${id}: one variant per alignment`);
        for (let prefix = 0; prefix < 2 * group; prefix++) {
          const encoded = toHex(ref(concat(rand(prefix), value, rand(1 + (prefix % 3) + group))));
          const v = variants.find((x) => x.variant === `o${prefix % group}`);
          assert.ok(v, `${id}: no variant for alignment ${prefix % group}`);
          assert.ok(hexIncludes(encoded, toHex(v.bytes)), `${id}/o${prefix % group} not inside the encoding at prefix ${prefix} of ${toHex(value)}`);
        }
      }
    });
  }
});

describe('mode=whole round-trips exactly', () => {
  for (const id of ['base64x', 'base32', 'ascii85']) {
    it(id, () => {
      const t = bytesTransforms.find((x) => x.id === id)!;
      const p = { ...sampleParams(t), mode: 'whole' };
      for (const s of ['a', 'Hi', 'VirtualAlloc', '\x00\x00\x00\x00ab', 'kernel32.dll\x00']) {
        const [v] = t.apply(latin1(s), p);
        assert.equal(toHex(t.decode!(v!.bytes, p, v!.variant)), toHex(latin1(s)), `${id} ${JSON.stringify(s)}`);
      }
    });
  }
});
