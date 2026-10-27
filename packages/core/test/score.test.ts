import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { type HexToken, type Pattern, latin1, score } from '../src/index.ts';

const b = (...vs: number[]): HexToken[] => vs.map((v) => ({ t: 'byte', v }));
const hex = (...tokens: HexToken[]): Pattern => ({ kind: 'hex', tokens, mods: [] });
const alt = (...options: HexToken[][]): HexToken => ({ t: 'alt', options });
const jump = (min: number, max: number): HexToken => ({ t: 'jump', min, max });

describe('noise score', () => {
  it('text: atom is the whole value; quality by length', () => {
    assert.equal(score({ kind: 'text', value: latin1('VirtualAlloc'), mods: [] }).quality, 'good');
    assert.equal(score({ kind: 'text', value: latin1('Virt'), mods: [] }).quality, 'ok');
    const short = score({ kind: 'text', value: latin1('abc'), mods: [] });
    assert.equal(short.quality, 'weak');
    assert.match(short.reasons[0]!, /3 fixed byte/);
  });

  it('low entropy and common tokens are weak', () => {
    assert.match(score({ kind: 'text', value: latin1('AAAAAAAAAA'), mods: [] }).reasons.join(), /low entropy/);
    const common = score({ kind: 'text', value: latin1('atad'), mods: [] }, 'Data');
    assert.equal(common.quality, 'weak');
    assert.match(common.reasons.join(), /"Data" is a common token/);
    assert.equal(score({ kind: 'text', value: latin1('VirtualAlloc'), mods: [] }, 'VirtualAlloc').quality, 'good');
  });

  it('hex: jumps and masked bytes break atoms', () => {
    const s = score(hex(...b(1, 2, 3), jump(0, 4), ...b(4, 5, 6, 7, 8), { t: 'masked', v: 0x50, mask: 0xf0 }, ...b(9)));
    assert.equal(s.atom, 5);
    assert.equal(s.length, 10);
  });

  it('hex: an all-fixed alternation continues the run by its shortest option', () => {
    // 6a 00 ( 68 41 42 43 44 | 6a 41 ) 68 → run 2 + 2 + 1
    const s = score(hex(...b(0x6a, 0x00), alt(b(0x68, 0x41, 0x42, 0x43, 0x44), b(0x6a, 0x41)), ...b(0x68)));
    assert.equal(s.atom, 5);
    assert.equal(s.length, 5);
  });

  it('hex: a mixed alternation counts only what every option supplies', () => {
    // 01 02 ( 03 04 05 06 07 [1] 08 | 03 04 05 [1] 09 ) 0a 0b
    const s = score(hex(...b(1, 2), alt([...b(3, 4, 5, 6, 7), jump(1, 1), ...b(8)], [...b(3, 4, 5), jump(1, 1), ...b(9)]), ...b(10, 11)));
    // Lead: 2 + min(5, 3) = 5. Trail: min(1, 1) + 2 = 3.
    assert.equal(s.atom, 5);
    assert.equal(s.quality, 'ok');
  });
});
