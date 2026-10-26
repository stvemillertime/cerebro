import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { HexRenderError, concat, latin1, normalizeHex, renderPattern, renderRuleset } from '../src/index.ts';
import type { HexToken, Pattern } from '../src/index.ts';
import { assertCompiles, scanMatches } from './helpers.ts';

const rule = (strings: { id: string; pattern: Pattern }[], meta: [string, string | number | boolean][] = []) =>
  renderRuleset([{ name: 't', meta, strings, condition: 'any of them' }]).text;

describe('text escaping', () => {
  it('every byte value round-trips through a YARA-X text literal', () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    const src = rule([{ id: '$all', pattern: { kind: 'text', value: all, mods: [] } }]);
    assertCompiles(src);
    assert.deepEqual(scanMatches(src, concat(latin1('xx'), all, latin1('yy'))), ['t:$all']);
  });

  it('escapes quotes, backslashes and control chars', () => {
    assert.equal(renderPattern({ kind: 'text', value: latin1('a"b\\c\t\n\r\x00\xff'), mods: [] }), '"a\\"b\\\\c\\t\\n\\r\\x00\\xff"');
  });

  it('escapes meta strings and comments', () => {
    const src = renderRuleset([
      { name: 't', meta: [['description', 'say "hi" \\ \n bye'], ['n', 3], ['b', true]], strings: [{ id: '$a', pattern: { kind: 'text', value: latin1('abcd'), mods: [] }, comment: 'line\nbreak */ é' }], condition: 'any of them' },
    ]).text;
    assertCompiles(src);
    assert.match(src, /description = "say \\"hi\\" \\\\ \\n bye"/);
    assert.match(src, /\/\/ line\\x0abreak \*\/ \\xe9/);
  });
});

describe('hex rendering', () => {
  const b = (v: number): HexToken => ({ t: 'byte', v });
  it('renders bytes, nibbles, jumps and alternations', () => {
    const tokens: HexToken[] = [b(0x6a), { t: 'masked', v: 0x50, mask: 0xf0 }, { t: 'jump', min: 0, max: 4 }, { t: 'alt', options: [[b(0x41)], [b(0x42), b(0x43)]] }, { t: 'masked', v: 0, mask: 0 }, b(0x68)];
    const p: Pattern = { kind: 'hex', tokens, mods: [] };
    assert.equal(renderPattern(p), '{ 6a 5? [0-4] (41 | 42 43) ?? 68 }');
    assertCompiles(rule([{ id: '$h', pattern: p }]));
  });

  it('merges consecutive jumps (YARA-X consecutive_jumps)', () => {
    assert.deepEqual(normalizeHex([b(1), { t: 'jump', min: 1, max: 2 }, { t: 'jump', min: 0, max: 3 }, b(2)]), [b(1), { t: 'jump', min: 1, max: 5 }, b(2)]);
    assert.deepEqual(normalizeHex([b(1), { t: 'jump', min: 1, max: 2 }, { t: 'jump', min: 3 }, b(2)]), [b(1), { t: 'jump', min: 4 }, b(2)]);
  });

  it('rejects leading/trailing jumps (legacy bug #4)', () => {
    assert.throws(() => normalizeHex([{ t: 'jump', min: 0, max: 1 }, b(0xc7)]), HexRenderError);
    assert.throws(() => normalizeHex([b(0xc7), { t: 'jump', min: 0, max: 1 }]), HexRenderError);
  });
});

describe('modifiers', () => {
  it('renders xor ranges and custom base64', () => {
    const p = (mods: Pattern['mods']): Pattern => ({ kind: 'text', value: latin1('VirtualAlloc'), mods });
    assert.equal(renderPattern(p([{ kind: 'xor', min: 0, max: 255 }])), '"VirtualAlloc" xor');
    assert.equal(renderPattern(p([{ kind: 'xor', min: 5, max: 5 }])), '"VirtualAlloc" xor(5)');
    assert.equal(renderPattern(p([{ kind: 'xor', min: 1, max: 255 }])), '"VirtualAlloc" xor(1-255)');
    const alpha = 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/';
    const src = rule([{ id: '$b', pattern: p([{ kind: 'base64', alphabet: alpha }]) }]);
    assert.match(src, /base64\("ZYX.*\+\/"\)/);
    assertCompiles(src);
  });
});
