import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PipelineOrderError, PipelineSyntaxError, parsePipeline, parsePipelineList, renderModifier, resolvePipeline, splitTopLevel } from '../src/index.ts';

const resolve = (s: string) => resolvePipeline(parsePipeline(s));
const mods = (s: string) => resolve(s).mods.map(renderModifier).join(' ');

describe('pipeline DSL', () => {
  it('parses steps, named and positional params, ranges and quoted strings', () => {
    assert.deepEqual(parsePipeline('reverse | caesar(n=3) | xor(1-255) | base64(alphabet="a|b,c)")'), [
      { id: 'reverse' },
      { id: 'caesar', params: { n: '3' } },
      { id: 'xor', positional: ['1-255'] },
      { id: 'base64', params: { alphabet: 'a|b,c)' } },
    ]);
  });

  it('splits pipeline lists on top-level commas only', () => {
    assert.deepEqual(splitTopLevel('flipflop, add(k=1,), reverse|base64', ','), ['flipflop', ' add(k=1,)', ' reverse|base64']);
    assert.equal(parsePipelineList('flipflop,reverse|base64,caesar(n=3)').length, 3);
  });

  it('rejects malformed input', () => {
    assert.throws(() => parsePipeline('reverse ||'), PipelineSyntaxError);
    assert.throws(() => parsePipeline('caesar(n=3'), PipelineSyntaxError);
    assert.throws(() => parsePipeline('base64(alphabet="abc)'), PipelineSyntaxError);
    assert.throws(() => resolve('nosuch'), /unknown transform/);
  });

  it('canonicalizes text and identifiers; defaults are omitted', () => {
    const p = resolve('Reverse|caesar(3)|xor(key=1-255)');
    assert.equal(p.text, 'reverse | caesar(n=3) | xor');
    assert.equal(p.ident, 'reverse_caesar3_xor');
    assert.equal(resolve('xor(5)').ident, 'xor5');
    assert.equal(resolve('xor(0x10-0x20)').text, 'xor(key=16-32)');
  });

  it('long or odd string params get a short hash in the identifier', () => {
    const p = resolve('base64(alphabet="ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/")');
    assert.match(p.ident, /^base64_[0-9a-f]{4}$/);
  });
});

describe('modifier folding (YARA-X semantics)', () => {
  it('wide before base64 widens then encodes', () => assert.equal(mods('wide | base64'), 'wide base64'));
  it('base64 before wide is base64wide', () => assert.equal(mods('base64 | wide'), 'base64wide'));
  it('keeps custom alphabets when folding', () => assert.match(mods('base64(alphabet="ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/") | wide'), /^base64wide\("ZYX/));
  it('ascii + wide + base64 + base64wide', () => assert.equal(mods('ascii | wide | base64 | base64wide'), 'ascii wide base64 base64wide'));
  it('wide | xor is native', () => assert.equal(mods('wide | xor'), 'wide xor(1-255)'));
  it('xor | wide has no native form', () => assert.throws(() => resolve('xor | wide'), PipelineOrderError));
  it('a modifier twice is rejected', () => assert.throws(() => resolve('nocase | nocase'), /twice/));
  it('byte transforms cannot follow a modifier', () => assert.throws(() => resolve('wide | reverse'), /modifiers run last/));
  it('renders canonical modifier order', () => assert.equal(mods('private | fullword | wide | ascii'), 'ascii wide fullword private'));
});
