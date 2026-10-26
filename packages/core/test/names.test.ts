import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { NameAllocator, ruleName, sanitize } from '../src/index.ts';

describe('identifiers', () => {
  it('sanitizes to [A-Za-z0-9_]', () => {
    assert.equal(sanitize('kernel32.dll'), 'kernel32_dll');
    assert.equal(sanitize('  Wöx "q" '), 'W_x_q');
    assert.match(sanitize('...'), /^x_[0-9a-f]{4}$/);
  });

  it('truncates long values with a stable hash', () => {
    const long = 'A'.repeat(200);
    assert.ok(sanitize(long).length <= 48);
    assert.equal(sanitize(long), sanitize(long));
    assert.notEqual(sanitize(long), sanitize(`${long}B`));
  });

  it('dedupes collisions (legacy bug #6), case-insensitively', () => {
    const a = new NameAllocator();
    assert.equal(a.allocate('$kernel32_dll_flipflop'), '$kernel32_dll_flipflop');
    assert.equal(a.allocate('$kernel32_dll_flipflop'), '$kernel32_dll_flipflop_2');
    assert.equal(a.allocate('$Kernel32_DLL_flipflop'), '$Kernel32_DLL_flipflop_3');
  });

  it('rule names avoid digits first and keywords', () => {
    assert.equal(ruleName('32bit stuff'), 'r_32bit_stuff');
    assert.equal(ruleName('condition'), 'condition_');
    assert.equal(ruleName('Methodology_Mutation_FLIPFLOP'), 'Methodology_Mutation_FLIPFLOP');
  });
});
