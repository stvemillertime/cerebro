import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { HASH_PLACEHOLDER, TRANSFORMS, build, concat, conditionText, exitCode, latin1, report, validate } from '../src/index.ts';
import type { BytesTransform, Diagnostic } from '../src/index.ts';
import { DATE, assertCompiles, errors, gen, scanMatches, wasmScanner, wasmValidator } from './helpers.ts';

const AWKWARD_INPUTS = [
  'VirtualAlloc',
  'kernel32.dll',
  'kernel32dll',
  'kernel32_dll',
  'abcz.dll',
  'a"b\\c d',
  'IsDebuggerPresent',
  { value: 'Wöx_ünï', encoding: 'utf8' },
  { value: 'VirtualAlloc', encoding: 'utf16le', name: 'VirtualAlloc_u16' },
  { hex: '4d5a900003000000' },
];

const ALPHABET = 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/';

const bytesIds = TRANSFORMS.filter((t): t is BytesTransform => t.kind === 'bytes').map((t) => {
  const required = t.params.filter((p) => p.required);
  return required.length ? `${t.id}(${required.map((p) => `${p.name}=${p.min}`).join(',')})` : t.id;
});

const MODIFIER_COMBOS = [
  'ascii | wide',
  'nocase',
  'nocase | ascii | wide',
  'wide | base64',
  'base64 | wide',
  'ascii | wide | base64 | base64wide',
  `base64(alphabet="${ALPHABET}")`,
  'xor',
  'xor(0x20)',
  'wide | xor',
  'fullword',
  'xor | fullword',
  'ascii | wide | fullword',
  'private',
];

const COMPOSED = ['reverse | wide | base64', 'flipflop | xor', 'fallchill | ascii | wide | fullword', 'add(k=1-3) | wide', 'utf16swap | reverse', 'rot13 | base64wide', 'alternate | xor(1-16)'];

describe('kitchen sink', () => {
  it('every transform and modifier combo compiles in YARA-X and passes planted-sample scans', async () => {
    const r = await gen({ inputs: AWKWARD_INPUTS, pipelines: [...bytesIds, ...MODIFIER_COMBOS, ...COMPOSED] });
    // Expected per-input failures: utf16swap needs even length.
    const unexpected = errors(r).filter((d) => !(d.code === 'pipeline/apply' && d.pipeline === 'utf16swap | reverse') && !(d.code === 'pipeline/apply' && d.pipeline === 'utf16swap'));
    assert.deepEqual(unexpected, []);
    assert.equal(r.validation?.compiled, true);
    const st = r.validation!.selfTest!;
    assert.deepEqual(st.failed, []);
    assert.ok(st.samples > 1000, `only ${st.samples} planted samples`);
    assert.ok(r.patterns.length > 300);
    // Identifiers are unique per rule.
    for (const rule of r.rules) assert.equal(new Set(rule.patterns.map((p) => p.toLowerCase())).size, rule.patterns.length);
  });
});

describe('planted-sample self-test', () => {
  it('catches a renderer/modifier bug', async () => {
    const r = await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['wide | base64', 'xor(0x41)'], rules: { date: DATE } });
    // Sabotage what gets compiled, the way a renderer bug would: drop `wide`, shift the xor key.
    for (const rr of r.renderRules) {
      for (const s of rr.strings) {
        s.pattern = { ...s.pattern, mods: s.pattern.mods.filter((m) => m.kind !== 'wide').map((m) => (m.kind === 'xor' ? { ...m, min: 0x42, max: 0x42 } : m)) } as typeof s.pattern;
      }
    }
    await validate(r, { scanner: wasmScanner });
    const missed = new Set(r.validation!.selfTest!.failed.map((f) => f.pattern));
    assert.deepEqual([...missed].sort(), ['$VirtualAlloc_wide_base64', '$VirtualAlloc_xor65']);
    assert.ok(r.diagnostics.some((d) => d.code === 'selftest/miss'));
    assert.equal(exitCode(r), 2);
  });

  it('matches real base64 of UTF-16LE text (PowerShell -EncodedCommand)', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: ['wide | base64'] });
    const b64 = latin1(btoa(String.fromCharCode(...new Uint8Array(Uint16Array.from('$x = VirtualAlloc(0)', (c) => c.charCodeAt(0)).buffer))));
    assert.deepEqual(scanMatches(r.source, b64), ['cerebro_wide_base64:$VirtualAlloc_wide_base64']);
  });
});

describe('dedupe', () => {
  it('merges identical patterns and records every source (legacy bug #7 class)', async () => {
    const r = await gen({ inputs: ['aaaa', 'Kernel32', 'kernel32'], pipelines: ['reverse', 'flipflop', 'nocase'], rules: { grouping: 'combined', date: DATE } });
    const aaaa = r.patterns.find((p) => p.input.value === 'aaaa')!;
    assert.deepEqual(aaaa.sources.map((s) => s.pipeline), ['reverse', 'flipflop']);
    const nocase = r.patterns.filter((p) => p.pipeline === 'nocase');
    assert.equal(nocase.filter((p) => /kernel32/i.test(p.input.value)).length, 1, 'nocase case-variants merge');
    assert.ok(r.diagnostics.some((d) => d.code === 'pattern/duplicate'));
    assert.match(r.source, /\(\+1 merged\)/);
  });

  it('can be disabled', async () => {
    const r = await build({ version: 1, inputs: ['aaaa'], pipelines: ['reverse', 'flipflop'], rules: { grouping: 'combined', date: DATE }, options: { dedupe: false } });
    assert.equal(r.patterns.length, 2);
  });
});

describe('naming and grouping', () => {
  it('sanitizes and de-collides identifiers (legacy bug #6)', async () => {
    const r = await gen({ inputs: ['kernel32.dll', 'kernel32_dll', 'kernel32dll'], pipelines: ['flipflop'] });
    assert.deepEqual(r.rules[0]!.patterns, ['$kernel32_dll_flipflop', '$kernel32_dll_flipflop_2', '$kernel32dll_flipflop']);
  });

  it('per-pipeline (default), per-input and combined', async () => {
    const spec = { inputs: ['VirtualAlloc', 'kernel32.dll'], pipelines: ['flipflop', 'reverse'] };
    assert.deepEqual((await gen(spec)).rules.map((r) => r.name), ['cerebro_flipflop', 'cerebro_reverse']);
    assert.deepEqual((await gen({ ...spec, rules: { grouping: 'per-input', prefix: 'Methodology_Mutation', date: DATE } })).rules.map((r) => r.name), [
      'Methodology_Mutation_VirtualAlloc',
      'Methodology_Mutation_kernel32_dll',
    ]);
    const combined = await gen({ ...spec, rules: { grouping: 'combined', name: 'Methodology_Mutation_Sample', date: DATE } });
    assert.deepEqual(combined.rules.map((r) => r.name), ['Methodology_Mutation_Sample']);
    assert.equal(combined.rules[0]!.patterns.length, 4);
  });

  it('rule name collisions get a suffix', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: ['xor', 'xor(1-255)'], options: { dedupe: true } });
    assert.deepEqual(r.rules.map((x) => x.name), ['cerebro_xor', 'cerebro_xor_2']);
  });

  it('named pipelines name their rule', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: [{ name: 'PowerShell_Enc', steps: ['wide', { id: 'base64' }] }] });
    assert.equal(r.rules[0]!.name, 'cerebro_PowerShell_Enc');
    assert.match(r.source, /"VirtualAlloc" wide base64/);
  });
});

describe('conditions and meta', () => {
  it('condition templates', async () => {
    const spec = { inputs: ['VirtualAlloc', 'kernel32.dll'], pipelines: ['reverse'] };
    const cond = async (c: unknown) => (await gen({ ...spec, rules: { condition: c, date: DATE } })).rules[0]!.condition;
    assert.equal(await cond({ template: 'any' }), 'any of them');
    assert.equal(await cond({ template: 'all' }), 'all of them');
    assert.equal(await cond({ template: 'n_of', n: 2 }), '2 of them');
    assert.equal(await cond({ template: 'raw', expr: 'uint16(0) == 0x5a4d and any of them' }), 'uint16(0) == 0x5a4d and any of them');
    // N > pattern count: both Cerebro and YARA-X (invariant_expr) flag it.
    const r = await validate(await build({ version: 1, ...spec, rules: { condition: { template: 'n_of', n: 3 }, date: DATE } }), { validator: wasmValidator });
    assert.ok(r.diagnostics.some((d) => d.code === 'rule/condition'));
    assert.ok(r.diagnostics.some((d) => d.code === 'invariant_expr' && d.rule === 'cerebro_reverse'));
  });

  it('meta carries author, date, references, user meta, version and pipeline', async () => {
    const r = await gen({
      inputs: ['VirtualAlloc'],
      pipelines: ['fallchill'],
      rules: { author: 'Steve', date: '2026-01-02', tags: ['methodology'], meta: { tlp: 'clear', score: 50, beta: true } },
    });
    const meta = Object.fromEntries(r.rules[0]!.meta.filter(([k]) => k !== 'reference'));
    assert.equal(meta['author'], 'Steve');
    assert.equal(meta['date'], '2026-01-02');
    assert.equal(meta['tlp'], 'clear');
    assert.equal(meta['score'], 50);
    assert.equal(meta['cerebro_pipeline'], 'fallchill');
    assert.ok(r.rules[0]!.meta.filter(([k]) => k === 'reference').length >= 1);
    assert.match(r.source, /rule cerebro_fallchill : methodology \{/);
  });

  it('report() is JSON-safe and carries what automation needs', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: ['reverse | wide'] });
    const json = JSON.parse(JSON.stringify(report(r)));
    const p = json.patterns[0];
    assert.equal(p.id, '$VirtualAlloc_reverse_wide');
    assert.equal(p.bytesHex, '636f6c6c416c617574726956');
    assert.deepEqual(p.sources, [{ input: 'VirtualAlloc', pipeline: 'reverse | wide' }]);
    assert.equal(p.noise.quality, 'good');
    assert.equal(typeof p.line, 'number');
    assert.equal(json.validation.compiled, true);
    assert.equal(json.exitCode, 0);
  });
});

describe('inputs', () => {
  it('rejects non-ASCII under the ascii encoding', async () => {
    const r = await build({ version: 1, inputs: ['Wöx', 'ok_value'], pipelines: ['reverse'] });
    assert.ok(errors(r).some((d) => d.code === 'input/encoding' && d.input === 'Wöx'));
    assert.equal(r.patterns.length, 1);
  });

  it('resolves list refs through the injected resolver, skipping blanks and comments', async () => {
    const r = await build({ version: 1, inputs: [{ list: 'pipes' }], pipelines: ['reverse'] }, { resolveList: (ref) => (ref === 'pipes' ? ['CreatePipe', '', '# comment', '  PeekNamedPipe  '] : []) });
    assert.deepEqual(r.patterns.map((p) => p.input.value), ['CreatePipe', 'PeekNamedPipe']);
    const none = await build({ version: 1, inputs: [{ list: 'pipes' }], pipelines: ['reverse'] });
    assert.ok(errors(none).some((d) => d.code === 'input/list-unresolved'));
  });

  it('hex inputs and utf16 encodings', async () => {
    const r = await gen({ inputs: [{ hex: '4d 5a 90 00' }, { value: 'AB', encoding: 'utf16be', name: 'ab16' }], pipelines: ['reverse'] });
    assert.deepEqual(r.patterns.map((p) => p.bytesHex), ['00905a4d', '42004100']);
  });
});

describe('noise chips and minQuality', () => {
  it('comments carry a quality chip; weak ones say why', async () => {
    const r = await gen({ inputs: ['VirtualAlloc', 'data'], pipelines: ['reverse'] });
    assert.match(r.source, /\$VirtualAlloc_reverse = "collAlautriV" \/\/ VirtualAlloc \| reverse \[good\]/);
    assert.match(r.source, /\$data_reverse = "atad" \/\/ data \| reverse \[weak: "data" is a common token\]/);
  });

  it('options.minQuality drops weaker patterns with an info diagnostic', async () => {
    const r = await gen({ inputs: ['VirtualAlloc', 'Virt', 'data', 'abc'], pipelines: ['reverse'], options: { minQuality: 'ok' } });
    assert.deepEqual(r.patterns.map((p) => p.id), ['$VirtualAlloc_reverse', '$Virt_reverse']);
    assert.equal(r.diagnostics.filter((d) => d.code === 'pattern/low-quality').length, 2);
    assert.ok(!r.diagnostics.some((d) => d.code === 'pattern/short'), 'dropped patterns are not warned about');
    const good = await gen({ inputs: ['VirtualAlloc', 'Virt'], pipelines: ['reverse'], options: { minQuality: 'good' } });
    assert.deepEqual(good.patterns.map((p) => p.id), ['$VirtualAlloc_reverse']);
    const none = await build({ version: 1, inputs: ['abc'], pipelines: ['reverse'], options: { minQuality: 'good' } });
    assert.ok(none.diagnostics.some((d) => d.code === 'rule/empty' && /quality good/.test(d.message)));
  });
});

describe('templated description and hash meta', () => {
  const meta = (r: Awaited<ReturnType<typeof gen>>, k: string) => r.rules[0]!.meta.filter(([key]) => key === k).map(([, v]) => v);

  it('default description is built from transform stories', async () => {
    const r = await gen({ inputs: ['VirtualAlloc', 'kernel32.dll'], pipelines: ['reverse', 'hex'], rules: { grouping: 'combined', gates: { pe: true }, date: DATE } });
    assert.equal(
      meta(r, 'description')[0],
      "Looks for PE files containing 'VirtualAlloc' and 'kernel32.dll' in mutated or encoded form. Here the strings appear reversed, a cheap way to keep them out of plain string listings. " +
        'Here the strings appear hex-encoded as text, as in scripts, configs and shellcode dumps. Methodology rule: labels a technique, not a verdict.',
    );
    const many = await gen({ inputs: ['a1a1', 'b2b2', 'c3c3', 'd4d4', 'e5e5'], pipelines: ['nocase'], rules: { date: DATE } });
    assert.equal(meta(many, 'description')[0], "Looks for files containing 'a1a1', 'b2b2', 'c3c3' and 2 more in mutated or encoded form. Methodology rule: labels a technique, not a verdict.");
  });

  it('a custom description can use the placeholders', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: ['flipflop'], rules: { description: '{count} API name(s) in {target}: {inputs}. {stories}', date: DATE } });
    assert.equal(meta(r, 'description')[0], "1 API name(s) in files: 'VirtualAlloc'. Here the strings appear with every pair of bytes swapped (flipflop).");
  });

  it('hash meta: given hashes, else an optional placeholder', async () => {
    const r = await gen({ inputs: ['VirtualAlloc'], pipelines: ['reverse'], rules: { hash: ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'], hashPlaceholder: true, date: DATE } });
    assert.deepEqual(meta(r, 'hash'), ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb']);
    const p = await gen({ inputs: ['VirtualAlloc'], pipelines: ['reverse'], rules: { hashPlaceholder: true, date: DATE } });
    assert.deepEqual(meta(p, 'hash'), [HASH_PLACEHOLDER]);
    assert.deepEqual(meta(await gen({ inputs: ['VirtualAlloc'], pipelines: ['reverse'] }), 'hash'), []);
  });
});

describe('condition templates, gates and per-family grouping', () => {
  const MIXED = ['reverse', 'flipflop', 'hex', 'decimal', 'nocase'];
  const combined = async (condition: unknown, gates?: unknown) =>
    gen({ inputs: ['VirtualAlloc'], pipelines: MIXED, rules: { grouping: 'combined', condition, ...(gates ? { gates } : {}), date: DATE } });

  it('per-family grouping makes one rule per transform family', async () => {
    const r = await gen({ inputs: ['VirtualAlloc', 'kernel32.dll'], pipelines: MIXED, rules: { grouping: 'per-family', date: DATE } });
    assert.deepEqual(r.rules.map((x) => x.name), ['cerebro_rearrange', 'cerebro_encoding', 'cerebro_modifier']);
    assert.equal(r.rules[0]!.patterns.length, 4);
    assert.ok(r.patterns.every((p) => r.rules.find((x) => x.name === p.rule)!.name === `cerebro_${p.family}`));
  });

  it('n_of over one family is an explicit list; the whole rule is `them`', async () => {
    const fam = await combined({ template: 'n_of', n: 1, family: 'encoding' });
    assert.equal(fam.rules[0]!.condition, '1 of ($VirtualAlloc_hex, $VirtualAlloc_decimal)');
    // The other families stay in the rule as $_ context patterns (YARA-X rejects unused patterns otherwise).
    assert.deepEqual(fam.rules[0]!.patterns, ['$_VirtualAlloc_reverse', '$_VirtualAlloc_flipflop', '$VirtualAlloc_hex', '$VirtualAlloc_decimal', '$_VirtualAlloc_nocase']);
    assert.equal(fam.validation?.selfTest?.failed.length, 0);
    assert.equal((await combined({ template: 'n_of', n: 2 })).rules[0]!.condition, '2 of them');
  });

  it('count sums match counts', async () => {
    const r = await combined({ template: 'count', n: 2, family: 'rearrange' });
    assert.equal(r.rules[0]!.condition, '(#VirtualAlloc_reverse + #VirtualAlloc_flipflop) > 2');
    const rev = latin1('collAlautriV');
    const hits = (n: number) => scanMatches(r.source, concat(...Array.from({ length: n }, () => concat(rev, latin1('..')))));
    assert.equal(hits(2).length, 0);
    assert.ok(hits(3).length > 0);
  });

  it('each_family requires every family present', async () => {
    const r = await combined({ template: 'each_family' });
    assert.equal(
      r.rules[0]!.condition,
      '(1 of ($VirtualAlloc_nocase)) and (1 of ($VirtualAlloc_reverse, $VirtualAlloc_flipflop)) and (1 of ($VirtualAlloc_hex, $VirtualAlloc_decimal))',
    );
    assert.equal(scanMatches(r.source, latin1('collAlautriV 5669727475616c416c6c6f63')).length, 0);
    assert.ok(scanMatches(r.source, latin1('collAlautriV 5669727475616c416c6c6f63 virtualalloc')).length > 0);
    // n larger than a family: warned, and YARA-X agrees it can never match.
    const w = await validate(await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: MIXED, rules: { grouping: 'combined', condition: { template: 'each_family', n: 2 }, date: DATE } }), { validator: wasmValidator });
    assert.ok(w.diagnostics.some((d) => d.code === 'rule/condition' && /nocase|modifier/.test(d.message)));
  });

  it('gates are ANDed in front of every template', async () => {
    const r = await combined({ template: 'any' }, { pe: true, filesize: '1KB' });
    assert.equal(r.rules[0]!.condition, 'uint16(0) == 0x5a4d and filesize < 1KB and (any of them)');
    const body = latin1('xxVirtualAllocxx');
    assert.equal(scanMatches(r.source, body).length, 0, 'not a PE');
    assert.ok(scanMatches(r.source, concat(latin1('MZ'), body)).length > 0);
    assert.equal(scanMatches(r.source, concat(latin1('MZ'), body, new Uint8Array(2048))).length, 0, 'too big');
    const raw = await combined({ template: 'raw', expr: '#VirtualAlloc_reverse > 1 or 2 of them' }, { filesize: 4096 });
    assert.equal(raw.rules[0]!.condition, 'filesize < 4096 and (#VirtualAlloc_reverse > 1 or 2 of them)');
    const counted = await combined({ template: 'count', n: 0, family: 'encoding' }, { pe: true });
    assert.equal(counted.rules[0]!.condition, 'uint16(0) == 0x5a4d and ((#VirtualAlloc_hex + #VirtualAlloc_decimal) > 0)');
  });

  it('a template the rule cannot satisfy is an error and the rule is skipped', async () => {
    const r = await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['reverse'], rules: { condition: { template: 'n_of', n: 1, family: 'encoding' }, date: DATE } });
    assert.equal(r.rules.length, 0);
    assert.ok(errors(r).some((d) => d.code === 'rule/condition' && /no encoding patterns/.test(d.message)));
    assert.equal(exitCode(r), 2);
    const adj = await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['reverse'], rules: { condition: { template: 'adjacent' }, date: DATE } });
    assert.ok(errors(adj).some((d) => d.code === 'rule/condition' && /anchor and follower/.test(d.message)));
  });

  it('adjacent: an anchor followed by a follower at a fixed distance', () => {
    const diags: Diagnostic[] = [];
    const pats = [
      { id: '$a1', family: 'code' as const, role: 'anchor' as const },
      { id: '$a2', family: 'code' as const, role: 'anchor' as const },
      { id: '$f1', family: 'code' as const, role: 'follow' as const },
    ];
    const res = conditionText({ template: 'adjacent' }, undefined, [...pats, { id: '$x', family: 'code' as const }], 't', diags)!;
    assert.deepEqual(res.unused, ['$x']);
    const cond = res.text;
    assert.equal(cond, 'for any of ($a1, $a2) : ( any of ($f1) at @ + 8 )');
    const src = `rule t {\n  strings:\n    $a1 = "abcdefgh"\n    $a2 = "ijklmnop"\n    $f1 = "qrstuvwx"\n  condition:\n    ${cond}\n}\n`;
    assertCompiles(src);
    assert.ok(scanMatches(src, latin1('--ijklmnopqrstuvwx--')).length > 0);
    assert.equal(scanMatches(src, latin1('--ijklmnop-qrstuvwx--')).length, 0);
  });
});

describe('exit codes', () => {
  it('0 ok, 1 compile error, 2 validation failure, strict warnings', async () => {
    assert.equal(exitCode(await gen({ inputs: ['VirtualAlloc'], pipelines: ['reverse'] })), 0);
    const compileErr = await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['reverse'], rules: { condition: { template: 'raw', expr: '$nope' } } });
    await validate(compileErr, { validator: wasmValidator, scanner: wasmScanner });
    assert.equal(exitCode(compileErr), 1);
    assert.ok(compileErr.diagnostics.some((d) => d.origin === 'yara-x' && d.rule === 'cerebro_reverse'));
    assert.equal(compileErr.validation?.selfTest, undefined, 'no self-test when compile fails');
    assert.equal(exitCode(await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['nocase | base64'] })), 2);
    assert.equal(exitCode(await build({ version: 2, inputs: [], pipelines: [] })), 2);
    const short = await gen({ inputs: ['abc'], pipelines: ['reverse'] });
    assert.equal(exitCode(short), 0);
    assert.equal(exitCode(short, { strict: true }), 2);
  });

  it('warns past maxPatternsPerRule', async () => {
    const r = await build({ version: 1, inputs: ['VirtualAlloc'], pipelines: ['add(k=1-20)'], options: { maxPatternsPerRule: 10 } });
    assert.ok(r.diagnostics.some((d) => d.code === 'rule/too-many-patterns'));
  });
});
