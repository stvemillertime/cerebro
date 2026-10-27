import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { SPEC_SCHEMA_ID, validateSpec } from '../src/index.ts';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const schema = JSON.parse(readFileSync(join(root, 'schema/spec.v1.json'), 'utf8'));
const ajv = new Ajv2020.default({ allErrors: true, strict: true });
const schemaValid = ajv.compile(schema);

const base = { version: 1, inputs: ['VirtualAlloc'], pipelines: ['flipflop'] };

const VALID: unknown[] = [
  base,
  { ...base, $schema: '../schema/spec.v1.json', encoding: 'utf16le' },
  { ...base, inputs: ['a', { value: 'b', encoding: 'utf8', name: 'bee' }, { hex: '4d5a' }, { list: 'windows_pipe_functions', encoding: 'ascii' }] },
  { ...base, pipelines: ['reverse | base64', { name: 'PS', steps: ['wide', { id: 'base64' }, { id: 'xor', params: { key: { min: 1, max: 9 } } }] }] },
  { ...base, rules: { grouping: 'combined', name: 'X', prefix: 'P', condition: { template: 'n_of', n: 2 }, tags: ['a_b'], author: 'me', description: 'd', date: '2026-10-26', meta: { k: 'v', n: 3, b: false }, comments: false } },
  { ...base, rules: { condition: { template: 'raw', expr: 'any of them' } } },
  { ...base, rules: { grouping: 'per-family', condition: { template: 'n_of', n: 1, family: 'encoding' } } },
  { ...base, rules: { condition: { template: 'count', n: 0 } } },
  { ...base, rules: { condition: { template: 'count', n: 3, family: 'rearrange' } } },
  { ...base, rules: { condition: { template: 'each_family' } } },
  { ...base, rules: { condition: { template: 'each_family', n: 2 } } },
  { ...base, rules: { condition: { template: 'adjacent' } } },
  { ...base, rules: { condition: { template: 'adjacent', distance: 4 } } },
  { ...base, rules: { gates: { pe: true, filesize: '5MB' } } },
  { ...base, rules: { gates: { filesize: 1048576 } } },
  { ...base, rules: { hash: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', description: 'Finds {inputs} in {target}' } },
  { ...base, rules: { hash: ['bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC'], hashPlaceholder: false } },
  { ...base, rules: { hashPlaceholder: true } },
  { ...base, rules: { gates: { filesize: '512KB' }, condition: { template: 'raw', expr: 'any of them' } } },
  { ...base, options: { dedupe: false, maxPatternsPerRule: 10 } },
  { ...base, options: { minQuality: 'ok' } },
];

const INVALID: unknown[] = [
  null,
  [],
  { ...base, version: 2 },
  { ...base, inputs: [] },
  { ...base, pipelines: [] },
  { ...base, extra: true },
  { ...base, encoding: 'ebcdic' },
  { ...base, inputs: [''] },
  { ...base, inputs: [{ value: 'a', hex: '41' }] },
  { ...base, inputs: [{ nope: 1 }] },
  { ...base, pipelines: [{ steps: [] }] },
  { ...base, pipelines: [{ steps: [{ id: 'xor', params: { key: [1, 2] } }] }] },
  { ...base, pipelines: [{ steps: [{ id: 'xor', params: { key: { min: 1 } } }] }] },
  { ...base, rules: { grouping: 'per-tier' } },
  { ...base, rules: { condition: { template: 'n_of', n: 1, family: 'bogus' } } },
  { ...base, rules: { condition: { template: 'count' } } },
  { ...base, rules: { condition: { template: 'count', n: -1 } } },
  { ...base, rules: { condition: { template: 'each_family', n: 0 } } },
  { ...base, rules: { condition: { template: 'each_family', family: 'case' } } },
  { ...base, rules: { condition: { template: 'adjacent', distance: 0 } } },
  { ...base, rules: { condition: { template: 'nope' } } },
  { ...base, rules: { gates: { pe: 'yes' } } },
  { ...base, rules: { gates: { filesize: '5GB' } } },
  { ...base, rules: { gates: { filesize: 0 } } },
  { ...base, rules: { gates: { filesize: '05MB' } } },
  { ...base, rules: { gates: { entrypoint: true } } },
  { ...base, rules: { gates: true } },
  { ...base, rules: { hash: 'nothex' } },
  { ...base, rules: { hash: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' } },
  { ...base, rules: { hash: [] } },
  { ...base, rules: { hashPlaceholder: 'yes' } },
  { ...base, rules: { condition: { template: 'n_of' } } },
  { ...base, rules: { condition: { template: 'n_of', n: 0 } } },
  { ...base, rules: { condition: { template: 'any', n: 1 } } },
  { ...base, rules: { date: '26/10/2026' } },
  { ...base, rules: { tags: ['bad tag'] } },
  { ...base, rules: { meta: { 'bad key': 1 } } },
  { ...base, rules: { meta: { k: 1.5 } } },
  { ...base, options: { maxPatternsPerRule: 0 } },
  { ...base, options: { minQuality: 'great' } },
];

describe('spec v1', () => {
  it('schema $id matches the core constant', () => assert.equal(schema.$id, SPEC_SCHEMA_ID));

  for (const [i, s] of VALID.entries()) {
    it(`valid #${i} accepted by both the JSON Schema and validateSpec`, () => {
      assert.ok(schemaValid(s), JSON.stringify(schemaValid.errors));
      assert.deepEqual(validateSpec(s).diagnostics, []);
    });
  }

  for (const [i, s] of INVALID.entries()) {
    it(`invalid #${i} rejected by both`, () => {
      assert.equal(schemaValid(s), false, `schema accepted ${JSON.stringify(s)}`);
      assert.ok(validateSpec(s).diagnostics.length > 0, `validateSpec accepted ${JSON.stringify(s)}`);
    });
  }

  it('examples/*.json are valid', () => {
    const dir = join(root, 'examples');
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.json'))) {
      const s = JSON.parse(readFileSync(join(dir, f), 'utf8'));
      assert.ok(schemaValid(s), `${f}: ${JSON.stringify(schemaValid.errors)}`);
      assert.deepEqual(validateSpec(s).diagnostics, [], f);
    }
  });
});
