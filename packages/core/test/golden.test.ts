// Golden files: tests/golden/NAME.json → tests/golden/NAME.yar. A diff is a reviewable
// change in output. `UPDATE_GOLDEN=1 npm test` rewrites them. Goldens must compile with
// zero YARA-X warnings (`npm run check` also runs yr-check-all --strict over them).
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generate } from '../src/index.ts';
import { assertCompiles, errors, wasmScanner, wasmValidator } from './helpers.ts';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const dir = join(root, 'tests/golden');
const UPDATE = process.env['UPDATE_GOLDEN'] === '1';

const resolveList = (ref: string) => readFileSync(join(root, 'lists', `${ref}.txt`), 'utf8').split(/\r?\n/);

describe('golden files', () => {
  const specs = readdirSync(dir).filter((f) => f.endsWith('.json'));
  it('has golden specs', () => assert.ok(specs.length >= 3));

  for (const f of specs) {
    it(f, async () => {
      const spec = JSON.parse(readFileSync(join(dir, f), 'utf8'));
      const r = await generate(spec, { resolveList, validator: wasmValidator, scanner: wasmScanner });
      assert.deepEqual(errors(r), []);
      assert.deepEqual(r.diagnostics.filter((d) => d.severity === 'warning').map((d) => `${d.code}: ${d.message}`), []);
      assert.deepEqual(r.validation?.selfTest?.failed, []);
      assertCompiles(r.source);

      const yar = join(dir, f.replace(/\.json$/, '.yar'));
      if (UPDATE || !existsSync(yar)) {
        if (!UPDATE) assert.fail(`${yar} is missing; run UPDATE_GOLDEN=1 npm test`);
        writeFileSync(yar, r.source);
        return;
      }
      assert.equal(r.source, readFileSync(yar, 'utf8'), `${f} output changed; review and run UPDATE_GOLDEN=1 npm test`);
    });
  }
});
