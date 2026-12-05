// Validators for the CLI: `yr check` (yara-x-cli) and the pinned @virustotal/yara-x WASM.
import { execFile, spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { type ScannerFactory, type Validator, parseYaraXReport, yaraXScanner, yaraXValidator } from '@cerebro/core';
import * as yx from '@virustotal/yara-x';

let wasmReady = false;

function initWasm() {
  if (wasmReady) return;
  const entry = createRequire(import.meta.url).resolve('@virustotal/yara-x');
  yx.initSync({ module: readFileSync(join(dirname(entry), 'yara_x_js_bg.wasm')) });
  wasmReady = true;
}

export function wasmValidator(): Validator {
  initWasm();
  return yaraXValidator(yx);
}

export function wasmScanner(): ScannerFactory {
  initWasm();
  return yaraXScanner(yx);
}

export function yrAvailable(bin = 'yr'): string | undefined {
  const r = spawnSync(bin, ['--version'], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : undefined;
}

/** Validate with `yr check` on a temp file. Diagnostics carry line numbers of the source. */
export function yrValidator(bin = 'yr'): Validator {
  const version = yrAvailable(bin);
  if (!version) throw new Error(`${bin} (yara-x-cli) not found in PATH`);
  return {
    name: version,
    async check(source) {
      const dir = await mkdtemp(join(tmpdir(), 'cerebro-'));
      const file = join(dir, 'rules.yar');
      try {
        await writeFile(file, source);
        const out = await new Promise<string>((resolve, reject) => {
          execFile(bin, ['check', file], { maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
            // Non-zero exit just means the rules have errors; anything else is a real failure.
            if (err && typeof err.code !== 'number') reject(err);
            else resolve(`${stdout}\n${stderr}`);
          });
        });
        return parseYaraXReport(out);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  };
}

export type ValidatorChoice = 'auto' | 'yr' | 'wasm' | 'none';

export function pickValidator(choice: ValidatorChoice): Validator | undefined {
  if (choice === 'none') return undefined;
  if (choice === 'wasm') return wasmValidator();
  if (choice === 'yr') return yrValidator();
  return yrAvailable() ? yrValidator() : wasmValidator();
}
