// Validator/scanner adapters for the official YARA-X WASM build (@virustotal/yara-x).
// The module is injected so the core stays dependency-free and works anywhere the
// caller can initialize the WASM (Node, browsers, workers, Deno, Bun).
import { parseYaraXReport } from '../diagnostics.ts';
import type { ScanMatch, ScannerFactory, Validator } from '../generate.ts';

interface YxCompiler {
  addSource(source: string): void;
  build(): YxRules;
  readonly errors: string[];
  readonly warnings: string[];
  free(): void;
}

interface YxRules {
  scan(data: Uint8Array): { matches: { identifier: string; patterns: { identifier: string; matches: unknown[] }[] }[] };
  free(): void;
}

export interface YaraXModule {
  Compiler: new () => YxCompiler;
}

export function yaraXValidator(yx: YaraXModule): Validator {
  return {
    name: 'yara-x-wasm',
    check(source) {
      const c = new yx.Compiler();
      try {
        try {
          c.addSource(source);
        } catch {
          // Errors are also reported through c.errors.
        }
        return [...c.errors, ...c.warnings].flatMap(parseYaraXReport);
      } finally {
        c.free();
      }
    },
  };
}

export function yaraXScanner(yx: YaraXModule): ScannerFactory {
  return {
    name: 'yara-x-wasm',
    compile(source) {
      const c = new yx.Compiler();
      let rules: YxRules;
      try {
        c.addSource(source);
        rules = c.build();
      } finally {
        c.free();
      }
      return {
        scan(data): ScanMatch[] {
          return rules.scan(data).matches.map((m) => ({
            rule: m.identifier,
            patterns: m.patterns.filter((p) => p.matches.length > 0).map((p) => p.identifier),
          }));
        },
        dispose() {
          try {
            rules.free();
          } catch {
            // A scan that threw leaves the rules borrowed; don't mask its error.
          }
        },
      };
    },
  };
}
