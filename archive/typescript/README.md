# Cerebro 2, TypeScript (archived)

A TypeScript monorepo that came between the Python scripts and the Go tool:

| Path | What it was |
|---|---|
| `packages/core` | The library: transforms, pipeline language, rule rendering, validation hooks |
| `packages/cli` | A Node command-line tool over the library |
| `packages/web` | A Vite + Preact page that compiled and self-tested rules with the YARA-X WASM build |
| `schema/spec.v1.json`, `examples/` | The JSON job format (`--spec`) and an example job |
| `tests/golden/` | Golden rule files for three jobs |
| `scripts/` | Helper scripts (wordlist manifest, compile every `.yar`) |
| `lists-manifest.json` | The wordlist index the web page read; it was `lists/manifest.json` |
| `package.json`, `package-lock.json`, `tsconfig.base.json` | The workspace root files |

**Not maintained.** The Go tool at the top of this repository takes its place. The pipeline
language, transform ids and JSON report shape carried over; the `--spec` job format and the
browser UI did not.

The files were moved here unchanged. The code expects to sit at the repository root (it
looks for `lists/`, `legacy/` and `tests/` there), so it does not build or pass its tests
from this directory as it stands. The Go tests compare against output captured from this
code before it was archived (`testdata/parity/`).
