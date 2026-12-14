# Archive

Earlier implementations of Cerebro, kept for reference. **None of this is maintained**, and
none of it is built, tested or released. The current tool is the Go command-line tool at the
top of this repository; start with the [README](../README.md) there.

| Directory | What it was |
|---|---|
| [`python/`](python/) | The original Cerebro scripts (2022) and their sample rules |
| [`typescript/`](typescript/) | "Cerebro 2": a TypeScript library, command-line tool and browser UI |
| [`html/`](html/) | `cerebro.html`, a single-file page that generated rules in the browser |
| [`PLAN.md`](PLAN.md) | The design plan for the TypeScript version |

The files were moved here unchanged, so paths inside them (for example `legacy/`,
`packages/`, `lists/` at the repository root) describe the old layout. Nothing here is
expected to run from its new location without editing those paths. One thing was changed
afterwards: reference links that had died or moved were brought up to date in December
2026, here and in the fixtures captured from the TypeScript version in `testdata/parity/`.

Credits for the ideas these versions introduced are in [CREDITS.md](../CREDITS.md).
