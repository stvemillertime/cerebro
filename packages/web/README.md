# @cerebro/web

A static page built on `@cerebro/core`: type values or pick `lists/` buckets, check transforms
or apply a preset, and get a YARA-X rule that is compiled and self-tested in your browser by
the pinned `@virustotal/yara-x` 1.21.0 WASM build. Nothing leaves the browser, including files
dropped on "Test a file".

```sh
npm run dev:web      # dev server (lists/ served from the repo)
npm run build:web    # static build in packages/web/dist (relative base, so any subpath works)
npm run lists:manifest   # regenerate lists/manifest.json after adding a list
```

- Generation and scans run in a module worker (`src/worker.ts`); a new edit restarts a slow run.
- The URL hash holds the spec v1 JSON, deflate-raw compressed (`#z=…`). "Export spec" writes the
  same spec for `cerebro gen --spec`. Spec fields the UI doesn't edit are kept on import.
- `.github/workflows/pages.yml` publishes `dist/` to GitHub Pages on push to `main`.

## Known issue: yara-x 1.21.0 WASM panic in browsers

Some rulesets with many rules make `Rules.scan` panic (`RuntimeError: unreachable`) in Chrome,
while Node scans the identical rules and bytes fine. Example: the Kitchen sink preset with
per-pipeline grouping (about 24+ rules). Synthetic rulesets with 64 trivial rules don't trigger
it, so it is not a plain rule-count limit; it isn't minimized yet. When it happens the worker
regenerates without the self-test and adds a `selftest/engine-crash` warning. The rule still
compiles. Combined grouping avoids it, and `cerebro gen` runs the full self-test.
