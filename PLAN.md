# Cerebro 2 — Rebuild Plan

Goal: give Cerebro one string, a list, or a wordlist bucket. It generates the common
encodings and mutations of each value, then emits a YARA / YARA-X rule that compiles,
is de-duplicated and documented, and has been validated. The rule detects an adversary
using those values in a mutated form. It ships as a **static web page** that people can
use with no install, plus a **CLI** that is built on the same core.

Philosophy carried over from "Hunting with weak signals":
- These are methodology / TTP rules that label files, not verdicts.
- Prefer long literal strings over regex.
- Hedge with substrings and null terminators.
- Measure where the rules hit, then tune.

---

## 1. Current state review

What exists: two Python scripts with copy-pasted transforms. `cerebro-string-basic.py`
takes one string. `cerebro-file-basic.py` takes a file and runs a subset of the transforms.
They print YARA string lines, except frenchstack and bobstack, which print whole rules.
There are also curated Windows API / DLL lists and two sample `.yar` files.

### Bugs reproduced (YARA-X `yr` 1.21)

| # | Issue | Evidence |
|---|-------|----------|
| 1 | **FALLCHILL off-by-one**: `> 0x61` / `< 0x7a` skips `a` and `z` | `abcz.dll` → `ayxz.woo` (should be `zyxa.woo`) |
| 2 | **stackpushnull / doublenull are wrong**: the null is inserted after the first chunk instead of being modeled as the real push of a padded or terminating DWORD | `kernel32.dll` → `h.dll\x00hel32hkern`. The real form is `j\x00h.dllhel32hkern` (push 0; push …) |
| 3 | `nocase` on stackpush makes the `h` (0x68 PUSH) also match `H` (0x48) | more FPs, and weakens the intent |
| 4 | **frenchstack rules don't compile**: the hex string starts with a jump `[0-1]` | `yr check` → `expecting BYTE or '(', found '['` |
| 5 | frenchstack `generateDword` `print()`s debug text to stdout, into the rule | `25185 99 Oooops…` in the output |
| 6 | Identifier collisions: `kernel32.dll` and `kernel32dll` both become `$kernel32dll_*` | duplicate identifier → compile error |
| 7 | The shipped FLIPFLOP sample rule has a duplicate pattern | `yr check` warns: `$a107` is a duplicate of `$a92` |
| 8 | Bare `except:` → prints and returns `None` → `TypeError` later. `'\W'` escape warnings on Py3.12+ | |
| 9 | No tests and no compile check. Outputs are string fragments, not rules | |
| 10 | `hex` / `decimal` text use `nocase` with no `ascii wide` control, and there's no option to emit native modifiers | |

### What it's missing conceptually
- **No use of native modifiers.** YARA already does `xor`, `base64`, `base64wide` and `wide`
  for free. Verified locally: `"VirtualAlloc" wide base64` matches base64 of UTF-16LE text,
  which is the PowerShell `-EncodedCommand` form.
- No **composition**: chaining transforms such as reverse→base64 or utf16le→xor.
- No **validation**: proof that each pattern matches what it claims.
- No **API hashing**, x64 stack strings, or char-code / script-level forms.

---

## 2. Architecture decision

**Recommendation: a TypeScript core library, with a static web UI and a thin Node CLI
built on it. Both validate with YARA-X.**

| Option | Pros | Cons |
|---|---|---|
| **A. TS core + static web + Node CLI** (recommended) | One codebase. GitHub Pages hosting. Official `@virustotal/yara-x` WASM (npm, actively released) compiles rules and scans dropped files fully client-side. Share a rule set via URL. | HashDB algorithms are Python, so they need porting, guarded by test vectors. |
| B. Python core + CLI, separate JS web UI | `pip install yara-x`. HashDB algorithms can be imported directly. Familiar. | Two transform implementations that drift apart, or Pyodide (~10 MB) in the browser. |
| C. Python only (fix and restructure) | Fastest path | No UI for other people |

The web page is the product, and the CLI is for bulk runs and CI. If you'd rather stay in
Python, option B is fine. The rest of this plan holds either way.

### Layout (option A)
```
cerebro/
  packages/core/        # pure TS, no DOM
    transforms/         # one file per transform (registry)
    ir.ts               # Pattern IR
    render/yara.ts      # IR → YARA-X rule text
    compat.ts           # modifier compatibility matrix
    names.ts            # identifier sanitize + dedupe
    score.ts            # noise / atom quality hints
  packages/cli/         # `cerebro gen -s VirtualAlloc -t flipflop,stackpush --rule`
  packages/web/         # Vite + vanilla/Preact, yara-x wasm
  lists/                # existing buckets, plus manifest.json (name, desc, count)
  tests/                # golden + round-trip + compile tests
  legacy/               # the original Python scripts, bug-fixed, kept for reference
```

### Core data model
```ts
type Transform = {
  id: string; family: Family; label: string; description: string;
  refs: string[];                    // blog/report URLs, credit (notareverser, bitsofbinary, g-les…)
  params?: ParamSpec[];              // e.g. xor key, alphabet, register width
  minLen?: number;                   // e.g. base64 ≥ 3
  apply(input: Uint8Array, p): Pattern[];   // may return several (offsets, null variants)
  decode?(p: Pattern): Uint8Array;   // for round-trip tests where it makes sense
};
type Pattern =
  | { kind: 'text'; value: Uint8Array; mods: Modifier[] }
  | { kind: 'hex'; tokens: HexToken[] }          // bytes, ??, nibbles, jumps, alternations
  | { kind: 'regex'; source: string; flags };
```
Every transform works on **bytes, not JS strings**. Input encodings (ascii, utf8,
utf16le, utf16be) are an explicit first stage, which removes a whole class of bugs.

**Pipelines.** A user chains transforms, e.g. `utf16le | reverse | base64`. The UI shows
the pipeline per string. Native modifiers are always tried last, since they're the cheapest.

---

## 3. Transform catalogue

Tiers are ordered by cost. Prefer the earliest tier that covers the case.

**Tier 0 — native modifiers (emitted, not expanded)**
- `ascii` / `wide`, `nocase`, `fullword`, `xor` / `xor(a-b)`, `base64`, `base64wide`,
  custom `base64("alphabet")`, `private`
- Combos: `wide base64` (UTF-16 → b64, i.e. PowerShell -enc), `base64wide` (b64 → widened)
- The compat matrix blocks: nocase+xor, nocase+base64, xor+base64, fullword+base64, and
  base64 on hex/regex. It also enforces base64 ≥ 3 bytes and warns about the
  xor+fullword semantic difference between YARA and YARA-X.

**Tier 1 — byte and word rearrangements** (ported and fixed)
- reverse, flipflop (2-byte swap), N-byte chunk swap (4 and 8), endianness swap of UTF-16
- FALLCHILL (fixed)
- rot13, rot47, atbash, Caesar-N
- per-byte ADD/SUB/ROL/ROR with a constant: optional and parameterized, since this
  enumerates cases the xor modifier doesn't cover
- case variants: lower, UPPER, Title, aLtErNaTe. Prefer `nocase` when it's compatible.

**Tier 2 — text encodings**
- hex text (lower, upper, with separators `\x`, `0x`, `, 0x`, space, `%`)
- decimal and octal text, char-code arrays with selectable separators:
  - `String.fromCharCode(86,105,…)`
  - VBA `Chr(86) & Chr(105)`
  - PowerShell `[char]86+[char]105`
  - C#/Go/C byte arrays
- URL / percent, `%uXXXX`, HTML entities (dec/hex), `\uXXXX`, `\xNN`
- base32, base58, base85/ascii85
- explicit base64 at 3 offsets (portable fallback, plus the "show me" view)
- Regex-tier options, flagged as noisy:
  - whitespace-tolerant base64 (Didier Stevens' approach)
  - caret / backtick insertion tolerance for cmd/PowerShell
  - concat-split tolerance (`"Virt"+"ualAlloc"`)

**Tier 3 — code-pattern strings (hex)**
- x86 `push imm32` chains, modeled with real chunking and padding: aligned (+ separate
  `push 0`) vs unaligned (zero-padded last DWORD). Case-sensitive. Emitted as text, plus
  a hex version with `6a 00` / `68` explicitly.
- `mov byte [ebp±d8], imm8` / `[esp+d8]` / `[ebp+d32]` (fixed frenchstack/movebp family)
- `mov word`, `mov dword [..], imm32`, register-load + store (bitsofbinary style)
- x64:
  - `mov byte [rbp/rsp+d], imm8`
  - `mov dword [..], imm32`
  - `movabs rax, imm64; mov [..], rax`
- call-over-string (`e8 <len> <string> 5?`)
- **No leading or trailing jumps, decimal jump bounds, merged consecutive jumps**
  (YARA-X `consecutive_jumps` warning)
- Each family has an optional per-instruction jump range, `[0-N]`, between
  instructions, to tolerate interleaved code

**Tier 4 — API hashing** (closes your TODO)
- Port a curated set from OALabs HashDB: ror13_add (Metasploit block_api, module+func
  combined), djb2, sdbm, fnv1 / fnv1a 32/64, crc32 variants, murmur3, rol/ror-xor variants
- Each hash is emitted as LE dword hex. There's an option to wrap it in `mov reg, imm32`
  / `push imm32` / `cmp reg, imm32` contexts.
- Test vectors are pulled from HashDB for every ported algorithm, and attribution and
  license are recorded.

**Tier 5 — user-defined**
- A "custom" pipeline built from primitives: map table, per-byte op with key,
  chunk / reorder, prefix / suffix.
- No arbitrary user JS eval in the shared web page. Pipelines are serializable data.

---

## 4. Rule builder

- **Identifiers**: `$<src>_<transform>[_<variant>]`, sanitized to `[A-Za-z0-9_]`.
  Collisions get a numeric suffix. The original value goes in a comment on the line.
- **Dedupe** identical pattern values (fixes the FLIPFLOP warning class) and record
  every source in the meta.
- **Rule granularity**: one rule per transform family (like the existing samples), one
  rule per input string, or one combined rule. `private` strings are used for building
  blocks.
- **Condition templates**:
  - `any of them`
  - `N of ($*_flipflop)`
  - count math like `(#a + #b + #c) > N` (your stated favorite)
  - a PE gate `uint16(0) == 0x5a4d`
  - a filesize cap
  - "x of each family"
  - the bobstack-style `for any … at @+8` adjacency
- **Meta**: author, date, description per family (the Stairwell text, templated),
  reference URLs, `cerebro_version`, `cerebro_pipeline` (so a rule can be regenerated),
  `hash` placeholder.
- **Noise hints** per pattern:
  - length
  - unique bytes and entropy
  - "atom quality" (≥4 fixed bytes)
  - is the plaintext a common English or code token?
  - regex-tier warning

  These appear as a colored chip in the UI, and the CLI can `--min-quality` filter.
- **Size guards**: a warning or hard cap on pattern count per rule (YARA-X has
  E035 "too many patterns"), plus estimated rule size.

---

## 5. Validation

1. **Compile**: every generated rule goes through YARA-X, via the WASM build in the
   browser and the Node/WASM or `yr check` in the CLI. Errors and warnings
   (`slow_pattern`, `duplicate_pattern_value`, `text_as_hex`, …) are shown inline.
2. **Planted-sample test**: for each pattern, synthesize a buffer that contains the
   encoded form (random padding before and after, at several alignments), scan it, and
   assert the expected identifier fires. This catches bugs like #1 and #2 automatically.
3. **Round-trip**: when a transform has `decode`, assert `decode(apply(x)) == x`.
4. **Golden files**: fixed inputs → committed `.yar` outputs. A diff in CI is
   reviewable.
5. **Corpus run** (CLI): `cerebro hunt rules.yar --goodware DIR --corpus DIR` →
   a per-pattern hit-count table, used to prune noisy mutations.
6. **Web "test a file"**: drag-and-drop a file. It's scanned client-side and match
   offsets are highlighted in a hex view. Nothing leaves the browser.

---

## 6. Web UI

- **Left panel**:
  - an input box (one value per line) or a picker for list buckets (`lists/manifest.json`)
  - a file upload of strings
  - an input encoding choice
- **Middle panel**:
  - a transform checklist grouped by tier, with info tooltips (what it is, references,
    credits)
  - presets: "Stairwell classic", "PowerShell / script", "Stack strings x86/x64",
    "API hashes", "Kitchen sink"
- **Right panel**:
  - a live rule editor (CodeMirror) with YARA-X diagnostics
  - copy and download `.yar` buttons
  - a "test a file" drop zone
- **Preview table**: input → transform → bytes (hex and ascii) → pattern → noise chip.
  You can uncheck individual rows.
- **Shareable state**: the URL hash holds the inputs and pipeline (compressed).
  localStorage keeps only the last session, wrapped in try/catch.
- **Hosting**: hosted on GitHub Pages from `packages/web/dist`. The yara-x WASM
  version is pinned. The page works offline once loaded.

---

## 7. Phases

| Phase | Deliverable | Size |
|---|---|---|
| **0. Hygiene** (optional, quick) | Fix bugs 1–8 in the Python scripts, move them to `legacy/`, fix the sample `.yar` duplicate, add a `yr check` CI step | ½ session |
| **1. Core + CLI** | TS monorepo, Pattern IR, renderer, names/dedupe, compat matrix, Tier 0+1 transforms, compile + planted-sample tests, spec v1 schema, `cerebro gen` CLI with json/jsonl output + exit codes | 1–2 sessions |
| **2. Catalogue v1** | Tier 2 encodings, Tier 3 x86/x64 stack families (fixed frenchstack, bobstack, push), condition templates, meta, noise scoring, golden tests | 1–2 sessions |
| **3. Web UI** | Vite app, yara-x WASM compile and scan, presets, list picker, share URL, GitHub Pages deploy | 1–2 sessions |
| **4. Hashing + custom** | HashDB ports with test vectors, Tier 5 custom pipelines, regex-tier options | 1 session |
| **5. Hunting loop** | `cerebro hunt` corpus and goodware hit-count reports, pattern pruning, README and docs with worked examples | 1 session |

## 8. Decisions (2026-10-26)
1. **Option A: TypeScript core + static web page.** It must stay usable by automation
   (see §9).
2. **Rebuild in place.** The old Python scripts move to `legacy/`, and git history is kept.
3. **Licensing is deferred.** Keep a `CREDITS.md` with sources for now and sort out
   licensing later.
4. **YARA-X only.** There's no classic-YARA dialect or toggle. The renderer, compat
   matrix and tests target YARA-X semantics (e.g. xor+fullword, base64 handling, hex
   jump syntax). There are no dialect flags in `render/yara.ts`.

## 9. Automation surface (designed in from Phase 1)
The web page is only one consumer of the core. Automation gets the same engine
through stable, non-interactive interfaces:
- **Spec file (the contract)**: a versioned JSON/YAML `cerebro.spec` with inputs (inline
  or list refs), pipelines, rule grouping, condition template and meta. The web UI's
  "share URL" and "export spec" use the same schema. It has a published JSON Schema
  (`schema/spec.v1.json`).
- **CLI**: `cerebro gen --spec job.json`, `cerebro gen -s X -t a,b`, and stdin input
  (`cat list.txt | cerebro gen -t flipflop`). Output is `--format yar|json|jsonl`. JSON
  output includes each pattern's source, pipeline, bytes, noise score, and the YARA-X
  diagnostics. Exit codes are 0 for ok, 1 for compile errors, and 2 for validation
  failures, so CI can gate on them.
- **Library**: publish `@cerebro/core` (npm) with `generate(spec) → {rules, patterns,
  diagnostics}`. It has no DOM dependency and runs in Node, Deno, Bun and workers.
- **List transforms**: `cerebro transforms --json` returns the registry with params,
  so other tools and UIs can discover what's available.
- **Later, optional**: a tiny HTTP wrapper (`cerebro serve`) or a container image, plus
  a GitHub Action that regenerates rules from committed specs. These come only once
  the CLI and spec are stable.
