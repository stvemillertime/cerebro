# Cerebro

! Note ! This is a (slightly enhanced) project based on previous work here https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations.

**Cerebro** brute-forces YARA-friendly string mutations. Give it a string, a list or a
wordlist bucket. It generates the common encodings and mutations of each value and
emits **YARA-X** rules that compile, are de-duplicated and documented, and have been
validated: every pattern is scanned against a planted sample that contains its encoded form.

- Reference Blog: https://stairwell.com/news/hunting-with-weak-signals/
- Plan: [PLAN.md](PLAN.md) · Credits: [CREDITS.md](CREDITS.md)

## Quick start: `cerebro.html`

`cerebro.html` is a single standalone page. Open it in a browser straight from disk; it needs no
server, build or install. Type a string (one per line), pick from about 100 built-in mutations,
and copy or download the YARA rule. To add a mutation, append one `add(group, id, label, fn)`
line to the `MUTATIONS` section of the file.

## Cerebro 2 (TypeScript, YARA-X only)

```
npm install
npm run cerebro -- gen -s VirtualAlloc -t flipflop,fallchill,"reverse|wide|base64"
printf 'kernel32.dll\nVirtualAlloc\n' | npm run -s cerebro -- gen -t flipflop -F json
npm run cerebro -- gen --spec examples/stairwell-classic.json
npm run cerebro -- transforms        # what's available (--json for tools)
npm run cerebro -- check rules.yar   # compile with YARA-X
```

- **Pipelines** chain steps with `|`: byte transforms first, native modifiers last.
  Order matters where YARA-X semantics do: `wide | base64` → `wide base64` (PowerShell
  `-EncodedCommand`), `base64 | wide` → `base64wide`.
- **Validation**: rules are compiled with `yr check` when installed (else the pinned
  YARA-X WASM), then every pattern is scanned against planted samples (real base64 at
  each alignment, real XOR keys, case flips) with the WASM build.
- **Automation**: `--spec job.json` ([schema/spec.v1.json](schema/spec.v1.json)), stdin
  input, `--format yar|json|jsonl`. Exit codes: `0` ok, `1` YARA-X compile errors, `2`
  validation failures (bad spec/pipeline, incompatible modifiers, planted-sample misses,
  warnings with `--strict`).
- **Library**: `@cerebro/core` (`packages/core`) exposes `generate(spec, {validator, scanner})`.
  It has no DOM or Node dependency; YARA-X is injected.

Development: `npm run check` (typecheck + tests + `yr check` on all .yar). Tests run on
the TS sources directly with Node ≥ 22.18 (`node --test`). They compile every generated
rule with YARA-X and run planted-sample scans and round-trip decodes.

### Transforms (Phase 1)

- Tier 0, native modifiers: `ascii`, `wide`, `nocase`, `fullword`, `private`, `xor(key)`,
  `base64(alphabet)`, `base64wide(alphabet)`
- Tier 1, rearrangements: `reverse`, `flipflop`, `swap4`, `swap8`, `utf16swap`,
  `fallchill`, `rot13`, `rot47`, `atbash`, `caesar(n)`, `add(k)`, `sub(k)`, `rol(n)`,
  `ror(n)` (keys can be ranges such as `add(k=1-16)`), `lower`, `upper`, `title`, `alternate`

The original Python scripts (bug-fixed) live in [legacy/](legacy/).

## Mutations

- flipflop - Flipping every two bytes, encoding used in many malware families including Nobelium's FLIPFLOP
- stackpush - Meterpreter-style x86 stack strings, where four byte chunks are PUSH'd to the stack. There are stackpushnull and stackpushdoublenull to create mutations where the string is single or double null terminated.
- fallchill - Custom string encoding routine used by Lazarus (aka HIDDEN COBRA) in FALLCHILL malware [[ref tweet](https://twitter.com/stvemillertime/status/1485990404948381698)]
- reverse - Simple reverse strings
- hex - Simple hexidecimal values in a string form.

## Lists

We compiled a couple of lists of Windows DLL and function names by cherry picking subsets of the Windows API. 
- Windows API index: https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list

We recommend evaluating these, breaking them into sensible buckets (such as by their associated utility), and experimenting to find out which sets work well in rules. Add additional ones, or other file or function names that may not be listed here. 

## Legacy Cerebro File Usage Example

Use the script take the list of newline separated strings and mutate those using the flipflop function and print them into YARA terms. You can jam these into YARA rules, or expand the script to print them out in different ways or forms that are most easily useful for you. Have fun fiddling!

```

steve@CFO-MBP % python3 legacy/cerebro-file-basic.py --mutation flipflop --file common_windows_dlls.txt

        $kernel32dll_flipflop = "eknrle23d.ll" nocase
        $ws2_32dll_flipflop = "sw_223d.ll" nocase
        $msvcrtdll_flipflop = "smcvtrd.ll" nocase
        $kernelbasedll_flipflop = "eknrleabesd.ll" nocase
        $advapi32dll_flipflop = "daavip23d.ll" nocase
        $advapires32dll_flipflop = "daaviper3s.2ldl" nocase
        $gdi32dll_flipflop = "dg3i.2ldl" nocase
        $gdiplusdll_flipflop = "dgpiul.sldl" nocase
        $win32ksys_flipflop = "iw3nk2s.sy" nocase
        $user32dll_flipflop = "sure23d.ll" nocase
        $comctl32dll_flipflop = "occmlt23d.ll" nocase
        $commdlgdll_flipflop = "ocmmld.gldl" nocase
        $comdlg32dll_flipflop = "ocdmgl23d.ll" nocase
        $commctrldll_flipflop = "ocmmtclrd.ll" nocase
        $shelldll_flipflop = "hsle.lldl" nocase
        $shell32dll_flipflop = "hsle3l.2ldl" nocase
        $shlwapidll_flipflop = "hswlpa.ildl" nocase
        $netapi32dll_flipflop = "enatip23d.ll" nocase
        $shdocvwdll_flipflop = "hsodvc.wldl" nocase
        $mshtmldll_flipflop = "smthlmd.ll" nocase
        $urlmondll_flipflop = "rumlnod.ll" nocase
        $iphlpapidll_flipflop = "pilhapipd.ll" nocase
        $httpapidll_flipflop = "thptpa.ildl" nocase
        $msvbvm60dll_flipflop = "smbvmv06d.ll" nocase
        $shfolderdll_flipflop = "hsofdlred.ll" nocase
        $ole32dll_flipflop = "lo3e.2ldl" nocase
        $wininetdll_flipflop = "iwinen.tldl" nocase
        $wsock32dll_flipflop = "swco3k.2ldl" nocase
```


## Legacy Cerebro String Usage Example

```
steve:~$ python3 legacy/cerebro-string-basic.py -s kernel32.dll --mut all

	$kernel32dll_flipflop = "eknrle23d.ll" nocase
	$kernel32dll_reverse = "lld.23lenrek" nocase
	$kernel32dll_hex_enc_str = "6b65726e656c33322e646c6c" nocase
	$kernel32dll_decimal = "107 101 114 110 101 108 51 50 46 100 108 108" nocase
	$kernel32dll_fallchill = "pvimvo32.woo" nocase
	$kernel32dll_stackpush = "h.dllhel32hkern" ascii
	$kernel32dll_stackpushnull = "j\x00h.dllhel32hkern" ascii
	$kernel32dll_hex_movebp = {c645??6bc645??65c645??72c645??6ec645??65c645??6cc645??33c645??32c645??2ec645??64c645??6cc645??6c}
	$kernel32dll_rot13 = "xreary32.qyy" nocase
```


## TO DO

- Add some simplified wildcard stack strings (Cerebro 2, Phase 2)
- Add functions for api hashing (Cerebro 2, Phase 4)
- Add shortened DLL and function name lists