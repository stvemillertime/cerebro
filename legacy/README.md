# Legacy Cerebro (Python)

The original Cerebro scripts and sample rules, kept for reference. Cerebro 2
(`packages/`) supersedes them. Bug fixes applied in the Cerebro 2 rebuild:

1. **FALLCHILL** range is now inclusive (`a`–`z`): `abcz.dll` → `zyxa.woo`.
2. **stackpushnull / stackpushdoublenull** model the real push sequence. An unaligned
   last chunk is zero-padded inside its push. A dword-aligned string (or one whose
   padding is too short for the terminator) gets a separate `push 0` (`6a 00`, `j\x00`)
   first: `kernel32.dll` → `j\x00h.dllhel32hkern`. Plain `stackpush` on unaligned input
   emits only the full-dword pushes, since the padding bytes are unknown.
3. **stackpush** variants are case-sensitive `ascii` (no `nocase`), so the `h` (0x68 PUSH)
   no longer also matches `H`.
4. **frenchstack** `$dword` has no leading `[0-1]` jump, so the rule compiles in YARA-X. The
   immediates are emitted in byte order (they were reversed), and a 2-byte tail uses
   `66 c7` (mov word).
5. **frenchstack** no longer `print()`s debug text into the rule.
6. **Identifiers** are ASCII-sanitized and de-duplicated with a numeric suffix
   (`kernel32.dll` / `kernel32dll` → `$kernel32dll_*`, `$kernel32dll_*_2`). Identical
   pattern values are emitted once. bobstack hex bytes are always two digits, and bobstack
   falls back to `any of them` for inputs shorter than 4 chars.
7. **FLIPFLOP sample**: removed 5 duplicate patterns (`$a27`, `$a29`, `$a102`, `$a106`, `$a107`).
8. **Bare `except:`** blocks were removed (errors now surface instead of returning `None`), and
   regexes are raw strings (no `'\W'` SyntaxWarning on Python 3.12+). Blank lines in input files are skipped.

```
python3 legacy/cerebro-string-basic.py -s kernel32.dll -m all
python3 legacy/cerebro-file-basic.py -f common_windows_dlls.txt -m flipflop
```

Check all `.yar` files with YARA-X: `scripts/yr-check-all.sh [--strict]`.
