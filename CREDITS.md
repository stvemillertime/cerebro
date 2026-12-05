# Credits and sources

Licensing for ported code and lists is deferred (PLAN.md §8.3). Until then, this file
records where each idea, algorithm and list came from.

| What | Source | Where in Cerebro |
|---|---|---|
| Original Cerebro scripts, mutation methodology, "Hunting with weak signals" | Stairwell — https://stairwell.com/news/hunting-with-weak-signals/, https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations | `legacy/`, Tier 1 transforms |
| FLIPFLOP 2-byte swap | APT29 FLIPFLOP, via Stairwell | `flipflop` |
| FALLCHILL encoding | Lazarus FALLCHILL — https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf | `fallchill` |
| frenchstack (stack-string hex patterns: byte, dword and register stores, push/pop, call over string) | @notareverser — https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca | `legacy/`, `cerebro.html`; `stack_x86` / `stack_x64` forms `store`, `load`, `mixed`, `callover` in `internal/arch` |
| bobstack (`mov [esp+x]` stack strings, overlapping windows with a positional condition) | @bitsofbinary — https://bitsofbinary.github.io/yara/2023/04/05/100daysofyara-day-95.html | `legacy/`, `cerebro.html`; the `windowed` form of every `stack_<arch>` emitter, `base=sp` |
| `push imm32` chains with NUL-terminator variants | Stairwell — https://stairwell.com/news/hunting-with-weak-signals/ | `legacy/`, `cerebro.html`; the `push` form |
| Stack, tight and decoded strings as categories of hidden strings | Mandiant FLARE FLOSS — https://github.com/mandiant/flare-floss (Apache-2.0); categories only, no code | sets `stack` and `tight` |
| Instruction encodings for x86/x64, AArch64, ARM/Thumb and MIPS | The vendors' architecture manuals (Intel SDM, Arm ARM, MIPS32/64 Volume II); every table entry is checked against LLVM's compiler and disassembler output in `testdata/stackstrings/` | `internal/arch` |
| Compiler-output fixtures | Built with LLVM clang (Apache-2.0 with LLVM exceptions) by `testdata/stackstrings/build.sh`; the C sources are ours | `testdata/stackstrings/` |
| Hex / decimal encodings | @greglesnewich (g-les) | `legacy/` (Tier 2 in Phase 2) |
| Native modifiers, compat semantics | YARA-X — https://virustotal.github.io/yara-x/ (BSD-3-Clause) | Tier 0, `compat.ts` |
| YARA-X WASM build | `@virustotal/yara-x` (BSD-3-Clause), pinned 1.21.0 | validation and planted-sample scans |
| Windows API / DLL lists | Microsoft Windows API index — https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list | `lists/`, `common_*.txt` |
