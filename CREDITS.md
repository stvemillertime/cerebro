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
| Instruction encodings for PowerPC | Power ISA — https://openpowerfoundation.org/specifications/isa/ ; checked against LLVM output | `internal/arch/ppc.go` |
| Instruction encodings for RISC-V, including the compressed instructions and the `lui`+`addi` carry | The RISC-V Instruction Set Manual, Volume I — https://github.com/riscv/riscv-isa-manual (CC BY 4.0); checked against LLVM output | `internal/arch/riscv.go` |
| Instruction encodings for SPARC | The SPARC Architecture Manual, Version 8 and Version 9 (SPARC International); checked against LLVM output | `internal/arch/sparc.go` |
| Instruction encodings for the 68000 family | M68000 Family Programmer's Reference Manual (Motorola/NXP) — https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf ; checked against GCC and GNU binutils output | `internal/arch/m68k.go` |
| Instruction encodings for SuperH | SH-4 Software Manual (Renesas); checked against GCC and GNU binutils output | `internal/arch/sh.go` |
| Bytecode encodings: CIL, JVM, Dalvik, WebAssembly (LEB128 constants) | ECMA-335 — https://ecma-international.org/publications-and-standards/standards/ecma-335/ ; The Java Virtual Machine Specification — https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html ; Dalvik bytecode format — https://source.android.com/docs/core/runtime/dalvik-bytecode ; WebAssembly Core Specification — https://webassembly.github.io/spec/core/binary/instructions.html ; checked against the output of mcs, javac, d8 and clang | `internal/arch/bytecode.go` |
| Element-by-element array construction as the bytecode form of a stack string | The stack-string idea (frenchstack, FLOSS) carried over to array stores; javac's code for array initialisers is the reference case | `stack_dotnet`, `stack_jvm`, `stack_dalvik`, `stack_wasm` |
| Compiler-output fixtures | Built by `testdata/stackstrings/build.sh` with LLVM clang (Apache-2.0 with LLVM exceptions), GCC and GNU binutils (GPL; only their output is here), OpenJDK javac, Android's d8 (R8, Apache-2.0) and Mono mcs; the sources are ours | `testdata/stackstrings/` |
| YARA-X matching limits with alternations next to long jumps, and on match length | Our own measurements; method and script in `testdata/yarax/` | `internal/arch/safe.go` |
| Hex / decimal encodings | @greglesnewich (g-les) | `legacy/` (Tier 2 in Phase 2) |
| Native modifiers, compat semantics | YARA-X — https://virustotal.github.io/yara-x/ (BSD-3-Clause) | Tier 0, `compat.ts` |
| YARA-X WASM build | `@virustotal/yara-x` (BSD-3-Clause), pinned 1.21.0 | validation and planted-sample scans |
| Windows API / DLL lists | Microsoft Windows API index — https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list | `lists/`, `common_*.txt` |
