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
| Decoded strings as a category; the byte-wise schemes a decoding loop undoes (add then xor, rising and falling keys, chained xor, repeating key) | Mandiant FLARE FLOSS — https://github.com/mandiant/flare-floss (Apache-2.0); category only, no code. The schemes are the ordinary ones; the patterns are ours | set `decoded`; `xorinc`, `xordec`, `addinc`, `subinc`, `xorprev`, `xorchain`, `xorkey`, `neg`, `nibswap`, `bitrev` |
| Named base64 alphabets (filesafe, xml, y64, z64, digit64, rot13, atom128, megan35, zong22, hazz15, and the base58 Ripple alphabet) | GCHQ CyberChef — https://github.com/gchq/CyberChef (Apache-2.0, Crown Copyright); the alphabet strings only, from `src/core/lib/Base64.mjs` and `Base58.mjs` | `internal/transform/alphabets.go`, `base64(alphabet=…)`, `base64x(alphabet=…)`, `base58` |
| Other alphabets | RFC 4648 (base64url, base32, base32hex); crypt(3) — https://man.openbsd.org/crypt.3 ; bcrypt — Provos and Mazières, "A Future-Adaptable Password Scheme", USENIX 1999; BinHex 4.0 — RFC 1741; z-base-32 — Zooko O'Whielacronx, https://philzimmermann.com/docs/human-oriented-base-32-encoding.txt ; Crockford base32 — https://www.crockford.com/base32.html ; Flickr base58 — https://www.flickr.com/services/api/misc.urls.html | `alphabets.go`, `base32`, `base58` |
| Base85 variants | Z85 — ZeroMQ RFC 32, https://rfc.zeromq.org/spec/32/ ; RFC 1924 alphabet as used by git and Python's `b85encode` | `z85`, `base85` |
| Base45, basE91 | RFC 9285; basE91 by Joachim Henke — https://base91.sourceforge.net/ (BSD); reimplemented from the published description | `base45`, `base91` |
| uuencode, xxencode, quoted-printable, UTF-7 | POSIX uuencode — https://pubs.opengroup.org/onlinepubs/9699919799/utilities/uuencode.html ; RFC 2045 section 6.7; RFC 2152 | `uuencode`, `xxencode`, `qp`, `utf7` |
| EBCDIC code pages 037 and 500 | Tables taken from the `cp037` and `cp500` codecs of Python 3's standard library (PSF licence) | `ebcdic` |
| Classical ciphers (affine, Vigenère, rail fence, ROT5/ROT18, substitution, keyboard shift) | Public-domain methods; test vectors from the Wikipedia articles named in each transform's references; keyboard shift as described at https://www.dcode.fr/keyboard-shift-cipher | `affine`, `vigenere`, `railfence`, `rot5`, `rot18`, `subst`, `kbshift`; set `ciphers` |
| Known-answer vectors for the encodings | Python 3 standard library (`base64`, `binascii`, `quopri`, the `cp037`/`cp500` codecs), the RFCs' own examples (RFC 9285, RFC 2152, ZeroMQ RFC 32), and the basE91 reference outputs | `Examples` of each transform |
| YARA-X limits on the alphabet of the base64 modifier (no escape sequences, `=` reserved) | Our own measurements; see `testdata/yarax/README.md` | `internal/pipeline/compat.go` |
| Hex / decimal encodings | @greglesnewich (g-les) | `legacy/` (Tier 2 in Phase 2) |
| Native modifiers, compat semantics | YARA-X — https://virustotal.github.io/yara-x/ (BSD-3-Clause) | Tier 0, `compat.ts` |
| YARA-X WASM build | `@virustotal/yara-x` (BSD-3-Clause), pinned 1.21.0 | validation and planted-sample scans |
| Windows API / DLL lists | Microsoft Windows API index — https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list | `lists/`, `common_*.txt` |
