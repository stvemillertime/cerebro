# Credits and sources

Cerebro is released under the MIT licence (see [LICENSE](LICENSE)): the original scripts are
© 2022 Stairwell, Inc., the Go tool is © 2026 Steve Miller. This file records where
each idea, algorithm, alphabet, test vector and list came from, and the licence of anything
Cerebro builds on. The same sources appear per mutation in `cerebro describe ID` and in the
`reference` meta of the generated rules.

Cerebro generates rules for YARA-X only; "YARA-X" below means VirusTotal's engine and its
command-line tool (`yr`).

## Built on

| What | Licence | Use |
|---|---|---|
| Go standard library | BSD-3-Clause | everything |
| YARA-X — https://virustotal.github.io/yara-x/ | BSD-3-Clause | not linked or bundled; run as a separate program (`yr check`, `yr scan`) to validate rules |

## Sources

| What | Source | Where in Cerebro |
|---|---|---|
| Original Cerebro scripts, mutation methodology, "Hunting with weak signals" | Stairwell — https://stairwell.com/news/hunting-with-weak-signals/, https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations | `archive/python/`; the rearrangement and substitution mutations, whose rules cite it |
| FLIPFLOP 2-byte swap | APT29 FLIPFLOP, via Stairwell | `flipflop` |
| FALLCHILL encoding | Lazarus FALLCHILL — https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf | `fallchill` |
| frenchstack (stack-string hex patterns: byte, dword and register stores, push/pop, call over string) | @notareverser — https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca | `archive/python/`, `archive/html/`; `stack_x86` / `stack_x64` forms `store`, `load`, `mixed`, `callover` in `internal/arch` |
| bobstack (`mov [esp+x]` stack strings, overlapping windows with a positional condition) | @bitsofbinary — https://bitsofbinary.github.io/yara/2023/04/05/100daysofyara-day-95.html | `archive/python/`, `archive/html/`; the `windowed` form of every `stack_<arch>` emitter, `base=sp` |
| `push imm32` chains with NUL-terminator variants | Stairwell — https://stairwell.com/news/hunting-with-weak-signals/ | `archive/python/`, `archive/html/`; the `push` form |
| Stack, tight and decoded strings as categories of hidden strings | Mandiant FLARE FLOSS — https://github.com/mandiant/flare-floss (Apache-2.0); categories only, no code | sets `stack` and `tight` |
| The Go compiler's layout of merged byte stores (the odd bytes first, then 8-byte stores) | The Go project — `src/cmd/compile/internal/ssa/memcombine.go` (BSD-3-Clause); the layout only, read from the compiler's output in `testdata/stackstrings/go/`, no code | the `merged` form of `stack_x64` and `stack_arm64` |
| Instruction encodings for x86/x64, AArch64, ARM/Thumb and MIPS | The vendors' architecture manuals (Intel SDM, Arm ARM, MIPS32/64 Volume II); checked against LLVM and GCC compiler and disassembler output in `testdata/stackstrings/`. The call-over-string entries, and a few load forms compilers did not emit for our sources (SPARC `sethi`+`or`, 8-byte PowerPC64 and RISC-V loads), are checked only by assembling a sample and disassembling it | `internal/arch` |
| Instruction encodings for PowerPC | Power ISA — https://openpowerfoundation.org/specifications/isa/ ; checked against LLVM output | `internal/arch/ppc.go` |
| Instruction encodings for RISC-V, including the compressed instructions and the `lui`+`addi` carry | The RISC-V Instruction Set Manual, Volume I — https://github.com/riscv/riscv-isa-manual (CC BY 4.0); checked against LLVM output | `internal/arch/riscv.go` |
| Instruction encodings for SPARC | The SPARC Architecture Manual, Version 8 and Version 9 (SPARC International) — https://sparc.org/technical-documents/ ; checked against LLVM output | `internal/arch/sparc.go` |
| Instruction encodings for the 68000 family | M68000 Family Programmer's Reference Manual (Motorola/NXP) — https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf ; checked against GCC and GNU binutils output | `internal/arch/m68k.go` |
| Instruction encodings for SuperH | SH-4 Software Manual (Renesas); checked against GCC and GNU binutils output | `internal/arch/sh.go` |
| Bytecode encodings: CIL, JVM, Dalvik, WebAssembly (LEB128 constants) | ECMA-335 — https://ecma-international.org/publications-and-standards/standards/ecma-335/ ; The Java Virtual Machine Specification — https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html ; Dalvik bytecode format — https://source.android.com/docs/core/runtime/dalvik-bytecode ; WebAssembly Core Specification — https://webassembly.github.io/spec/core/binary/instructions.html ; checked against the output of mcs, javac, d8 and clang | `internal/arch/bytecode.go` |
| Element-by-element array construction as the bytecode form of a stack string | The stack-string idea (frenchstack, FLOSS) carried over to array stores; javac's code for array initialisers is the reference case | `stack_dotnet`, `stack_jvm`, `stack_dalvik`, `stack_wasm` |
| Compiler-output fixtures | Built by `testdata/stackstrings/build.sh` with LLVM clang (Apache-2.0 with LLVM exceptions), GCC and GNU binutils (GPL; only their output is here), OpenJDK javac, Android's d8 (R8, Apache-2.0) and Mono mcs; the sources are ours | `testdata/stackstrings/` |
| YARA-X matching limits with alternations next to long jumps, and on match length | Our own measurements; method and script in `testdata/yarax/` | `internal/arch/safe.go` |
| Decoded strings as a category; the byte-wise schemes a decoding loop undoes (add then xor, rising and falling keys, chained xor, repeating key) | Mandiant FLARE FLOSS — https://github.com/mandiant/flare-floss (Apache-2.0); category only, no code. The schemes are the ordinary ones; the patterns are ours | set `decoded`; `xorinc`, `xordec`, `addinc`, `subinc`, `xorprev`, `xorchain`, `xorkey`, `neg`, `nibswap`, `bitrev` |
| More decoded schemes: XOR that skips zero and the key; two-byte XOR keys; keys that add up the bytes they decode or read; delta encoding and running sums; rising keys with a step | FLOSS for the category, as above. The null- and key-preserving XOR is from the data-encoding chapter of Sikorski and Honig, "Practical Malware Analysis", as summarised at https://pabdj.github.io/posts/malwarefunctionality_dataencoding/data-encoding ; a two-byte key in XtremeRAT keylogs — https://hiddenillusion.github.io/2014/03/12/bruteforcing-xor-with-yara ; a key that has each encrypted byte added to it in Poison Ivy (there with a four-byte key) — https://www.nccgroup.com/research/poison-ivy-string-decryption/ ; a key incremented by a constant in RedXor — https://intezer.com/blog/unraveling-malware-encryption-secrets ; delta encoding — https://en.wikipedia.org/wiki/Delta_encoding . The key that adds up plain bytes has no source of its own. Examples computed with a few lines of Python, apart from the Go code | `xorskip`, `xoralt`, `xorsum`, `seedadd`, `subprev`, `addchain`; `step` on `xorinc`, `xordec`, `addinc`, `subinc` |
| Add key and position, then XOR position | ESET, "Okrum and Ketrican: An overview of recent Ke3chang group activity", 2019, section 4.1.4 — https://www.welivesecurity.com/wp-content/uploads/2019/07/ESET_Okrum_and_Ketrican.pdf : the encoding of data sent by the BS2005 and Ketrican backdoors (not Okrum itself) | `addxorinc` |
| ROT13 of one case only | ESET, "Machete just got sharper", 2019 — https://www.welivesecurity.com/wp-content/uploads/2019/08/ESET_Machete.pdf : file names "encoded with ROT13 (only for lowercase letters)" | `case` on `rot13` and `caesar` |
| DEFLATE fixed Huffman codes and bit packing | RFC 1951, sections 3.1.1 and 3.2.6 — https://www.rfc-editor.org/rfc/rfc1951 ; examples from Python's `zlib`, and the test compresses with Go's `compress/flate` | `deflatefixed`; set `compress` |
| Length-prefixed layouts | Pascal strings — https://en.wikipedia.org/wiki/String_(computer_science)#Length-prefixed ; base-128 lengths — https://protobuf.dev/programming-guides/encoding/ ; BSTR — https://learn.microsoft.com/en-us/previous-versions/windows/desktop/automat/bstr ; the #US heap and compressed integers — ECMA-335, 6th edition, II.24.2.4 ; CONSTANT_Utf8 — The Java Virtual Machine Specification, 4.4.7 | `lenprefix`; set `layout` |
| Named base64 alphabets (filesafe, xml, y64, z64, digit64, rot13, atom128, megan35, zong22, hazz15, and the base58 Ripple alphabet) | GCHQ CyberChef — https://github.com/gchq/CyberChef (Apache-2.0, Crown Copyright); the alphabet strings only, from `src/core/lib/Base64.mjs` and `Base58.mjs` | `internal/transform/alphabets.go`, `base64(alphabet=…)`, `base64x(alphabet=…)`, `base58` |
| Other alphabets | RFC 4648 (base64url, base32, base32hex; `swapcase`, `digitmid`, `digitmidswap`, `reversed` and the six that put `+/` first (`symuld`, `symlud`, `symudl`, `symldu`, `symdul`, `symdlu`) are our own rearrangements of its standard base64 alphabet, taken from no source); crypt(3) — https://man.openbsd.org/crypt.3 ; bcrypt — Provos and Mazières, "A Future-Adaptable Password Scheme", USENIX 1999; BinHex 4.0 — RFC 1741; z-base-32 — Zooko O'Whielacronx, https://philzimmermann.com/docs/human-oriented-base-32-encoding.txt ; Crockford base32 — https://www.crockford.com/base32.html ; Flickr base58 — https://www.flickr.com/services/api/misc.urls.html | `alphabets.go`, `base32`, `base58` |
| Base85 variants | Z85 — ZeroMQ RFC 32, https://rfc.zeromq.org/spec/32/ ; RFC 1924 alphabet as used by git and Python's `b85encode` | `z85`, `base85` |
| Base45, basE91 | RFC 9285; basE91 by Joachim Henke — https://base91.sourceforge.net/ (BSD); reimplemented from the published description | `base45`, `base91` |
| uuencode, xxencode, quoted-printable, UTF-7 | POSIX uuencode — https://pubs.opengroup.org/onlinepubs/9699919799/utilities/uuencode.html ; RFC 2045 section 6.7; RFC 2152 | `uuencode`, `xxencode`, `qp`, `utf7` |
| EBCDIC code pages 037 and 500 | Tables taken from the `cp037` and `cp500` codecs of Python 3's standard library (PSF licence) | `ebcdic` |
| Classical ciphers (affine, Vigenère, rail fence, ROT5/ROT18, substitution, keyboard shift) | Public-domain methods; test vectors from the Wikipedia articles named in each transform's references; keyboard shift as described at https://www.dcode.fr/keyboard-shift-cipher | `affine`, `vigenere`, `railfence`, `rot5`, `rot18`, `subst`, `kbshift`; set `ciphers` |
| Known-answer vectors for the encodings | Python 3 standard library (`base64`, `binascii`, `quopri`, the `cp037`/`cp500` codecs), the RFCs' own examples (RFC 9285, RFC 2152, ZeroMQ RFC 32), and the basE91 reference outputs | `Examples` of each transform |
| `rand()` keys | `rand()` of the Microsoft C runtime as Microsoft documents it (an unseeded program runs as if `srand(1)` had been called) — https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/rand ; `rand()` and `random()` of glibc after Peter Selinger, "The GLIBC random number generator" — https://www.mathstat.dal.ca/~selinger/random/ ; both written here from the published definitions and checked against the published first values of the unseeded sequences (41, 18467, 6334, … and 1804289383, 846930886, 1681692777, …) | `internal/transform/rand.go`, `internal/pipeline/rand_test.go` |
| Default keys: the `common` key set, for `xorkey` | "YELLOW SUBMARINE" from the Cryptopals challenges — https://cryptopals.com/sets/1/challenges/7 ; "Sixteen byte key" from the PyCryptodome documentation — https://pycryptodome-master.readthedocs.io/en/latest/src/cipher/aes.html ; thirteen hexspeak constants (`DEADBEEF`, `CAFEBABE`, `BAADF00D`, `FEEDFACE`, `FACEFEED`, `DEADC0DE`, `8BADF00D`, `CAFED00D`, `DEADDEAD`, `DEFEC8ED`, `FEE1DEAD`, `1BADB002`, `ABADBABE`) from https://en.wikipedia.org/wiki/Hexspeak and `ABCD`, our own choice. No key is that of one malware family. The seq, ascii and rand sets are generated | `internal/transform/keys.go` |
| Base64 alphabets from malware reports (by name only; in no set) | `siesta`: FireEye, "A Detailed Examination of the Siesta Campaign", 2014 — https://web.archive.org/web/20150815092932/http://www.fireeye.com/blog/threat-research/2014/03/a-detailed-examination-of-the-siesta-campaign.html ; `seinup`: FireEye, "Trojan.APT.Seinup Hitting ASEAN", 2013 — https://web.archive.org/web/20150121191113/http://www.fireeye.com/blog/technical/malware-research/2013/06/trojan-apt-seinup-hitting-asean.html (alphabet and the example URL used as a test vector); `roadsweep`: Mandiant, 2022 — https://cloud.google.com/blog/topics/threat-intelligence/likely-iranian-threat-actor-conducts-politically-motivated-disruptive-activity-against ; `lowzero`: Recorded Future Insikt Group, CTA-CN-2022-0922 — https://www.recordedfuture.com/research/chinese-state-sponsored-group-ta413-adopts-new-capabilities-in-pursuit-of-tibetan-targets ; `darkgate`: Netskope — https://www.netskope.com/blog/new-darkgate-variant-uses-a-new-loading-approach (the same string in Trellix, Kroll and 0xToxin's write-ups); `darkgate46`: Trellix, "The Continued Evolution of the DarkGate Malware-as-a-Service" — https://www.trellix.com/blogs/research/the-continued-evolution-of-the-darkgate-malware-as-a-service/ ; `astarion`: Huntress — https://www.huntress.com/blog/clickfix-matanbuchus-astarionrat-analysis and the Lua script it publishes, https://gist.github.com/import-pandas-as-numpy/12a8ed112477296bb3a249d8b97dd8d9 (test vector); `bs2005`: ESET, "Okrum and Ketrican", 2019, section 4.1.4 ("all "+" characters are replaced with "*" characters") — https://web-assets.esetstatic.com/wls/2019/07/ESET_Okrum_and_Ketrican.pdf | `internal/transform/familydata.go` |
| API hashing as a technique; the list of algorithms | MITRE ATT&CK T1027.007, Dynamic API Resolution — https://attack.mitre.org/techniques/T1027/007/ ; OALabs HashDB — https://github.com/OALabs/hashdb (Apache-2.0). No code is taken from HashDB: each algorithm is written from its definition, and HashDB's recorded test value (`TEST_1`, the hash of `A…Za…z0…9`) is the known answer for `ror13` (`ror13_add.py`), `rol7xor` (`rol7_xor.py`), `djb2` (`mult21_add.py` for seed 0, `djb2_vohuk_ransomware_dec_2022.py`, `djb2_nokoyawa.py`), `sdbm` (`sdbm_65599_x64.py`, `add_65599.py`), `fnv1`, `fnv1a`, `fnv64`, `fnv64a` (`fnv1.py`, `fnv1a.py`, `fnv1_64.py`, `fnv1a_64.py`, `lumma_fnv1a.py`, `fnv1_xor67f.py`), `crc32` (`crc32.py`), `joaat` (`brc4_joaat.py`), `adler32` (`adler32_666.py`) and `murmur3` (`murmur3_4CDC03.py`, `murmur3_93FB64.py`, `paradise_murmurhash3.py`). FNV, CRC-32, CRC-32C and Adler-32 are also checked against the Go standard library; `djb2xor`, `crc32c`, `murmur3` and `poly31` against Python loops written from the definitions and the usual check values. Where HashDB's file is a variant (a seed, or the name in one case), the tool cites the algorithm's own definition for its default: djb2, http://www.cse.yorku.ca/~oz/hash.html ; Adler-32, RFC 1950 ; MurmurHash3, https://github.com/aappleby/smhasher | `internal/hash/`; `hash` |
| The `block_api` hash (`hash(blockapi,…)`) and its constants used as test vectors | Stephen Fewer's `hash.py` and the `block_*.asm` stubs of the Metasploit Framework — https://github.com/rapid7/metasploit-framework/blob/master/external/source/shellcode/windows/x86/src/hash.py (the algorithm and its published constants only, no code) | `BlockAPI` in `internal/hash/hash.go` |
| Instruction encodings of `imm_x86` (push, mov and cmp with an immediate) | Intel 64 and IA-32 instruction reference, as Felix Cloutier publishes it — https://www.felixcloutier.com/x86/push , https://www.felixcloutier.com/x86/mov , https://www.felixcloutier.com/x86/cmp | `imm_x86` in `internal/transform/hash.go` |
| Seeded API hashes (part of the `hash` set) | SUNBURST, FNV-1a 64 of the lower-case name XOR 6605813339339102567: FireEye, sunburst_countermeasures, `fnv1a_xor_hashes.txt`, all 237 of whose name and value pairs were reproduced before the entry went in (three are in the tests) — https://github.com/mandiant/sunburst_countermeasures/blob/main/fnv1a_xor_hashes.txt ; times 31 from seed 0x6C6C6A62 over each byte OR 0x20: eSentire TRU, "Amatera Stealer 4.0.2 Beta" (the routine and the value for VirtualAlloc) — https://www.esentire.com/blog/amatera-stealer-4-0-2-beta-whats-new-in-this-variant and Paul Newton, "From Win+X to EdgeUpdate" (seven constants with their API names, the test vectors) — https://newtonpaul.com/blog/werd19327-clickfix-edgeupdate-loader/ ; djb2 from seed 0x624 in lower case, from 5385, 3698, 4919 and 8952 in upper case, and from 0x170F: OALabs HashDB, `djb2_lowercase.py`, `djb2_seed5385_upper.py`, `DJB2_Upper_3698.py`, `djb2_uppercase.py`, `mul21_add_seed_8952.py` (PikaBot, February 2024) and `mult21_add_170f.py`, each with its `TEST_1` as the test vector. HashDB names a family only for 8952 | `seededHashes` in `internal/sets/sets.go` |
| The YARA-X limit of 16,777,215 atoms in one compilation, and the estimate of how many atoms a pattern costs | **Ported from YARA-X 1.25.0** — https://github.com/VirusTotal/yara-x (BSD-3-Clause; notice and licence below): the byte scores and best-window search of `lib/src/compiler/atoms/quality.rs`, the ordering of atom sets (`AtomsQuality`), the constants and mask trimming of `atoms/mod.rs`, the masked-literal path and chaining threshold of `lib/src/re/hir.rs`, and `concat_seq`, `optimize_seq` and the alternation handling of `lib/src/re/thompson/compiler.rs`, rewritten in Go. The literal sequences those functions work on are modelled after the `regex-syntax` crate — https://github.com/rust-lang/regex (MIT or Apache-2.0); behaviour only, no code. Checked by measurement: see `testdata/yarax/README.md` | `internal/ir/atoms.go`, `--max-atoms` |
| YARA-X limits on the alphabet of the base64 modifier (no escape sequences, `=` reserved) | Our own measurements; see `testdata/yarax/README.md` | `internal/pipeline/compat.go` |
| Hex and decimal text encodings as mutations | @greglesnewich (g-les), in the original Cerebro scripts | `archive/python/`; `hex`, `decimal` |
| Native modifiers and the rules for combining them | YARA-X documentation — https://virustotal.github.io/yara-x/docs/writing_rules/patterns/ | the `modifier` family, `internal/pipeline/compat.go` |
| Windows API / DLL lists | Microsoft Windows API index — https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list | `lists/` |
| `busybox_applets` list | The applet names BusyBox 1.36.1 prints with `busybox --list` (the official `busybox:1.36.1` image), less the 61 names under four characters — https://busybox.net/ (BusyBox is GPL-2.0; only the names of its commands are here) | `lists/busybox_applets.txt` |
| `linux_system_paths` list | The selection is ours; every path is one the Linux manual pages name. 126 occur verbatim in the pages of Debian 12 (`manpages` 6.03, util-linux, systemd, OpenSSH, cron, bash, watchdog); `/proc/self/exe`, `/proc/self/cmdline` and `/proc/self/environ` are proc(5)'s `/proc/pid/exe`, `/proc/pid/cmdline` and `/proc/pid/environ` under its `/proc/self` — https://www.kernel.org/doc/man-pages/ | `lists/linux_system_paths.txt` |
| `linux_shell_commands` list | The selection is ours: the fragments of command lines that download, unpack, run, hide and keep a program on a Linux device. Each is a command with options that its manual page in Debian 12 or the help of BusyBox 1.35 documents (wget, curl, tftp, chmod, iptables, crontab, nc, telnetd and the rest), or a shell builtin and variable of bash(1) (`cd`, `unset HISTFILE`, `history -c`, `ulimit -n`); the arguments are directories of hier(7), octal modes, signal 9 of signal(7) and URL schemes | `lists/linux_shell_commands.txt` |
| Pipeline language, transform ids, naming, de-duplication, noise scoring and the JSON report shape | The TypeScript version of Cerebro ("Cerebro 2"), ported; its output is the parity reference in `testdata/parity/` | `internal/pipeline`, `internal/gen`, `internal/render`; `archive/typescript/` |
| Script-language forms (`String.fromCharCode`, VBA `Chr()`, PowerShell `[char]`, carets, backticks, split strings) and the URL, HTML-entity and escape encodings | Ordinary obfuscation forms, carried over from the TypeScript version and `cerebro.html`; no single source | the `script` and `encoding` families |
| `chr()` concatenation | PHP manual, `chr` — https://www.php.net/manual/en/function.chr.php; perlfunc, `chr` — https://perldoc.perl.org/functions/chr; Python built-in functions, `chr` — https://docs.python.org/3/library/functions.html#chr | `chr` |
| Empty quotes inside a shell word | POSIX.1-2017, Shell Command Language, 2.2 Quoting and 2.6.7 Quote Removal — https://pubs.opengroup.org/onlinepubs/9699919799/utilities/V3_chap02.html | `shquote` |
| Percent-encoding of everything but the unreserved characters, and `encodeURIComponent` | RFC 3986, 2.3 — https://www.rfc-editor.org/rfc/rfc3986#section-2.3; ECMA-262, encodeURIComponent — https://tc39.es/ecma262/#sec-encodeuricomponent-uricomponent | `url(mode=reserved)`, `url(mode=component)` |

## YARA-X licence

`internal/ir/atoms.go` is a Go port of parts of YARA-X (see the table above). YARA-X is
distributed under this licence:

```
Copyright (c) 2024. The YARA-X Authors. All Rights Reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software without
   specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS” AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (
INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Archived versions

`archive/` holds the earlier implementations, unmaintained: the original Python scripts
(Stairwell, 2022, MIT), the TypeScript version and the standalone `cerebro.html`. The
archived web UI used the `@virustotal/yara-x` WASM build (BSD-3-Clause), Preact (MIT) and
Vite (MIT); none of them is part of the Go tool.
