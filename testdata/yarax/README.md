# YARA-X behaviour Cerebro works around

## An alternation and a jump longer than ten bytes

YARA-X 1.25.0 does not find every match of a hex pattern that contains both an alternation
(`(38 | 39)`) and a jump whose upper bound is above 10 (`[0-11]`). With only one of the
two it does. The alternation does not have to be next to the jump.

`jumps.py` shows it. For each pattern it writes random byte strings the pattern describes,
scans them with the YARA-X command-line tool (`yr`), and counts the matches:

```
yara-x-cli 1.25.0
 600/600  mask, jumps of 30: no alternation
 600/600  alternation, jumps of 10
 550/600  alternation, jumps of 11
 552/600  alternation, jumps of 30
 580/600  alternation far from the jumps of 30
 556/600  alternation, jumps [20-30] as written
 600/600  the same as 20 wildcards and [0-10]
 600/600  a jump of 8 inside an alternative, jumps of 10 around
```

A miss needs bytes inside the jump that look like the token after it, so short or loose
tokens (a single masked byte, a RISC store with few fixed bits) are hit most.

What Cerebro does (`internal/arch/safe.go`), for stack-string patterns, which are the only
ones with jumps:

- a long jump with a range of ten bytes or less is written as wildcards and a short jump;
- next to a wider one, an alternation that comes down to single bytes is written as a
  nibble mask (`(9c | 9d)` becomes `9?`);
- if alternative encodings of different shapes remain, the `gap` is refused with an error.

## A match longer than 4096 bytes

With ranged jumps in a pattern, YARA-X 1.25.0 does not report a match longer than about
4096 bytes: 84 repetitions of `1f xx [0-20] 9? [2-27]` filled to the longest (4173 bytes)
go unmatched, 82 (4073 bytes) match. Only a long string with wide gaps gets there. Cerebro
skips an input whose shortest code would be longer than that, and does not plant a
self-test sample longer than that.

## The alphabet of the base64 modifier

YARA-X 1.25.0 takes no escape sequences in the alphabet of `base64("…")` and `base64wide("…")`
("escape sequences are not allowed in this string"), so an alphabet cannot contain `"` or
`\`. It also refuses `=` ("reserved byte: 0x3d"). That rules out the uuencode and BinHex
alphabets and the shuffled ones that use `=` as a digit (Atom128, Megan35, Zong22, Hazz15).
For those Cerebro refuses the modifier and points at the step `base64x(alphabet=…)`, which
writes the three alignments out as three text patterns.

## Sixteen million atoms in one compilation

YARA-X searches for short literal pieces of each pattern, called atoms, with one
Aho-Corasick automaton, and one compilation (every rule file given to `yr` together) holds
at most 16,777,215 of them; one more and it stops with `error[E049]: too many atoms`. The
limit is the automaton's, so dividing a rule into several rules in the same file does not
help: the same patterns in 27 rules fail exactly as they do in one.

A pattern is not one atom. YARA-X ranks the pieces it could search for by the quality of
their worst atom, and four exact bytes always outrank three, so a four-byte piece with
masked bytes or alternatives is expanded into every value it can take, up to 16,384 atoms
for one pattern, in preference to a shorter exact piece. A text pattern with `xor` is one
atom for each key. For the tight strings of `kernel32.dll`:

| Rules | Patterns | Atoms measured | Cerebro's estimate |
|---|---|---|---|
| `--set tight --arch sparc` | 1,014 | 16.38 to 16.52 million | 16,433,152 |
| `--set tight --arch ppcle` | 1,014 | 389,376 (exact) | 389,376 |
| `--set tight --arch ppc` | 1,014 | 131,000 to 262,000 | 137,424 |
| `--set tight --arch riscv32` | 1,014 | 262,000 to 393,000 | 275,808 |
| `--set tight --arch arm` | 1,014 | 131,000 to 262,000 | 267,696 |
| `--set tight --arch x64` | 1,014 | under 131,000 | 9,126 |
| `--set stack` (all architectures) | 255 | under 131,000 | 239,222 |
| `--set decoded` | 1,666 | 393,000 to 524,000 | 426,241 |

SPARC stood out because a SPARC store had a wildcard byte or nibble in every four-byte
window (`6a ?? (2b | 2f) (a? | b?)` is 256 × 2 × 32 atoms), so nearly every pattern cost
the full 16,384, and one architecture's tight strings filled a compilation. The choice
`(2b | 2f)` is the cause: YARA-X folds a choice between two bytes into one masked byte only
when one of them is 0x80 or more, so `(9c | 9d)` costs nothing and a choice between two
ASCII bytes costs the expansion. Cerebro no longer writes that row's patterns: a pattern
over 4,096 atoms is built again with such nibbles as wildcards (`2?`) and the cheaper one
is kept (`arch.Emit`). Its estimate for `--set tight --arch sparc` is now about 130,000
atoms, and `--set all` for one input, estimated at 3.1 million, compiles as one file.

Atoms also buy speed, and the two have to be weighed. Scanning 3 GB of mixed files with the
stack and tight rules of one architecture for `kernel32.dll` took:

| Rule | Before | After | What changed |
|---|---|---|---|
| `sh4` | 8.9 s, under 66,000 atoms | 0.7 s, 197,000 to 262,000 atoms | two forms, neither with jumps over filler: `internal/arch/sh.go` |
| `sh4eb` | 7.5 s, under 66,000 atoms | 0.4 s, under 66,000 atoms | the same |
| `thumbeb` | 19.5 s, about 25,000 atoms | 2.5 s, 262,000 to 328,000 atoms | load and store as one choice between whole runs: `Arch.Runs` |
| `thumb` | 2.1 s | 2.1 s | nothing: the runs gain it nothing |
| `arm`, `m68k`, `mips` | 0.5 s, 0.3 s, 2.3 s | | for comparison |

What was slow is a pattern whose fixed bytes are cut into pieces of one or two by jumps, or
by a choice after every instruction: `6b e? [0-2] (?? 80 | ?0 2?) [0-4]` per character on
SuperH, `(2? 6b | f0 4f 0? 6b) (f8 0? ?? ?? | f8 8? ?? ?? | 7? ??)` on big-endian Thumb.
YARA-X then has nothing longer to search a file for. A choice between whole runs of
instructions gives it more, at a price in atoms that has to be measured each time. Three
shapes tried for SuperH and not kept, with the tight strings of one input:

| Shape, per character | Scan | Atoms, measured |
|---|---|---|
| a choice between six runs, copies of the base register included | 1.4 s | 6.6 million |
| the same with the unoptimised runs in a pattern of their own, registers free | 1.0 s | 4.4 million |
| the load form with a seventh run for a new base register past displacement 15 | 1.5 s | 2.3 million |

Any of them would have divided `--set all` for one input into several files. What is kept
are the load form (optimised code: three runs at most per character, none with a jump) and
the rebase form (unoptimised: the exact bytes of `mov r14, r1` before every character, short
jumps after it, no choice until the last store).

For three shapes tried on the way, Cerebro's estimate was far from what YARA-X took: 511
atoms for a rule whose characters were each a choice between five runs (6.5 million
measured); 2.1 million for the unoptimised runs behind an exact `e3 61` (under 66,000);
and 4,097 a pattern where the first character is a choice between `e0 60 80 ??` and
`e? 60 2? ?0` (one). None of those shapes is written, so the estimate was left as it is.

YARA-X does not report the number. It is measured from the limit: a text pattern with the
`xor` modifier is exactly 256 atoms (65,535 of them compile, 65,536 do not), so the largest
number of such patterns that still compiles next to a set of rules says how many atoms the
rules took.

What Cerebro does: `internal/ir/atoms.go` estimates the atoms of each pattern with a port of
the engine's own selection (credited in `CREDITS.md`), and `gen` divides the output into
files of at most `--max-atoms` estimated atoms (default 4,000,000, a quarter of the limit).
Each file is compiled on its own. The estimate is a model: an earlier version of it was 32
times too low for half the little-endian PowerPC patterns, because the engine rewrites
alternations before it chooses atoms (it moves tokens that begin every alternative in front,
and turns single-byte alternatives into one class). It does not model YARA-X's fast regexp
compiler. So when YARA-X is installed `gen` does not rely on it: a file YARA-X refuses is
divided again at half the limit until every file compiles.

Single patterns measured exactly (one `xor` range pattern makes up the remainder) are the
cases of `TestAtomsMeasuredOnYaraX` in `internal/ir/atoms_test.go`.

Rerun the measurement when YARA-X is upgraded; it takes several minutes:

```sh
CEREBRO_ATOMS_TEST=1 go test ./internal/cli -run TestAtomsAgainstYaraX -v
```

Rerun `python3 jumps.py` when YARA-X is upgraded. If every line reads n/n the workaround
can be removed.
