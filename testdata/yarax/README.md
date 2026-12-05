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

Rerun `python3 jumps.py` when YARA-X is upgraded. If every line reads n/n the workaround
can be removed.
