#!/usr/bin/env python3
"""Shows a matching gap in YARA-X 1.25: a hex pattern that has both an alternation and a
jump longer than ten bytes does not match every byte string it describes.

For each pattern below this writes random byte strings that the pattern describes (each
wildcard, jump and alternation filled in at random), scans them with the YARA-X
command-line tool (yr) and prints how many matched. Every one should.

    python3 jumps.py [samples per pattern, default 600]

Cerebro's stack-string emitter keeps its patterns out of the failing shape; see
internal/arch/safe.go. Rerun this when YARA-X is upgraded: if every line reads n/n, the
limit in safe.go can go.
"""
import os, random, re, shutil, subprocess, sys, tempfile


def parse(text):
    toks = re.findall(r"\[\d+(?:-\d+)?\]|\(|\)|\||[0-9a-f?]{2}", text)
    pos = 0

    def seq():
        nonlocal pos
        out = []
        while pos < len(toks) and toks[pos] not in (")", "|"):
            t = toks[pos]
            pos += 1
            if t == "(":
                opts = [seq()]
                while toks[pos] == "|":
                    pos += 1
                    opts.append(seq())
                pos += 1
                out.append(("alt", opts))
            elif t[0] == "[":
                a = t[1:-1].split("-")
                out.append(("jump", int(a[0]), int(a[-1])))
            else:
                out.append(("byte", t))
        return out

    return seq()


def instance(tokens, r):
    out = bytearray()
    for t in tokens:
        if t[0] == "byte":
            hi, lo = t[1]
            out.append((r.randrange(16) if hi == "?" else int(hi, 16)) << 4 | (r.randrange(16) if lo == "?" else int(lo, 16)))
        elif t[0] == "jump":
            out += r.randbytes(r.randint(t[1], t[2]))
        else:
            out += instance(r.choice(t[1]), r)
    return bytes(out)


def matched(pattern, n, r):
    d = tempfile.mkdtemp()
    try:
        os.mkdir(os.path.join(d, "s"))
        for i in range(n):
            with open(os.path.join(d, "s", "%04d.bin" % i), "wb") as f:
                f.write(r.randbytes(8) + instance(parse(pattern), r) + r.randbytes(8))
        rule = os.path.join(d, "r.yar")
        with open(rule, "w") as f:
            f.write("rule r { strings: $a = { %s } condition: $a }" % pattern)
        out = subprocess.run(["yr", "scan", rule, os.path.join(d, "s")], capture_output=True, text=True).stdout
        return sum(".bin" in line for line in out.splitlines())
    finally:
        shutil.rmtree(d)


A, B = "40 08 80 52", "41 09 80 52"
PATTERNS = [
    ("mask, jumps of 30: no alternation", f"{A} [0-8] 3? [0-30] 3? [0-30] {B}"),
    ("alternation, jumps of 10", f"{A} [0-8] 3? [0-10] (38 | 39) [0-10] {B}"),
    ("alternation, jumps of 11", f"{A} [0-8] 3? [0-11] (38 | 39) [0-11] {B}"),
    ("alternation, jumps of 30", f"{A} [0-8] 3? [0-30] (38 | 39) [0-30] {B}"),
    ("alternation far from the jumps of 30", f"(38 | 39) {A} [0-8] 3? [0-30] 3? [0-8] {B}"),
    ("alternation, jumps [20-30] as written", f"{A} [0-8] 3? [20-30] (38 | 39) [20-30] {B}"),
    ("the same as 20 wildcards and [0-10]", f"{A} [0-8] 3? {'?? ' * 20}[0-10] (38 | 39) {'?? ' * 20}[0-10] {B}"),
    ("a jump of 8 inside an alternative, jumps of 10 around", f"{A} [0-8] 3? [0-10] ({B} [0-8] 3? | 3?) [0-10] {A}"),
]

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    r = random.Random(1)
    print(subprocess.run(["yr", "--version"], capture_output=True, text=True).stdout.strip())
    for name, pattern in PATTERNS:
        print("%4d/%d  %s" % (matched(pattern, n, r), n, name))
