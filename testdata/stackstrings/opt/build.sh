#!/bin/sh
# Rebuilds the fixtures for optimised code: "VirtualAlloc" built on the stack one character
# at a time, into a plain buffer and into a volatile one (which keeps the byte stores at
# every level), compiled at -O1, -O2 and -Os. These are the cases of the code review of
# 2026-12-07 (S1, S2): loads scheduled out of order on AArch64, and at -Os on x64 a buffer
# addressed through another register with a repeated character kept in a register.
#
# Unlike ../build.sh this uses the clang on PATH, whatever its version: the scheduling
# differs between versions, and VERSION records the one the committed objects came from.
# Run it only when the sources or the target list change.
set -eu
cd "$(dirname "$0")"
CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-objdump}
"$CLANG" --version | head -1 > VERSION
for target in arm64:aarch64-linux-gnu x64:x86_64-linux-gnu; do
    name=${target%%:*}
    mkdir -p "$name"
    for src in plain volatile; do
        for O in O1 O2 Os; do
            "$CLANG" --target="${target#*:}" -$O -c "src/$src.c" -o "$name/$src.$O.o"
            "$OBJDUMP" -d "$name/$src.$O.o" > "$name/$src.$O.dis"
        done
    done
done
