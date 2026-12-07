#!/bin/sh
# Rebuilds the fixtures for the two stack-string forms no compiler writes: a chain of
# pushes, and a call over a string that sits in the code (code review of 2026-12-07,
# Tier 4: "push and callover have no compiler evidence"). The sources in src/ are written
# by hand, as such shellcode is, and assembled here by clang's assembler, which knows
# nothing of Cerebro's instruction tables. internal/cli TestStackSetFindsHandWrittenForms
# scans the objects with the pipelines --set stack ships.
#
# Only the architectures the clang on PATH assembles are here (VERSION records it). The
# other architectures that have these forms (m68k for push; mips, ppc, riscv, sparc, sh and
# m68k for callover) have no fixture yet.
# Run it only when the sources or the target list change.
set -eu
cd "$(dirname "$0")"
CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-objdump}
"$CLANG" --version | head -1 > VERSION
for target in x86:i686-linux-gnu x64:x86_64-linux-gnu arm64:aarch64-linux-gnu arm64be:aarch64_be-linux-gnu \
    arm:armv7-linux-gnueabihf armeb:armebv7-linux-gnueabihf; do
    name=${target%%:*}
    mkdir -p "obj/$name"
    for src in "src/$name"/*.s; do
        out="obj/$name/$(basename "$src" .s)"
        "$CLANG" --target="${target#*:}" -c "$src" -o "$out.o"
        case "$name" in
        armeb) "$OBJDUMP" -s -j .text "$out.o" > "$out.dis" ;; # the disassembler reads big-endian ARM code as little-endian
        *) "$OBJDUMP" -d "$out.o" > "$out.dis" ;;
        esac
    done
done
