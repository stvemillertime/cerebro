#!/bin/sh
# Rebuilds the fixtures for optimised code: "VirtualAlloc" built on the stack one character
# at a time, into a plain buffer and into a volatile one (which keeps the byte stores at
# every level), compiled at -O1, -O2 and -Os, and as an initialiser at -Os and -Oz. These are the cases of the code review of
# 2026-12-07 (S1, S2): loads scheduled out of order on AArch64, and at -Os on x64 a buffer
# addressed through another register with a repeated character kept in a register.
#
# Unlike ../build.sh this uses the clang on PATH, whatever its version: the scheduling
# differs between versions, and VERSION records the one the committed objects came from.
# Run it only when the sources or the target list change.
#
# The GCC fixtures for MIPS ("/bin/busybox", whose first two words have the same upper
# half big-endian) need the Debian cross compilers, so they are built where those are on
# PATH:
#
#   docker run --rm --platform linux/amd64 -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
#       'apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc-mips-linux-gnu gcc-mipsel-linux-gnu >/dev/null && ./build.sh'
#
# A compiler that is not there leaves its fixtures as they are.
#
# The GCC objects (arm-gcc, ppc-gcc) are the volatile buffer only: GCC at -O2 and -Os loads
# the characters into registers ahead of the stores and keeps one that is used again, which
# the one-byte parts form is for. They are built when the cross compilers are on PATH, and
# by sh build.sh --docker in a Debian container that has them; VERSION.gcc records theirs.
set -eu
cd "$(dirname "$0")"
GCC_TARGETS='arm-gcc:arm-linux-gnueabi:-marm -march=armv5te
ppc-gcc:powerpc-linux-gnu:'
gcc_objects() {
    : > VERSION.gcc
    echo "$GCC_TARGETS" | while IFS=: read -r name triple flags; do
        if ! command -v "$triple-gcc" >/dev/null 2>&1; then
            echo "skipped $name (no $triple-gcc; try sh build.sh --docker)"
            continue
        fi
        "$triple-gcc" --version | head -1 >> VERSION.gcc
        mkdir -p "$name"
        for O in O1 O2 Os; do
            # shellcheck disable=SC2086
            "$triple-gcc" $flags -$O -ffreestanding -fno-stack-protector -fno-pic -c src/volatile.c -o "$name/volatile.$O.o"
            "$triple-objdump" -d "$name/volatile.$O.o" | sed -e "s|$PWD/||" > "$name/volatile.$O.dis"
        done
    done
}
if [ "${1:-}" = "--docker" ]; then
    exec docker run --rm -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc-arm-linux-gnueabi gcc-powerpc-linux-gnu >/dev/null && sh build.sh --gcc'
fi
if [ "${1:-}" = "--gcc" ]; then
    gcc_objects
    exit 0
fi
CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-objdump}
if command -v "$CLANG" >/dev/null 2>&1; then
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
    # The initialiser at the two levels for size, on x64 and x86.
    for target in x64:x86_64-linux-gnu x86:i386-linux-gnu; do
        name=${target%%:*}
        mkdir -p "$name"
        for O in Os Oz; do
            "$CLANG" --target="${target#*:}" -$O -c src/init.c -o "$name/init.$O.o"
            "$OBJDUMP" -d "$name/init.$O.o" > "$name/init.$O.dis"
        done
    done
else
    echo "skipped arm64, x64 and x86 (no $CLANG)"
fi
for name in mips mipsel; do
    gcc=$name-linux-gnu-gcc
    if ! command -v "$gcc" >/dev/null 2>&1; then
        echo "skipped $name-gcc (no $gcc)"
        continue
    fi
    mkdir -p "$name-gcc"
    "$gcc" --version | head -1 > "$name-gcc/VERSION"
    for O in O1 O2 Os; do
        "$gcc" -$O -ffreestanding -fno-stack-protector -c src/shared.c -o "$name-gcc/shared.$O.o"
        "$name-linux-gnu-objdump" -d "$name-gcc/shared.$O.o" > "$name-gcc/shared.$O.dis"
    done
done
