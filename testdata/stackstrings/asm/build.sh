#!/bin/sh
# Rebuilds the fixtures for the two stack-string forms no compiler writes: a chain of
# pushes, and a call over a string that sits in the code (code review of 2026-12-07,
# Tier 4: "push and callover have no compiler evidence"). The sources in src/ are written
# by hand, as such shellcode is, and assembled here by clang's assembler or GNU as, neither
# of which knows anything of Cerebro's instruction tables. internal/cli
# TestStackSetFindsHandWrittenForms scans the objects with the pipelines --set stack ships.
#
#   ./build.sh            use the tools on PATH (targets they cannot assemble are skipped)
#   ./build.sh --docker   run inside a Debian container that has every tool
#
# Twin architectures (byte orders, word sizes) assemble one source directory each.
# VERSION records the assemblers. Run it only when the sources or the target list change.
set -eu
cd "$(dirname "$0")"

if [ "${1:-}" = "--docker" ]; then
    # amd64 so that the package set is the same on every host (Debian ships the m68k and
    # SuperH cross tools for amd64 hosts only).
    exec docker run --rm --platform linux/amd64 -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends clang llvm \
            binutils-m68k-linux-gnu binutils-sh4-linux-gnu >/dev/null && OBJDUMP=llvm-objdump ./build.sh'
fi

CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-objdump}
have() { command -v "$1" >/dev/null 2>&1; }

# name | source directory | assembler (clang, or a GNU cross as) | assembler flags
TARGETS='
x86|x86|clang|--target=i686-linux-gnu
x64|x64|clang|--target=x86_64-linux-gnu
arm64|arm64|clang|--target=aarch64-linux-gnu
arm64be|arm64be|clang|--target=aarch64_be-linux-gnu
arm|arm|clang|--target=armv7-linux-gnueabihf
armeb|armeb|clang|--target=armebv7-linux-gnueabihf
mips|mips|clang|--target=mips-linux-gnu
mipsel|mips|clang|--target=mipsel-linux-gnu
mips64|mips|clang|--target=mips64-linux-gnuabi64
mips64el|mips|clang|--target=mips64el-linux-gnuabi64
ppc|ppc|clang|--target=powerpc-linux-gnu
ppcle|ppc|clang|--target=powerpcle-linux-gnu
ppc64|ppc|clang|--target=powerpc64-linux-gnu
ppc64le|ppc|clang|--target=powerpc64le-linux-gnu
riscv32|riscv|clang|--target=riscv32-linux-gnu -march=rv32gc
riscv64|riscv|clang|--target=riscv64-linux-gnu -march=rv64gc
sparc|sparc|clang|--target=sparc-linux-gnu -fintegrated-as
sparc64|sparc|clang|--target=sparcv9-linux-gnu -fintegrated-as
m68k|m68k|m68k-linux-gnu-as|
sh4|sh|sh4-linux-gnu-as|-little
sh4eb|sh|sh4-linux-gnu-as|-big
'

{
    have "$CLANG" && "$CLANG" --version | head -1
    for as in m68k-linux-gnu-as sh4-linux-gnu-as; do have "$as" && "$as" --version | head -1; done
} >VERSION

echo "$TARGETS" | while IFS='|' read -r name dir as flags; do
    [ -n "$name" ] || continue
    if [ "$as" = clang ]; then
        as=$CLANG objdump=$OBJDUMP
    else
        objdump=${as%as}objdump
    fi
    if ! have "$as"; then
        echo "skipped $name (no $as; try ./build.sh --docker)"
        continue
    fi
    mkdir -p "obj/$name"
    for src in "src/$dir"/*.s; do
        out="obj/$name/$(basename "$src" .s)"
        # Into a new file first: a tool that cannot assemble the target leaves the fixture
        # already committed as it is.
        case "$as" in
        "$CLANG") set -- -c ;;
        *) set -- ;;
        esac
        # shellcheck disable=SC2086
        if ! "$as" $flags "$@" "$src" -o "$out.o.new" 2>/dev/null; then
            echo "skipped $name ($as cannot assemble it; try ./build.sh --docker)"
            rm -f "$out.o.new"
            break
        fi
        mv "$out.o.new" "$out.o"
        # -r shows a branch the assembler left to the linker. Shellcode is not linked, so such
        # a branch must already hold its offset (ARM's bl to a distance does; a jal to a label
        # does not, and is written as zero).
        case "$name" in
        armeb) "$objdump" -s -j .text "$out.o" ;; # the disassembler reads big-endian ARM code as little-endian
        *) "$objdump" -dr "$out.o" ;;
        esac | sed -e "s|$PWD/||" >"$out.dis"
    done
done
echo "done: $(find obj -name '*.o' | wc -l | tr -d ' ') objects"
