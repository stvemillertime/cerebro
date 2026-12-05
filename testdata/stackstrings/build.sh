#!/bin/sh
# Rebuilds the compiler-output fixtures: small C files with stack strings, compiled for each
# architecture at -O0 and -O2. The object files and their disassembly listings are committed;
# the Go tests assert that generated rules match them.
#
#   ./build.sh            use the clang and llvm-objdump on PATH (targets it lacks are skipped)
#   ./build.sh --docker   run inside a Debian container whose clang has every target
#
# CLANG and OBJDUMP override the tools. Run this only when the sources or target list change.
set -eu
cd "$(dirname "$0")"

if [ "${1:-}" = "--docker" ]; then
    exec docker run --rm -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends clang llvm >/dev/null && CLANG=clang OBJDUMP=llvm-objdump ./build.sh'
fi

CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-llvm-objdump}

MC=${MC:-llvm-mc}

# name | clang target | extra flags | llvm-mc triple
TARGETS='
x86|i686-linux-gnu||i686
x64|x86_64-linux-gnu||x86_64
arm64|aarch64-linux-gnu||aarch64
arm64be|aarch64_be-linux-gnu||aarch64_be
arm|armv7-linux-gnueabihf|-marm|armv7
armeb|armebv7-linux-gnueabihf|-marm|armebv7
thumb|armv7-linux-gnueabihf|-mthumb|thumbv7
thumbeb|armebv7-linux-gnueabihf|-mthumb|thumbebv7
mips|mips-linux-gnu||mips
mipsel|mipsel-linux-gnu||mipsel
mips64|mips64-linux-gnuabi64||mips64
mips64el|mips64el-linux-gnuabi64||mips64el
'

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }

echo "$TARGETS" | while IFS='|' read -r name target flags triple; do
    [ -n "$name" ] || continue
    for opt in O0 O2; do
        for src in src/*.c; do
            base=$(basename "$src" .c)
            out="obj/$name/$base.$opt"
            mkdir -p "obj/$name"
            # shellcheck disable=SC2086
            if ! "$CLANG" --target="$target" $flags -"$opt" -ffreestanding -fno-stack-protector -fno-pic \
                -c "$src" -o "$out.o" 2>/dev/null; then
                echo "skipped $name ($CLANG has no $target target; try ./build.sh --docker)"
                rm -f "$out.o"
                break 2
            fi
            case "$name" in
            armeb | thumbeb)
                # llvm-objdump decodes big-endian ARM code as little-endian and prints wrong
                # mnemonics, so these listings are the raw bytes only. The instructions are
                # those of the arm/ and thumb/ listings with each code unit byte-swapped.
                {
                    echo "# Raw .text bytes. See ../${name%eb}/$base.$opt.dis for the instructions: this is the same code with"
                    echo "# every code unit stored most significant byte first."
                    "$OBJDUMP" -s -j .text "$out.o" | sed -e "s|$PWD/||"
                } >"$out.dis"
                ;;
            *) "$OBJDUMP" -d "$out.o" | sed -e "s|$PWD/||" >"$out.dis" ;;
            esac
        done
    done
    # samples/<name>.hex holds the bytes Cerebro's own instruction tables assemble (written
    # by UPDATE_SAMPLES=1 go test ./internal/arch/). Disassembling them shows that the
    # tables describe real instructions. The first line ties the listing to its input.
    if [ -f "samples/$name.hex" ] && command -v "$MC" >/dev/null 2>&1; then
        { echo "# sha256 $(sha <"samples/$name.hex")"; "$MC" --disassemble -triple="$triple" <"samples/$name.hex" 2>&1; } >"samples/$name.dis"
    fi
done
echo "done: $(find obj -name '*.o' | wc -l | tr -d ' ') objects"
