#!/bin/sh
# Rebuilds the compiler-output fixtures: small sources with stack strings, compiled for each
# architecture (C at -O0 and -O2) and bytecode platform. The outputs and their disassembly
# listings are committed; the Go tests assert that generated rules match them.
#
#   ./build.sh            use the tools on PATH (targets whose tools are missing are skipped)
#   ./build.sh --docker   run inside Debian containers that have every tool
#   ./build.sh --dotnet   only the .NET fixture
#   ONLY="mips-gcc mipsel-gcc" ./build.sh   only the named targets, and no bytecode
#
# CLANG, OBJDUMP and MC override the LLVM tools; D8_JAR names an R8 jar for the Dalvik
# fixture (otherwise a pinned release is downloaded and its checksum verified).
# Run this only when the sources or target list change.
set -eu
cd "$(dirname "$0")"

if [ "${1:-}" = "--docker" ]; then
    # amd64 so that the package set is the same on every host (Debian ships the m68k and
    # SuperH cross compilers for amd64 hosts only). The C# compiler does not survive
    # emulation, so it runs in a second container of the host's own architecture.
    docker run --rm --platform linux/amd64 -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends clang llvm gcc gcc-m68k-linux-gnu gcc-sh4-linux-gnu \
            gcc-mips-linux-gnu gcc-mipsel-linux-gnu gcc-mips64-linux-gnuabi64 gcc-mips64el-linux-gnuabi64 \
            default-jdk-headless dexdump xxd curl ca-certificates >/dev/null && ./build.sh'
    exec docker run --rm -v "$PWD":/work -w /work debian:bookworm-slim sh -c \
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends mono-mcs mono-utils >/dev/null && ./build.sh --dotnet'
fi

CLANG=${CLANG:-clang}
OBJDUMP=${OBJDUMP:-llvm-objdump}
MC=${MC:-llvm-mc}

# name | compiler (clang, or a GCC cross compiler) | compiler flags | sample disassembler:
# llvm-mc arguments for clang targets, objdump arguments for GCC targets; none where the
# name-gcc fixtures only add a second compiler to an architecture that has a listing
TARGETS='
x86|clang|--target=i686-linux-gnu|-triple=i686
x64|clang|--target=x86_64-linux-gnu|-triple=x86_64
arm64|clang|--target=aarch64-linux-gnu|-triple=aarch64
arm64be|clang|--target=aarch64_be-linux-gnu|-triple=aarch64_be
arm|clang|--target=armv7-linux-gnueabihf -marm|-triple=armv7
armeb|clang|--target=armebv7-linux-gnueabihf -marm|-triple=armebv7
thumb|clang|--target=armv7-linux-gnueabihf -mthumb|-triple=thumbv7
thumbeb|clang|--target=armebv7-linux-gnueabihf -mthumb|-triple=thumbebv7
mips|clang|--target=mips-linux-gnu|-triple=mips
mipsel|clang|--target=mipsel-linux-gnu|-triple=mipsel
mips64|clang|--target=mips64-linux-gnuabi64|-triple=mips64
mips64el|clang|--target=mips64el-linux-gnuabi64|-triple=mips64el
ppc|clang|--target=powerpc-linux-gnu|-triple=powerpc
ppcle|clang|--target=powerpcle-linux-gnu|-triple=powerpcle
ppc64|clang|--target=powerpc64-linux-gnu|-triple=powerpc64
ppc64le|clang|--target=powerpc64le-linux-gnu|-triple=powerpc64le
riscv32|clang|--target=riscv32-linux-gnu -march=rv32gc -mabi=ilp32d|-triple=riscv32 -mattr=+c
riscv64|clang|--target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d|-triple=riscv64 -mattr=+c
sparc|clang|--target=sparc-linux-gnu -fintegrated-as|-triple=sparc
sparc64|clang|--target=sparcv9-linux-gnu -fintegrated-as|-triple=sparcv9
m68k|m68k-linux-gnu-gcc||-m m68k
sh4|sh4-linux-gnu-gcc|-ml|-m sh4 -EL
sh4eb|sh4-linux-gnu-gcc|-mb|-m sh4 -EB
wasm|clang|--target=wasm32-unknown-unknown|
x86-gcc|x86_64-linux-gnu-gcc|-m32 -fcf-protection=none|
x64-gcc|x86_64-linux-gnu-gcc|-fcf-protection=none|
mips-gcc|mips-linux-gnu-gcc||
mipsel-gcc|mipsel-linux-gnu-gcc||
mips64-gcc|mips64-linux-gnuabi64-gcc||
mips64el-gcc|mips64el-linux-gnuabi64-gcc||
'

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "${1:-}" = "--dotnet" ] && TARGETS=
[ "${1:-}" = "--java" ] && TARGETS=

echo "$TARGETS" | while IFS='|' read -r name cc flags dis; do
    [ -n "$name" ] || continue
    case " ${ONLY:-$name} " in *" $name "*) ;; *) continue ;; esac
    if [ "$cc" = clang ]; then
        cc=$CLANG objdump=$OBJDUMP
    else
        objdump=${cc%gcc}objdump
    fi
    if ! have "$cc"; then
        echo "skipped $name (no $cc; try ./build.sh --docker)"
        continue
    fi
    for opt in O0 O2; do
        for src in src/*.c; do
            base=$(basename "$src" .c)
            out="obj/$name/$base.$opt"
            mkdir -p "obj/$name"
            # shellcheck disable=SC2086
            if ! "$cc" $flags -"$opt" -ffreestanding -fno-stack-protector -fno-pic \
                -c "$src" -o "$out.o" 2>/dev/null; then
                echo "skipped $name ($cc cannot build it; try ./build.sh --docker)"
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
                    "$objdump" -s -j .text "$out.o" | sed -e "s|$PWD/||"
                } >"$out.dis"
                ;;
            *) "$objdump" -d "$out.o" | sed -e "s|$PWD/||" >"$out.dis" ;;
            esac
        done
    done
    # samples/<name>.hex holds the bytes Cerebro's own instruction tables assemble (written
    # by UPDATE_SAMPLES=1 go test ./internal/arch/). Disassembling them shows that the
    # tables describe real instructions. The first line ties the listing to its input.
    # (No listing for WebAssembly: llvm-mc does not decode its constants from loose bytes.)
    [ -f "samples/$name.hex" ] && [ -n "$dis" ] || continue
    if [ "$cc" = "$CLANG" ]; then
        have "$MC" || continue
        # shellcheck disable=SC2086
        { echo "# sha256 $(sha <"samples/$name.hex")"; "$MC" --disassemble $dis <"samples/$name.hex" 2>&1; } >"samples/$name.dis"
    elif have xxd; then
        # GNU objdump reads raw bytes, not a hex listing: one run of code per sample.
        bin=$(mktemp)
        {
            echo "# sha256 $(sha <"samples/$name.hex")"
            while read -r line; do
                case "$line" in
                "#"*) echo "$line" ;;
                *)
                    echo "$line" | sed -e 's/0x//g' | xxd -r -p >"$bin"
                    # shellcheck disable=SC2086
                    "$objdump" -D -b binary $dis "$bin" 2>&1 | sed -e '1,/^0\{8\} /d'
                    ;;
                esac
            done <"samples/$name.hex"
        } >"samples/$name.dis"
        rm -f "$bin"
    fi
done

# Bytecode platforms. The Java source serves the JVM and, through d8, Dalvik.
if [ -n "${ONLY:-}" ]; then
    echo "done: only $ONLY"
    exit 0
elif [ "${1:-}" = "--dotnet" ]; then
    :
elif have javac; then
    mkdir -p obj/jvm
    javac -g:none -d obj/jvm src/bytecode/Chars.java
    javap -c -p obj/jvm/Chars.class | sed -e "s|$PWD/||" >obj/jvm/Chars.dis
    R8=8.5.35
    R8_SHA=4733945987ee0a840fafc34080b135259e01678412e07212b23f706334290294
    jar=${D8_JAR:-}
    if [ -z "$jar" ] && have curl; then
        jar=$(mktemp)
        curl -fsSL -o "$jar" "https://dl.google.com/dl/android/maven2/com/android/tools/r8/$R8/r8-$R8.jar"
        [ "$(sha <"$jar")" = "$R8_SHA" ] || { echo "r8-$R8.jar: checksum mismatch" >&2; exit 1; }
    fi
    if [ -n "$jar" ] && have dexdump; then
        mkdir -p obj/dalvik
        # --debug keeps the element stores as written; a release build may fold them into a table
        java -cp "$jar" com.android.tools.r8.D8 --debug --min-api 26 --output obj/dalvik obj/jvm/Chars.class 2>/dev/null
        dexdump -d obj/dalvik/classes.dex | sed -e "s|$PWD/||" >obj/dalvik/classes.dis
    else
        echo "skipped dalvik (needs an R8 jar and dexdump; try ./build.sh --docker)"
    fi
else
    echo "skipped jvm and dalvik (no javac; try ./build.sh --docker)"
fi
if have mcs && have monodis; then
    mkdir -p obj/dotnet
    mcs -nologo -optimize- -out:obj/dotnet/Chars.exe src/bytecode/Chars.cs
    monodis obj/dotnet/Chars.exe >obj/dotnet/Chars.dis
elif [ "${1:-}" = "--dotnet" ]; then
    echo "skipped dotnet (no mcs; try ./build.sh --docker)"
fi
echo "done: $(find obj -type f ! -name '*.dis' | wc -l | tr -d ' ') objects"
