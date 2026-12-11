#!/bin/sh
# Rebuilds the Go fixtures: src/chars.go, and for amd64 and arm64 src/long.go, compiled for
# the architectures where the Go compiler's code differs from a C compiler's, with
# optimisation (opt) and without (O0).
# Each object is the compiler's own object file, which holds the machine code as it will
# be linked; the .s beside it is the compiler's assembly listing of the same code.
#
# This uses the go on PATH, whatever its version: VERSION records the one the committed
# objects came from. Run it only when the source or the target list changes.
set -eu
cd "$(dirname "$0")"
go version | cut -d' ' -f3 > VERSION
for arch in mips64 mips64le arm64 amd64; do
    mkdir -p "$arch"
    sources="chars"
    case $arch in arm64 | amd64) sources="chars long" ;; esac # where the compiler merges byte stores
    for src in $sources; do
        for opt in opt O0; do
            flags=""
            [ "$opt" = O0 ] && flags="-N -l"
            # shellcheck disable=SC2086
            GOOS=linux GOARCH=$arch go tool compile -p $src -trimpath "$PWD=>" $flags -o "$arch/$src.$opt.o" -S src/$src.go > "$arch/$src.$opt.s" 2>&1
        done
    done
done
