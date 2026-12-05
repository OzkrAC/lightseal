#!/bin/sh
# lightseal — no division instruction in the library
#
# The time a processor takes to divide depends on the numbers divided, so
# a division of a secret tells its size to whoever times it: this is how
# ML-KEM implementations leaked their keys in 2023 ("KyberSlash"), through
# a division by q that the source had and that some compilers, at some
# optimization levels, did not turn into a multiplication. No tool that
# follows secrets reports it, since a division is neither a branch nor an
# address.
#
# The library's sources divide nothing but lengths by powers of two, and
# divide by q with a multiplication and a shift (src/mlkem.c, divide_q).
# This script checks what the compiler made of them: it disassembles the
# objects it is given and fails if any holds an instruction that divides,
# whole numbers or floating point, on x86_64 or aarch64.
#
# ninja test runs it on the library's objects in every freestanding mode.
#
# Usage: sh ci/no-division.sh OBJDUMP OBJECT...
# It exits 0 when there is none, 1 with the places when there is one, and
# 2 when it could not disassemble.

set -eu

if [ $# -lt 2 ]; then
    echo "Usage: sh ci/no-division.sh OBJDUMP OBJECT..."
    exit 2
fi
objdump=$1
shift

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

for object in "$@"; do
    if ! "$objdump" -d --no-show-raw-insn "$object" > "$work/listing" 2> "$work/errors"; then
        echo "no-division: $objdump could not disassemble $object:"
        cat "$work/errors"
        exit 2
    fi
    if ! grep -q '>:$' "$work/listing"; then
        echo "no-division: $objdump found no function in $object"
        exit 2
    fi
    # x86_64: div, idiv, and the floating-point divss, divsd, divps, divpd,
    # vdiv..., fdiv...; aarch64: udiv, sdiv, fdiv.
    awk -v object="$object" '
        /^[0-9a-f]+ <.*>:$/ { name = $2 }
        /^[ \t]+[0-9a-f]+:[ \t]+(v?div|idiv|fdiv|fidiv|udiv|sdiv)[a-z0-9]*([ \t]|$)/ {
            sub(/^[ \t]+/, "")
            print object ": " name " " $0
        }' "$work/listing" >> "$work/found"
done

if [ -s "$work/found" ]; then
    echo "FAIL: the library divides (docs/design.md, P4):"
    cat "$work/found"
    exit 1
fi
echo "ok: no division instruction in $# objects"
