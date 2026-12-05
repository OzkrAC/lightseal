#!/bin/sh
# lightseal — the constant-time check of the machine code
#
# Runs build/ct_trace (tests/ct_trace.c) under QEMU's user-mode emulator,
# which can log every block of machine code a program executes, in order.
# Each operation is run once for each of several digits, which choose its
# secrets and nothing else, and the logs are compared: they must be the
# same. A branch on a secret makes them differ, also one that the
# compiler put where the source has none. This is the code of the build it
# is given, as it is shipped: no instrumentation, no other compiler.
#
# What it does not see: a memory address made from a secret, when the
# instructions executed are the same (tests/ct_check.c looks for those),
# and a secret that would need other digits to show.
#
# The operation "leak" branches on its digit, on purpose. Its logs must
# differ: if they do not, the emulator logs nothing that this check can
# use, and the script fails.
#
# Usage, from any directory: sh ci/ct-trace.sh [PROGRAM [OPERATION...]]
#
#   PROGRAM    the program, default build/ct_trace. Build it first, in the
#              mode to check: ./configure release && ninja
#   OPERATION  default: every operation of tests/ct_trace.c but leak
#
#   QEMU    the emulator, default qemu-ARCH for the machine's ARCH. For a
#           cross build: QEMU=qemu-aarch64 sh ci/ct-trace.sh
#   DIGITS  the digits to compare, default "0 1 2 3"
#
# A log has a line for each block executed, some tens of millions for an
# operation with FrodoKEM in it; it is hashed as it is written and never
# kept. The whole run takes about half an hour, nearly all of it in the
# three operations that use FrodoKEM; the other three take seconds.
#
# It exits 0 when every operation gave one log for all digits, 1 when one
# did not, and 2 when it could not run.

set -eu

# CDPATH= keeps cd from looking up "ci/.." in the caller's CDPATH.
CDPATH= cd -- "$(dirname -- "$0")/.."

program=${1:-build/ct_trace}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- aead x448 mlkem frodo kem seal
qemu=${QEMU:-qemu-$(uname -m)}
digits=${DIGITS:-0 1 2 3}

if [ ! -x "$program" ]; then
    echo "ct-trace: $program is not there: ./configure release && ninja"
    exit 2
fi
if ! command -v "$qemu" >/dev/null 2>&1; then
    echo "ct-trace: $qemu is not installed: set QEMU to a user-mode emulator for $program"
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# The log of one run, as the address of each block executed, hashed. A
# line of the log is "Trace 0: HOST [FLAGS/ADDRESS/...] name": the host's
# address changes from run to run, the program's does not. The number of
# blocks goes to $work/blocks and the program's exit status to
# $work/status.
trace() {
    {
        status=0
        env -i "$qemu" -d exec,nochain -D /dev/stdout "$program" "$1" "$2" || status=$?
        echo "$status" > "$work/status"
    } | awk -F/ -v blocks="$work/blocks" '/^Trace/ { print $2; n++ } END { print n + 0 > blocks }' |
        sha256sum | cut -d ' ' -f 1
}

# The check of the check.
leak_even=$(trace leak 0)
leak_blocks=$(cat "$work/blocks")
leak_odd=$(trace leak 1)
if [ "$(cat "$work/status")" != 0 ] || [ "$leak_blocks" -eq 0 ]; then
    echo "ct-trace: $qemu $program leak gave no log (status $(cat "$work/status"), $leak_blocks blocks)"
    exit 2
fi
if [ "$leak_even" = "$leak_odd" ]; then
    echo "FAIL: leak: a branch on the digit gave one log for two digits; this check sees nothing"
    exit 1
fi
if [ "$leak_even" != "$(trace leak 2)" ]; then
    echo "FAIL: leak: two runs that take the same way gave two logs; the emulator's log is not repeatable"
    exit 1
fi
echo "ok    leak: the logs of an even and an odd digit differ, and those of two even digits do not"

failed=0
for operation in "$@"; do
    first=
    for digit in $digits; do
        hash=$(trace "$operation" "$digit")
        status=$(cat "$work/status")
        if [ "$status" != 0 ]; then
            echo "FAIL: $operation $digit: exit status $status"
            failed=1
            continue 2
        fi
        if [ -z "$first" ]; then
            first=$hash
            blocks=$(cat "$work/blocks")
        elif [ "$hash" != "$first" ]; then
            echo "FAIL: $operation: digit $digit does not execute what the first digit did ($(cat "$work/blocks") blocks against $blocks)"
            failed=1
            continue 2
        fi
    done
    echo "ok    $operation: one log for the digits $digits ($blocks blocks)"
done

if [ "$failed" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
