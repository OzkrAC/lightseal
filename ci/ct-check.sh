#!/bin/sh
# lightseal — the constant-time checks, every lane
#
# The library promises that no branch and no memory address depends on a
# secret (docs/design.md, P4). Three tools check it, each seeing what the
# others cannot (docs/testing.md, Constant time):
#
#   msan      clang's MemorySanitizer on tests/ct_check.c, at -O1, -Os, -O2
#             and -O3: branches and addresses, in clang's code as it is
#             before machine code is made of it. Some seconds a level.
#   valgrind  valgrind's memcheck on the same program built as the release
#             build compiles, with gcc and with clang at -O2, -Os and -O3:
#             branches and addresses, in the machine code. Some minutes.
#   trace     ci/ct-trace.sh on the release build itself: the blocks of
#             machine code executed, compared across secrets. Branches
#             only, but of the very program that is shipped. About
#             half an hour.
#
# Usage, from any directory: sh ci/ct-check.sh [LANE...]
# With no LANE it runs all three. A lane whose tool is not installed
# fails, and says what is missing: a check that was skipped has checked
# nothing. It configures the tree for each build, and for release again
# at the end.
#
#   CT_COMPILERS  the compilers whose machine code the valgrind lane
#                 checks, default "gcc clang"; one that is not installed
#                 is passed over, with a line that says so
#   CC            the compiler of the release build that the trace lane
#                 checks, as ./configure takes it
#   VALGRIND, QEMU, DIGITS  as ./configure and ci/ct-trace.sh take them
#
# It exits 0 when every lane it ran passed, and 1 otherwise.

set -u

# CDPATH= keeps cd from looking up "ci/.." in the caller's CDPATH.
CDPATH= cd -- "$(dirname -- "$0")/.."

[ $# -gt 0 ] || set -- msan valgrind trace

failed=""
trap './configure release > /dev/null 2>&1 || true' EXIT
trap 'exit 1' HUP INT TERM

# build NAME CC CFLAGS MODE: configure that mode with that compiler and
# those flags after configure's own, and run its tests.
build() {
    if CC=$2 CFLAGS=$3 ./configure "$4" > build-ct.log 2>&1 && ninja test >> build-ct.log 2>&1; then
        echo "ok    $1"
    else
        echo "FAIL  $1"
        sed 's/^/      /' build-ct.log | tail -n 40
        failed="$failed $1;"
    fi
    rm -f build-ct.log
}

for lane in "$@"; do
    case "$lane" in
        msan)
            if ! command -v clang >/dev/null 2>&1; then
                echo "FAIL  msan: clang is not installed"
                failed="$failed msan;"
                continue
            fi
            for level in -O1 -Os -O2 -O3; do
                build "msan: clang $level" clang "$level" ctcheck
            done
            ;;
        valgrind)
            if ! command -v "${VALGRIND:-valgrind}" >/dev/null 2>&1; then
                echo "FAIL  valgrind: ${VALGRIND:-valgrind} is not installed"
                failed="$failed valgrind;"
                continue
            fi
            for compiler in ${CT_COMPILERS:-gcc clang}; do
                if ! command -v "$compiler" >/dev/null 2>&1; then
                    echo "      valgrind: no $compiler here, so its code is not checked"
                    continue
                fi
                for level in -O2 -Os -O3; do
                    build "valgrind: $compiler $level" "$compiler" "$level" ctgrind
                done
            done
            ;;
        trace)
            if ./configure release > build-ct.log 2>&1 && ninja >> build-ct.log 2>&1 && sh ci/ct-trace.sh; then
                echo "ok    trace: the release build"
            else
                echo "FAIL  trace: the release build"
                failed="$failed trace;"
            fi
            rm -f build-ct.log
            ;;
        *)
            echo "Usage: sh ci/ct-check.sh [msan] [valgrind] [trace]"
            exit 1
            ;;
    esac
done

if [ -n "$failed" ]; then
    echo "RESULT: FAIL ($failed)"
    exit 1
fi
echo "RESULT: PASS"
