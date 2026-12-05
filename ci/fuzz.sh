#!/bin/sh
# lightseal — fuzzing campaigns
#
# ninja test, in hosted mode, gives each fuzz target of tests/fuzz/ a fixed
# number of inputs from a fixed seed: enough to show that the target
# builds and runs clean. This script is the other use of the same
# targets: it lets libFuzzer search, for as long as it is given, and keeps
# what it found, so that the next run starts from there.
#
# Usage, from any directory: sh ci/fuzz.sh [SECONDS [TARGET...]]
#
#   SECONDS  how long each target runs (default 300)
#   TARGET   fuzz_open, fuzz_stream, fuzz_roundtrip, fuzz_stanza;
#            default: every target of tests/fuzz/
#
# It configures the tree for hosted mode with clang (AddressSanitizer,
# UndefinedBehaviorSanitizer and libFuzzer) and builds it. Each target's
# corpus is in build/fuzz-corpus/TARGET/, which stays until build/ is
# removed; CI keeps it in a cache. An input that fails is written to
# build/fuzz-crashes/, and the target's log, build/fuzz/TARGET.campaign.log,
# says what failed and how to run that input again.
#
# It exits 0 when no target failed, 1 when one did, and 2 when it could
# not build.

set -u

# CDPATH= keeps cd from looking up "ci/.." in the caller's CDPATH.
CDPATH= cd -- "$(dirname -- "$0")/.."

seconds=${1:-300}
[ $# -gt 0 ] && shift

if ! CC=${CC:-clang} ./configure hosted > /dev/null || ! ninja > build-fuzz.log 2>&1; then
    echo "fuzz: the hosted build failed"
    [ -f build-fuzz.log ] && tail -n 30 build-fuzz.log
    rm -f build-fuzz.log
    exit 2
fi
rm -f build-fuzz.log

if [ $# -eq 0 ]; then
    for source in tests/fuzz/fuzz_*.c; do
        set -- "$@" "$(basename "$source" .c)"
    done
fi

failed=0
mkdir -p build/fuzz-crashes
for target in "$@"; do
    if [ ! -x "build/fuzz/$target" ]; then
        echo "FAIL  $target: build/fuzz/$target is not there (the fuzz targets need clang's libFuzzer)"
        failed=1
        continue
    fi
    mkdir -p "build/fuzz-corpus/$target"
    log="build/fuzz/$target.campaign.log"
    if "build/fuzz/$target" -max_total_time="$seconds" -max_len=70000 -print_final_stats=1 \
        -artifact_prefix=build/fuzz-crashes/"$target"- "build/fuzz-corpus/$target" > "$log" 2>&1; then
        runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log")
        echo "ok    $target: ${runs:-?} inputs in $seconds s, $(ls "build/fuzz-corpus/$target" | wc -l | tr -d ' ') kept"
    else
        echo "FAIL  $target:"
        grep -m 3 -E 'does not hold|ERROR: |runtime error: |Test unit written' "$log" | sed 's/^/      /'
        echo "      the log is $log"
        failed=1
    fi
done
exit $failed
