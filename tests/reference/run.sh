#!/bin/sh
# lightseal — the tool against the reference
#
# tools/reference/lightseal_ref.py is lightseal's formats written a
# second time, in Python, from docs/format.md and the algorithms'
# specifications. This script has each of the two read what the other
# wrote:
#
#   - the known answers in tests/vectors/format_vectors.h are the ones
#     the reference writes today;
#   - from one secret key file, both derive the same public key and the
#     same fingerprint;
#   - what the tool seals, the reference opens, and what the reference
#     seals, the tool opens: to one key, to two keys and a shared key
#     (opened by the second), and with a shared key alone, for messages
#     of no bytes, of a few, of exactly one chunk and of more;
#   - a message with one bit changed, and a message for another key, are
#     refused by both;
#   - so are a public key whose X448 part is a point of small order, to
#     read and to seal to, and a message with such a point in its stanza.
#
# Usage, from any directory: [PYTHON=python3] sh tests/reference/run.sh [PROGRAM]
#
#   PROGRAM  the tool, default build/lightseal (./configure && ninja)
#   PYTHON   the Python to run the reference with, 3.8 or newer
#
# The keys are made new by the tool each time, from the kernel's random
# bytes, so no two runs compare the same bytes. It takes a minute or two:
# the reference needs a second for each use of FrodoKEM, which is why
# this is not part of ninja test, and ninja test needs no Python. It
# exits 0 when everything agreed, 1 when something did not, and 2 when
# it could not run.

set -u

# CDPATH= keeps cd from looking up the path in the caller's CDPATH.
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
program=${1:-$root/build/lightseal}
case "$program" in
    /*) ;;
    *) program=$(pwd)/$program ;;
esac
python=${PYTHON:-python3}
reference="$root/tools/reference/lightseal_ref.py"

if [ ! -x "$program" ]; then
    echo "reference: $program is not there: ./configure && ninja"
    exit 2
fi
if ! command -v "$python" >/dev/null 2>&1; then
    echo "reference: $python is not installed"
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work" || exit 2

failed=0
cases=0

ok() {
    cases=$((cases + 1))
}

fail() {
    cases=$((cases + 1))
    failed=$((failed + 1))
    echo "FAIL: $*"
}

ref() {
    "$python" -I "$reference" "$@"
}

# same NAME A B: the files A and B hold the same bytes.
same() {
    if cmp -s "$2" "$3"; then
        ok
    else
        fail "$1"
    fi
}

# The known answers that the suites check are the reference's.
if ref vectors > vectors.h 2> vectors.err && cmp -s vectors.h "$root/tests/vectors/format_vectors.h"; then
    ok
else
    fail "tests/vectors/format_vectors.h is not what the reference writes"
    cat vectors.err
fi

# Keys.
for name in a b c; do
    "$program" keygen -o $name.key 2> /dev/null || { echo "reference: $program keygen failed"; exit 2; }
done
"$program" shared -o s.key 2> /dev/null || { echo "reference: $program shared failed"; exit 2; }

for name in a b; do
    grep -v '^#' $name.key.pub | tr -d ' \t\r\n' | sed 's/^lightseal-public-key-v1://' > $name.tool.hex
    ref public $name.key | tr -d '\n' > $name.ref.hex
    same "the public key of $name.key" $name.tool.hex $name.ref.hex
    "$program" fingerprint $name.key.pub > $name.tool.print
    ref fingerprint $name.key.pub > $name.ref.print
    same "the fingerprint of $name.key.pub" $name.tool.print $name.ref.print
    ref fingerprint $name.key > $name.ref.print2
    same "the fingerprint from the secret key $name.key" $name.tool.print $name.ref.print2
done

# Messages: NAME, its length, how it is sealed, how it is opened.
: > m0
printf 'hello' > m5
head -c 65536 /dev/urandom > m65536
head -c 70000 /dev/urandom > m70000

both() {
    name=$1 message=$2 seal_keys=$3 open_keys=$4
    rm -f $name.tool $name.ref $name.tool.out $name.ref.out
    # The tool seals, the reference opens.
    if "$program" seal $seal_keys -o $name.tool $message 2> $name.err && ref open $open_keys $name.tool $name.ref.out 2>> $name.err; then
        same "$name: the reference opened what the tool sealed, to other bytes" $message $name.ref.out
    else
        fail "$name: the reference does not open what the tool sealed: $(cat $name.err)"
    fi
    # The reference seals, the tool opens.
    if ref seal $seal_keys $message $name.ref 2> $name.err && "$program" open $open_keys -o $name.tool.out $name.ref 2>> $name.err; then
        same "$name: the tool opened what the reference sealed, to other bytes" $message $name.tool.out
    else
        fail "$name: the tool does not open what the reference sealed: $(cat $name.err)"
    fi
}

both one-key m5 "-r a.key.pub" "-i a.key"
both one-key-two-chunks m70000 "-r a.key.pub" "-i a.key"
both two-keys-and-shared m65536 "-r a.key.pub -r b.key.pub -k s.key" "-i b.key -k s.key"
both shared-empty m0 "-k s.key" "-k s.key"
both shared-two-chunks m70000 "-k s.key" "-k s.key"

# What must not open, for either.
refused() {
    name=$1
    shift
    rm -f refused.out
    if "$@" > /dev/null 2>&1; then
        fail "$name: opened"
    elif [ -e refused.out ]; then
        fail "$name: refused, and left a file"
    else
        ok
    fi
}

# flip FILE OFFSET OUT: FILE with one bit of the byte at OFFSET changed.
flip() {
    byte=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d ' ')
    {
        head -c "$2" "$1"
        printf "\\$(printf '%03o' $((byte ^ 1)))"
        tail -c +$(($2 + 2)) "$1"
    } > "$3"
}

flip one-key.tool 23000 changed
refused "the reference, a changed stanza" ref open -i a.key changed refused.out
refused "the tool, a changed stanza" "$program" open -i a.key -o refused.out changed
flip shared-two-chunks.ref 66000 changed
refused "the reference, a changed second chunk" ref open -k s.key changed refused.out
refused "the tool, a changed second chunk" "$program" open -k s.key -o refused.out changed
refused "the reference, another key" ref open -i c.key one-key.tool refused.out
refused "the tool, another key" "$program" open -i c.key -o refused.out one-key.ref
refused "the reference, no shared key" ref open -i b.key two-keys-and-shared.tool refused.out
refused "the tool, no shared key" "$program" open -i b.key -o refused.out two-keys-and-shared.ref

# A point of small order (docs/format.md, Keys). In a public key, where it
# is the last 56 bytes: the point 1. In a stanza, where it is 56 bytes at
# 64 + 8 + 23264: the point 0.
{ printf 'lightseal-public-key-v1:'; head -c 46176 a.tool.hex; printf '01%0110d\n' 0; } > small.pub
refused "the reference, the fingerprint of a key with a point of small order" ref fingerprint small.pub
refused "the tool, the fingerprint of a key with a point of small order" "$program" fingerprint small.pub
refused "the reference, sealing to a key with a point of small order" ref seal -r small.pub m5 refused.out
refused "the tool, sealing to a key with a point of small order" "$program" seal -r small.pub -o refused.out m5
{ head -c 23336 one-key.tool; head -c 56 /dev/zero; tail -c +23393 one-key.tool; } > changed
refused "the reference, a stanza with a point of small order" ref open -i a.key changed refused.out
refused "the tool, a stanza with a point of small order" "$program" open -i a.key -o refused.out changed

echo "$cases cases, $failed failed"
[ "$failed" -eq 0 ]
