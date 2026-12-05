#!/bin/sh
# lightseal — the tool's cases
#
# Runs the lightseal tool as its users do, on files and pipes in a
# directory of its own, and checks what it writes, what it says and how it
# exits: keys and their files, messages of every length around the size of
# a chunk sealed and opened each way the tool has, and everything it must
# refuse, with nothing left behind when it does.
#
# The suites of tests/ check the library call by call. This checks what
# only the tool does: the command line, the key files, the reading ahead
# that finds the last chunk, the limits it sets, and its exit status.
#
# Usage: [RUNNER=COMMAND] sh tests/cli/run.sh PROGRAM
#
#   PROGRAM  the tool, as ninja builds it: build/lightseal
#   RUNNER   a command that runs it, such as qemu-aarch64 for a cross
#            build. ninja test passes configure's RUNNER.
#
# It prints a line for each case that fails and a count at the end, and
# exits 0 when none failed, 1 otherwise.

set -u

if [ $# -ne 1 ]; then
    echo "Usage: [RUNNER=COMMAND] sh tests/cli/run.sh PROGRAM"
    exit 2
fi
case "$1" in
    /*) program=$1 ;;
    *)  program=$(pwd)/$1 ;;
esac
if [ ! -x "$program" ]; then
    echo "$program is not there: ninja builds it"
    exit 2
fi
runner=${RUNNER:-}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work" || exit 2
umask 022

cases=0
failures=0

fail() {
    failures=$((failures + 1))
    echo "FAIL: $*"
}

# run STATUS ARGUMENTS...: the tool must exit with STATUS. Its standard
# output is then in the file out and its messages in the file err. Its
# standard input is the file that $stdin names, or nothing.
stdin=/dev/null
run() {
    want=$1
    shift
    cases=$((cases + 1))
    $runner "$program" "$@" < "$stdin" > out 2> err
    got=$?
    stdin=/dev/null
    if [ "$got" -ne "$want" ]; then
        fail "lightseal $*: exit status $got, not $want"
        sed 's/^/      /' err
        return 1
    fi
    return 0
}

# check WHAT COMMAND...: the command must succeed.
check() {
    what=$1
    shift
    cases=$((cases + 1))
    "$@" || fail "$what"
}

# says TEXT: the messages of the last run hold TEXT.
says() {
    cases=$((cases + 1))
    grep -q -- "$1" err || { fail "the message does not say \"$1\":"; sed 's/^/      /' err; }
}

quiet() { [ ! -s out ]; }
absent() { [ ! -e "$1" ]; }
mode() { [ "$(ls -l "$1" | cut -c 1-10)" = "$2" ]; }
size() { [ "$(wc -c < "$1" | tr -d ' ')" -eq "$2" ]; }
differ() { ! cmp -s "$1" "$2"; }
# The file $2 is a start of the file $1, and not all of it.
proper_start() {
    n=$(wc -c < "$2" | tr -d ' ')
    [ "$n" -lt "$(wc -c < "$1" | tr -d ' ')" ] && head -c "$n" "$1" | cmp -s - "$2"
}

# bytes COUNT FILE: COUNT bytes that are the same in every run.
bytes() {
    awk -v n="$1" 'BEGIN { x = 12345; for (i = 0; i < n; i++) { x = (x * 1103515245 + 12345) % 2147483648; printf "%c", 33 + int(x / 65536) % 90 } }' > "$2"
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

# The bytes of a sealed message: a header for $2 recipients and $1 bytes
# in chunks of 65536, each with 16 more.
sealed_size() {
    chunks=$((($1 + 65535) / 65536))
    [ "$chunks" -eq 0 ] && chunks=1
    echo $((64 + $2 * 23376 + 32 + $1 + 16 * chunks))
}

# --- The command line ---

run 0 version && check "version prints the version" grep -q '^lightseal [0-9]' out
run 0 help && check "help names the commands" grep -q 'lightseal seal' out
run 0 --help
run 2 && says 'no command' && check "an error prints nothing to standard output" quiet
run 2 frob && says 'no command frob'
run 2 keygen -x && says 'no option -x'
run 2 keygen -o && says 'needs a file name'
run 2 keygen name && says 'takes no file name'
run 2 keygen -r some.pub && says 'no option -r'
run 2 seal -k a -k b && says 'given twice'
run 2 seal one two -k a && says 'takes one input'
run 2 seal message && says 'seal needs'
run 2 open message && says 'open needs'
run 2 seal -k - && says 'standard input'
run 2 open -i - -k some.key && says 'standard input'
run 2 seal -r - -k some.key message && says 'not from standard input'

# --- Keys ---

run 0 keygen -o alice.key && says 'fingerprint: '
check "keygen writes the secret key" grep -q '^lightseal-secret-key-v1:[0-9a-f]\{64\}$' alice.key
check "keygen writes the public key" grep -q '^lightseal-public-key-v1:$' alice.key.pub
check "a secret key is its owner's alone" mode alice.key -rw-------
check "a public key is for everyone" mode alice.key.pub -rw-r--r--
check "a public key file has 724 lines of hex" [ "$(grep -c '^[0-9a-f]\{16,64\}$' alice.key.pub)" -eq 724 ]
sed -n 's/^lightseal: fingerprint: //p' err > alice.fingerprint
check "the fingerprint is 16 groups of 4 digits" grep -q '^\([0-9a-f]\{4\} \)\{15\}[0-9a-f]\{4\}$' alice.fingerprint

cp alice.key alice.copy
run 1 keygen -o alice.key && says 'cannot make alice.key: '
check "keygen leaves the key that was there" cmp -s alice.key alice.copy
check "and its public key" grep -q "^# $(cat alice.fingerprint)\$" alice.key.pub
: > bob.key.pub
run 1 keygen -o bob.key && says 'bob.key.pub'
check "keygen leaves no half of a pair" absent bob.key
rm bob.key.pub
run 1 keygen -o no-such-directory/key
check "keygen says nothing on standard output with -o" quiet

run 0 keygen && cp out carol.key
check "keygen without -o prints the secret key" grep -q '^lightseal-secret-key-v1:[0-9a-f]\{64\}$' carol.key
check "two keys differ" differ alice.key carol.key
run 0 keygen -o bob.key

run 0 public -i alice.key && check "public gives the public key that keygen wrote" cmp -s out alice.key.pub
stdin=alice.key
run 0 public && check "public reads the secret key from standard input" cmp -s out alice.key.pub
run 0 public -i carol.key -o carol.pub && check "public -o writes nothing to standard output" quiet
check "the public key that public -o wrote is for everyone" mode carol.pub -rw-r--r--
run 1 public -i carol.key -o carol.pub && says 'cannot make carol.pub: '
run 1 public -i alice.key.pub && says 'holds a public key where a secret key is needed'
run 1 public -i no-such-file && says 'cannot read no-such-file'

run 0 fingerprint alice.key.pub && check "the fingerprint of the public key is keygen's" cmp -s out alice.fingerprint
run 0 fingerprint alice.key && check "the fingerprint of the secret key is its public key's" cmp -s out alice.fingerprint
stdin=alice.key.pub
run 0 fingerprint && check "fingerprint reads standard input" cmp -s out alice.fingerprint
check "the key files carry the fingerprint" [ "$(grep -c "^# $(cat alice.fingerprint)\$" alice.key alice.key.pub | tr '\n' ' ')" = "alice.key:1 alice.key.pub:1 " ]
run 0 fingerprint carol.pub && check "another key has another fingerprint" differ out alice.fingerprint

run 0 shared -o team.key
check "shared writes a shared key" grep -q '^lightseal-shared-key-v1:[0-9a-f]\{64\}$' team.key
check "a shared key is its owner's alone" mode team.key -rw-------
run 0 shared && cp out other.key
check "two shared keys differ" differ team.key other.key

# The same key in other layouts: one line, upper case, CR LF, more lines
# before it.
grep -v '^[#l]' alice.key.pub > alice.hex
{ printf 'lightseal-public-key-v1:'; tr -d '\n' < alice.hex; printf '\n'; } > one-line.pub
{ printf 'lightseal-public-key-v1:\n'; tr 'abcdef' 'ABCDEF' < alice.hex; } > upper.pub
awk '{ printf "%s\r\n", $0 }' alice.key.pub > crlf.pub
{ printf '\n# a note\n\n   \n# another\n'; cat alice.key.pub; printf '\n\n'; } > notes.pub
{ printf 'lightseal-public-key-v1:\n'; sed 's/\(....\)/\1 /g' alice.hex; } > spaced.pub
for layout in one-line upper crlf notes spaced; do
    run 0 fingerprint $layout.pub && check "the key reads the same from $layout.pub" cmp -s out alice.fingerprint
done

# What is not a key file.
bytes 500 message
{ printf 'lightseal-public-key-v1:\n'; sed '1s/^./g/' alice.hex; } > not-hex.pub
{ printf 'lightseal-public-key-v1:\n'; sed '$d' alice.hex; } > short.pub
{ cat alice.key.pub; printf '00\n'; } > long.pub
{ printf 'lightseal-public-key-v1:\n'; sed '1s/^..../ffff/' alice.hex; } > no-key.pub
# The key with the point 1 where its X448 part was, the last 56 bytes: a
# point of small order, which gives every sender the same value.
{ printf 'lightseal-public-key-v1:'; tr -d '\n' < alice.hex | head -c 46176; printf '01%0110d\n' 0; } > small-order.pub
printf '# only a note\n' > only-notes.pub
: > empty.pub
sed 's/^lightseal-public-key-v1:/lightseal-public-key-v2:/' alice.key.pub > version.pub
awk 'BEGIN { for (i = 0; i < 3000; i++) print "# 0123456789012345678901234567890123456789012345678901234567890123456789" }' > huge.pub
cat alice.key.pub >> huge.pub
run 1 fingerprint not-hex.pub && says 'no hex digit'
run 1 fingerprint short.pub && says 'cut short'
run 1 fingerprint long.pub && says 'more after its key'
run 1 fingerprint no-key.pub && says 'damaged or is not a public key'
run 1 fingerprint small-order.pub && says 'damaged or is not a public key'
run 1 fingerprint only-notes.pub && says 'not a lightseal key file'
run 1 fingerprint empty.pub && says 'not a lightseal key file'
run 1 fingerprint version.pub && says 'not a lightseal key file'
run 1 fingerprint message && says 'not a lightseal key file'
run 1 fingerprint huge.pub && says 'too long'
run 1 fingerprint team.key && says 'holds a shared key'
sed 's/^\(lightseal-secret-key-v1:\)../\1zz/' alice.key > not-hex.key
sed 's/^\(lightseal-secret-key-v1:.*\)..$/\1/' alice.key > short.key
run 1 public -i not-hex.key && says 'no hex digit'
run 1 public -i short.key && says 'cut short'

# --- Messages with a shared key: every length around a chunk ---

for length in 0 1 65535 65536 65537 131072 200000; do
    bytes $length plain.$length
    run 0 seal -k team.key -o sealed.$length plain.$length
    check "seal -o writes nothing to standard output" quiet
    check "$length bytes seal to $(sealed_size $length 0)" size sealed.$length "$(sealed_size $length 0)"
    run 0 open -k team.key -o opened.$length sealed.$length
    check "open -o writes nothing to standard output" quiet
    check "$length bytes come back from files" cmp -s plain.$length opened.$length
    stdin=plain.$length
    run 0 seal -k team.key && cp out piped.$length
    check "$length bytes seal to as many through a pipe" size piped.$length "$(sealed_size $length 0)"
    stdin=piped.$length
    run 0 open -k team.key - && check "$length bytes come back through pipes" cmp -s out plain.$length
done
check "a sealed file is for everyone" mode sealed.200000 -rw-r--r--
check "an opened file is its owner's alone" mode opened.200000 -rw-------
check "sealing twice gives other bytes" differ sealed.200000 piped.200000

cp sealed.1 sealed.copy
run 1 seal -k team.key -o sealed.1 plain.1 && says 'cannot make sealed.1: '
check "seal leaves the file that was there" cmp -s sealed.1 sealed.copy
run 1 open -k team.key -o opened.1 sealed.1 && says 'cannot make opened.1: '
check "open leaves the file that was there" cmp -s opened.1 plain.1
run 1 seal -k team.key -o new.sealed no-such-file && says 'cannot read no-such-file'
check "a message that cannot be read leaves no file" absent new.sealed
run 1 seal -k no-such-key -o new.sealed plain.1 && check "a key that cannot be read leaves no file" absent new.sealed
run 1 seal -k alice.key -o new.sealed plain.1 && says 'holds a secret key where a shared key is needed'
run 1 open -k alice.key.pub -o new.opened sealed.1 && says 'holds a public key where a shared key is needed'
run 1 open -k other.key -o new.opened sealed.200000 && says 'not the shared key'
check "the wrong shared key leaves no file" absent new.opened
run 1 open -i alice.key -o new.opened sealed.1 && says 'give it with -k'
check "a missing shared key leaves no file" absent new.opened
run 0 open -i alice.key -k team.key sealed.1 && check "a secret key that is not needed does no harm" cmp -s out plain.1
cp plain.1 ./-r
run 0 seal -k team.key -o dash.sealed -- -r && run 0 open -k team.key dash.sealed && check "-- ends the options" cmp -s out plain.1

# --- Messages to public keys ---

run 0 seal -r alice.key.pub -o to-alice plain.200000
check "a message to one key has one stanza" size to-alice "$(sealed_size 200000 1)"
run 0 open -i alice.key -o from-alice to-alice && check "its owner opens it" cmp -s from-alice plain.200000
run 1 open -i bob.key -o from-bob to-alice && says 'not sealed to this secret key'
check "another key leaves no file" absent from-bob
run 1 open -k team.key to-alice && says 'open it without -k'
run 1 open -i alice.key -k team.key to-alice && says 'open it without -k'
run 1 open -i alice.key.pub to-alice && says 'holds a public key where a secret key is needed'
run 1 seal -r alice.key -o new.sealed plain.1 && says 'holds a secret key where a public key is needed'
check "a secret key as a recipient leaves no file" absent new.sealed
run 1 seal -r alice.key.pub -r no-key.pub -o new.sealed plain.1 && says 'no-key.pub: a public key is damaged'
check "a damaged public key leaves no file" absent new.sealed
run 1 seal -r small-order.pub -o new.sealed plain.1 && says 'small-order.pub: a public key is damaged'
check "a public key with a point of small order leaves no file" absent new.sealed
run 1 seal -r alice.key.pub -r no-such.pub -o new.sealed plain.1 && check "a missing public key leaves no file" absent new.sealed

stdin=plain.0
run 0 seal -r alice.key.pub -r carol.pub && cp out to-two
check "an empty message to two keys is two stanzas and a tag" size to-two "$(sealed_size 0 2)"
run 0 open -i alice.key to-two && check "the first of two opens it" size out 0
stdin=to-two
run 0 open -i carol.key && check "the second of two opens it" size out 0
run 1 open -i bob.key to-two && says 'not sealed to this secret key'
stdin=carol.key
run 0 open -i - to-two && check "the secret key comes from standard input" size out 0

run 0 seal -r one-line.pub -r alice.key.pub -k team.key -o to-both plain.65537
check "a key given twice is two stanzas" size to-both "$(sealed_size 65537 2)"
run 0 open -i alice.key -k team.key to-both && check "a secret key and the shared key open it" cmp -s out plain.65537
run 1 open -i alice.key to-both && says 'give it with -k'
run 1 open -k team.key to-both && says 'give your secret key with -i'
run 1 open -i alice.key -k other.key to-both && says 'not the shared key'
run 1 open -i bob.key -k team.key to-both && says 'not sealed to this secret key'

# --- Messages that were cut short, added to or changed ---

# sealed.200000 is a header of 96 bytes and chunks of 65552, 65552, 65552
# and 3408 bytes: they start at 96, 65648, 131200 and 196752.
total=$(sealed_size 200000 0)
for cut in 0 1 63 64 95 96 111 112 5000 65647 65648 65663 131200 196752 196768 $((total - 1)); do
    head -c $cut sealed.200000 > cut
    run 1 open -k team.key -o cut.opened cut
    check "a message cut to $cut bytes leaves no file" absent cut.opened
    stdin=cut
    run 1 open -k team.key
    if [ $cut -le 65648 ]; then
        # No whole chunk with more after it: nothing is given out. A
        # chunk that ends the file is taken for the last, which it is not,
        # so it fails its check.
        check "a message cut to $cut bytes gives nothing to a pipe" quiet
    else
        check "a message cut to $cut bytes gives a start of it to a pipe" proper_start plain.200000 out
        says 'not all of it'
    fi
done

{ cat sealed.200000; printf 'x'; } > added
run 1 open -k team.key -o added.opened added && check "a message with a byte added leaves no file" absent added.opened
{ cat sealed.200000; tail -c 3408 sealed.200000; } > added
run 1 open -k team.key -o added.opened added && check "a message with its last chunk twice leaves no file" absent added.opened
{ cat sealed.65536; cat sealed.0 | tail -c 16; } > added
run 1 open -k team.key -o added.opened added && check "an empty chunk after a full one leaves no file" absent added.opened
{ head -c 96 sealed.200000; tail -c +65649 sealed.200000 | head -c 65552; tail -c +97 sealed.200000 | head -c 65552; tail -c +131201 sealed.200000; } > swapped
check "the swapped message is as long" size swapped $total
run 1 open -k team.key -o swapped.opened swapped && check "chunks in another order leave no file" absent swapped.opened
{ head -c 96 sealed.200000; tail -c +97 sealed.1; } > spliced
run 1 open -k team.key -o spliced.opened spliced && check "the chunk of another message leaves no file" absent spliced.opened

# One bit changed: in the magic, the flags, the stanza count, the header's
# length, the bytes that must be zero, the nonce, the tag, each chunk and
# the last byte.
for at in 0 11 12 14 16 24 40 64 95 96 70000 131200 196752 $((total - 1)); do
    flip sealed.200000 $at changed
    run 1 open -k team.key -o changed.opened changed
    check "a bit changed at $at leaves no file" absent changed.opened
done
flip sealed.200000 150000 changed
stdin=changed
run 1 open -k team.key && check "a bit changed in the third chunk gives the two before it" size out 131072
check "and they are the start of the message" proper_start plain.200000 out

# In a message to a public key: in each part of the stanza, and after.
for at in 64 72 1000 2000 23000 23336 23391 23392 23420 23439 23440 23471 23472 $(($(sealed_size 200000 1) - 1)); do
    flip to-alice $at changed
    run 1 open -i alice.key -o changed.opened changed
    check "a bit changed at $at of a message to a key leaves no file" absent changed.opened
done

# The stanza's X448 part, 56 bytes at 72 + 23264, made the point 0: one of
# small order, which no sealing writes and no key opens.
{ head -c 23336 to-alice; head -c 56 /dev/zero; tail -c +23393 to-alice; } > small-point
check "a stanza with a point of small order is a message of the same size" size small-point "$(sealed_size 200000 1)"
run 1 open -i alice.key -o changed.opened small-point && says 'not sealed to this secret key'
check "a stanza with a point of small order leaves no file" absent changed.opened

# A header that says it is longer than the tool reads, and one that says
# it is longer than the file.
{ head -c 16 sealed.1; printf '\000\000\000\005\000\000\000\000'; tail -c +25 sealed.1; } > long-header
run 1 open -k team.key long-header && says 'reads none above 67108864'
{ head -c 16 sealed.1; printf '\000\000\000\001\000\000\000\000'; tail -c +25 sealed.1; } > long-header
run 1 open -k team.key long-header && says 'ends within its header'
run 1 open -k team.key plain.200000 && says 'not a sealed message'
run 1 open -k team.key alice.key.pub && says 'not a sealed message'

# What one version writes, the next must read: these lengths are the
# format's (docs/format.md).
check "a header with no stanza is 96 bytes" [ "$(sealed_size 0 0)" -eq 112 ]

echo "$cases cases, $failures failed"
[ "$failures" -eq 0 ]
