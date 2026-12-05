#!/bin/sh
# Download the sources of the test vectors, at the revisions that
# tools/vectors/generate.py names, into a directory:
#
#   tools/vectors/fetch.sh DIR
#   python3 -I tools/vectors/generate.py DIR
#
# generate.py checks the SHA-256 of every file before it uses it, so this
# script does not: a file that is not the one expected is refused there.
# Needs curl. The files are other people's; DIR should be a new, empty
# directory outside the tree (docs/testing.md, Vectors).

set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 DIR" >&2
    exit 2
fi
DIR=$1
mkdir -p "$DIR"

ACVP=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc
WYCHEPROOF=https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd
FRODO=https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/e1edeb3af1fae0d5727683bd2f5465280ec2437a

get() {
    echo "$2"
    curl --fail --silent --show-error --location --max-time 300 --output "$DIR/$2" "$1"
}

get "$ACVP/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json" ML-KEM-keyGen-FIPS203.json
get "$ACVP/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json" ML-KEM-encapDecap-FIPS203.json
for name in mlkem_768_test mlkem_1024_test mlkem_768_encaps_test mlkem_1024_encaps_test \
            mlkem_768_keygen_seed_test mlkem_1024_keygen_seed_test \
            mlkem_768_semi_expanded_decaps_test mlkem_1024_semi_expanded_decaps_test \
            x448_test chacha20_poly1305_test; do
    get "$WYCHEPROOF/testvectors_v1/$name.json" "$name.json"
done
get "$FRODO/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp" PQCkemKAT_31296_shake.rsp
get "$FRODO/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp" PQCkemKAT_43088_shake.rsp
