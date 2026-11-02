#!/bin/sh
# sv2_cert, the tool that issues a server certificate where the authority
# key is kept: keygen, issue and show, the files they write, and what they
# refuse.
#
#   tests/cert_tool.sh <sv2_cert>
set -eu
CERT="$1"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT

fail() { echo "FAIL: $*"; exit 1; }
refuse() { if "$@" > "$D/refused.log" 2>&1; then fail "accepted: $*"; fi; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

"$CERT" keygen "$D/authority.key" > "$D/keygen.log"
[ "$(mode "$D/authority.key")" = 600 ] || fail "authority key is not 0600"
grep -E -q '^[0-9a-f]{64}$' "$D/authority.key" || fail "authority key is not the gateway's 64 hex digit format"
AUTH=$(sed -n 's/^authority public key.*: //p' "$D/keygen.log")
[ -n "$AUTH" ] || fail "no authority public key printed"
refuse "$CERT" keygen "$D/authority.key"

"$CERT" issue -a "$D/authority.key" -o "$D/server.bundle" -d 7 -b 300 > "$D/issue.log"
[ "$(mode "$D/server.bundle")" = 600 ] || fail "bundle is not 0600"
grep -q "^authority public key: $AUTH\$" "$D/issue.log" || fail "issue names another authority"
grep -q "^authority_pubkey $AUTH\$" "$D/server.bundle" || fail "bundle names another authority"
grep -E -q '^static_secret [0-9a-f]{64}$' "$D/server.bundle" || fail "no static secret in the bundle"
grep -E -q '^certificate 0000[0-9a-f]{144}$' "$D/server.bundle" || fail "no version 0 certificate in the bundle"
# no secret on the terminal
SECRET=$(sed -n 's/^static_secret //p' "$D/server.bundle")
if grep -q -e "$SECRET" -e "$(cat "$D/authority.key")" "$D/issue.log" "$D/keygen.log"; then fail "a secret was printed"; fi
refuse "$CERT" issue -a "$D/authority.key" -o "$D/server.bundle"

"$CERT" show "$D/server.bundle" > "$D/show.log"
grep -q "^valid now" "$D/show.log" || fail "a fresh bundle is not valid now"
grep -q "^authority public key: $AUTH\$" "$D/show.log" || fail "show names another authority"

# a certificate from another authority, over another static key, does not
# pass for this bundle's
"$CERT" keygen "$D/other.key" > /dev/null
"$CERT" issue -a "$D/other.key" -o "$D/other.bundle" > /dev/null
OTHER_CERT=$(grep '^certificate ' "$D/other.bundle")
sed "s/^certificate .*/$OTHER_CERT/" "$D/server.bundle" > "$D/swapped.bundle"
refuse "$CERT" show "$D/swapped.bundle"
grep -q "^INVALID" "$D/refused.log" || fail "a swapped certificate is not reported invalid"

# not a bundle, not a key, out of range
grep -v '^certificate ' "$D/server.bundle" > "$D/short.bundle"
refuse "$CERT" show "$D/short.bundle"
echo "not hex" > "$D/bad.key"
refuse "$CERT" issue -a "$D/bad.key" -o "$D/x.bundle"
refuse "$CERT" issue -a "$D/authority.key" -o "$D/x.bundle" -d 0
refuse "$CERT" issue -a "$D/authority.key" -o "$D/x.bundle" -d 400
refuse "$CERT" issue -o "$D/x.bundle"
[ ! -e "$D/x.bundle" ] || fail "a refused issue wrote a bundle"

echo "PASS: sv2_cert keygen, issue and show"
