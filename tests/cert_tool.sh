#!/bin/sh
# sv2_cert issues the key file a gateway's active_static_key points at, in
# SRI's format, and refuses what it must.  Usage: cert_tool.sh SV2_CERT
set -eu
CERT="$1"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
field() { sed -n "s/^$1 = \"\(.*\)\"\$/\1/p" "$2"; }

# keygen: a base58check secret and the public key as miners enter it
"$CERT" keygen > "$D/authority"
sk=$(field secret_key "$D/authority")
pk=$(field public_key "$D/authority")
[ -n "$sk" ] && [ -n "$pk" ] || fail "keygen printed: $(cat "$D/authority")"

# a key file: owner-only, the three fields, signed by that authority
SV2_AUTHORITY_SECRET_KEY=$sk "$CERT" issue-certificate --valid-for 3600 --toml "$D/key.toml" > "$D/out"
grep -q "^# signed by authority public key $pk\$" "$D/out" || fail "issue did not name the authority"
grep -q "^# wrote $D/key.toml\$" "$D/out" || fail "issue did not name the file"
mode=$(stat -c %a "$D/key.toml" 2>/dev/null || stat -f %Lp "$D/key.toml")
[ "$mode" = 600 ] || fail "key file mode is $mode"
static=$(field static_private_key "$D/key.toml")
cert=$(field certificate "$D/key.toml")
[ -n "$static" ] && [ -n "$cert" ] || fail "key file: $(cat "$D/key.toml")"
[ "$(field authority_public_key "$D/key.toml")" = "$pk" ] || fail "key file names another authority"
"$CERT" inspect-certificate "$cert" | grep -q '^# within its validity window' || fail "fresh certificate not valid now"
! grep -q "$sk" "$D/out" "$D/key.toml" || fail "the authority secret was written out"

# never overwrites a file
if SV2_AUTHORITY_SECRET_KEY=$sk "$CERT" issue-certificate --valid-for 3600 --toml "$D/key.toml" > /dev/null 2>&1; then fail "overwrote the key file"; fi

# an existing static key; without --toml the fields are printed
SV2_AUTHORITY_SECRET_KEY=$sk SV2_STATIC_PRIVATE_KEY=$static "$CERT" issue-certificate --valid-for 60 > "$D/again"
[ "$(field static_private_key "$D/again")" = "$static" ] || fail "SV2_STATIC_PRIVATE_KEY not used"

# the 64 hex digits of a gateway's former authority_key_file sign too
SV2_AUTHORITY_SECRET_KEY=0000000000000000000000000000000000000000000000000000000000000001 "$CERT" issue-certificate --valid-for 60 > "$D/hex"
grep -q '^# signed by authority public key ' "$D/hex" || fail "hex authority secret refused"

# inspect: an expired certificate, and SRI's own development certificate
SV2_AUTHORITY_SECRET_KEY=$sk "$CERT" issue-certificate --valid-from 1000 --valid-for 60 > "$D/old"
"$CERT" inspect-certificate "$(field certificate "$D/old")" | grep -q '^# rejected now: ' || fail "expired certificate accepted"
"$CERT" inspect-certificate 11HpWbvGUzBwSTTVZMX6Dc1bVAupxFfvzkFqWfcQzXwVWWeCFQ6rQTDtrNbv4ncSx11gBb1trRbuhuCuXNptqbQBHnyx4VJKULV9e4AWew | grep -q '^not_valid_after = 4294967295 ' || fail "SRI's development certificate"

# what it refuses
if env -u SV2_AUTHORITY_SECRET_KEY "$CERT" issue-certificate --valid-for 60 > /dev/null 2>&1; then fail "issued without an authority key"; fi
if SV2_AUTHORITY_SECRET_KEY=nonsense "$CERT" issue-certificate --valid-for 60 > /dev/null 2>&1; then fail "took a bad authority key"; fi
if SV2_AUTHORITY_SECRET_KEY=$sk "$CERT" issue-certificate --valid-for 0 > /dev/null 2>&1; then fail "took --valid-for 0"; fi
if SV2_AUTHORITY_SECRET_KEY=$sk "$CERT" issue-certificate --valid-from 4294967000 --valid-for 1000 > /dev/null 2>&1; then fail "window past 2106"; fi
if "$CERT" inspect-certificate "$pk" > /dev/null 2>&1; then fail "inspected a public key as a certificate"; fi

echo "cert_tool: all checks passed"
