#!/bin/sh
# sri_peer, on the SRI protocol crates, mining on the gateway: the handshake
# with the gateway's authority key, an extended channel, one share and
# SubmitShares.Success; then a standard channel, where the gateway computes
# the merkle root.  The fake node has regtest difficulty, so each share is
# a block, and the second channel has to follow SetNewPrevHash to the tip
# the first one made.  A third connection pins the wrong key and must fail
# the handshake.
#
#   tests/sri/peer.sh <datum_gateway>      (SRI_BIN: where sri_peer is)
set -eu
SUITE=peer
. "$(dirname "$0")/lib.sh"
sri_init "$@"
need sri_peer
sri_start

run_peer() {
	name="$1"; shift
	if "$SRI_BIN/sri_peer" initiator 127.0.0.1:$V2 "$@" > "$W/$name.log" 2>&1 && grep -q "INTEROP OK" "$W/$name.log"; then
		grep -E "^(Open|found share|SubmitSharesSuccess)" "$W/$name.log"
		result PASS "$name-channel" "$(sed -n 's/^\(Open[A-Za-z]*Success\).*/\1/p' "$W/$name.log"), $(sed -n 's/^found share in \([0-9.]*s\).*/share found in \1/p' "$W/$name.log"), SubmitShares.Success"
	else
		tail -5 "$W/$name.log"
		result FAIL "$name-channel" "$(grep -m1 "panicked\|rejected" -A1 "$W/$name.log" | tr '\n' ' ')"
	fi
}

echo "== extended channel"
run_peer extended "$AUTH"
# That share was a block.  The gateway takes a moment to see the new tip
# (its template thread), and a standard channel opened before then gets
# a job on the old one: a lucky quick share is then a block the node
# refuses as not on its best chain.
i=0; while [ "$(node_blocks)" -lt 1 ] && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
sleep 2
echo "== standard channel"
run_peer standard "$AUTH" standard

echo "== the wrong authority key"
# secp256k1's generator, a valid key the gateway does not hold
WRONG=79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
if "$SRI_BIN/sri_peer" initiator 127.0.0.1:$V2 $WRONG > "$W/wrong.log" 2>&1; then
	result FAIL wrong-key "the handshake succeeded with a key the gateway does not hold"
elif grep -q "InvalidCertificate" "$W/wrong.log"; then
	result PASS wrong-key "SRI's step_2 refuses the certificate: InvalidCertificate"
else
	result FAIL wrong-key "refused for another reason: $(grep -m1 panicked -A1 "$W/wrong.log" | tr '\n' ' ')"
fi

sleep 2
B=$(node_blocks)
if [ "$B" -ge 2 ]; then
	result PASS blocks "both shares were blocks, submitted and accepted by the node ($B)"
else
	result FAIL blocks "the node accepted $B blocks, expected 2"
fi
sri_finish
