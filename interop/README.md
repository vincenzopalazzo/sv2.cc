# SRI interoperability harness

`sri_peer` is a small Rust program built on the Stratum V2 reference
crates from `stratum-mining/stratum`. It plays either role against the C
simulators, and the mining-device role against the patched DATUM Gateway,
so that the handshake, framing and message encoding in sv2.cc are checked
against an independent implementation, not against itself.

    sri_peer initiator <host:port> <authority|none> [standard]
    sri_peer responder <port>
    sri_peer conformance <host:port> <authority>

The authority key is 64 hex characters or the base58check form the
gateway prints and SRI's own roles take in their configs.

`tests/interop.sh` runs both directions against the simulators:

1. SRI initiator against `sv2_pool_sim` (the DATUM side of the future
   integration): handshake with certificate verification, SetupConnection,
   OpenExtendedMiningChannel, receive the job, mine a share, submit it and
   expect `SubmitShares.Success`.
2. SRI responder against `sv2_miner_sim` (a Bitaxe stand-in): the reverse.

`tests/sri/peer.sh`, part of `tests/datum_sri_interop.sh`, runs the
initiator against the gateway itself, on an extended and then a standard
channel; see `tests/sri/README.md`. The gateway's difficulty floor is 1,
so a share there is 2^32 hashes: the initiator searches on every core with
the CPU's SHA instructions (SHA-NI on x86-64, the SHA-2 extensions on
ARMv8), about half a minute on a 14-core Apple Silicon machine. Meanwhile it keeps reading the pool's
messages and moves to the new job when a `SetNewPrevHash` arrives, as a
mining device must.

`conformance` (`src/conformance.rs`) runs, against any SV2 pool endpoint,
the Mining Protocol Server scenarios catalogued by
stratum-mining/interoperability-tests-sv2 that a client can check by
itself, and prints PASS, FAIL or NOT EXERCISED per scenario ID. It opens
about twenty connections, watches the jobs for 12 seconds, and grinds one
share per channel type for the valid-share scenarios.

The SRI crates are pinned to a fixed revision in `interop/Cargo.toml`
(`d17d24b9d6bed05c5341d46cfb4d61e072a8d534`, stratum main of 2026-10-20,
which is also what the sv2-apps roles such as the Translator Proxy build
against), because their APIs change between commits; the code in `src/main.rs` tracks that
revision. Bump the rev and the code together when refreshing against newer
SRI. The bump from 31f8074 (2026-10-16) was 39 commits of buffer and codec
internals; the message crates only changed version numbers, and the one
change needed here was the decoder's read window, `writable()` becoming
`read_buf()` plus `advance(n)`.

By default cargo fetches the SRI crates from GitHub. To build against a
local checkout instead, write `interop/.cargo/config.toml` with a
`[patch."https://github.com/stratum-mining/stratum"]` section pointing each
crate (`noise_sv2`, `codec_sv2`, `framing_sv2`, `binary_sv2`, `mining_sv2`,
`common_messages_sv2`) at its path under `sv2/` in that checkout.
