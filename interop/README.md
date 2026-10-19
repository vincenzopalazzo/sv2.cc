# SRI interoperability harness

`sri_peer` is a small Rust program built on the Stratum V2 reference
crates from `stratum-mining/stratum`. It plays either role against the C
simulators so that the handshake, framing and message encoding in sv2.cc
are checked against an independent implementation, not against itself.

    sri_peer initiator <host:port> <authority_hex|none> [standard]
    sri_peer responder <port>

`tests/interop.sh` runs both directions:

1. SRI initiator against `sv2_pool_sim` (the DATUM side of the future
   integration): handshake with certificate verification, SetupConnection,
   OpenExtendedMiningChannel, receive the job, mine a share, submit it and
   expect `SubmitShares.Success`.
2. SRI responder against `sv2_miner_sim` (a Bitaxe stand-in): the reverse.

The SRI crates are pinned to a fixed revision in `interop/Cargo.toml`
(`rev = "31f8074"`), because their message structs change between
commits; the field names in `src/main.rs` track that revision. Bump the
rev and the field names together when refreshing against newer SRI.

By default cargo fetches the SRI crates from GitHub. To build against a
local checkout instead, write `interop/.cargo/config.toml` with a
`[patch."https://github.com/stratum-mining/stratum"]` section pointing each
crate (`noise_sv2`, `codec_sv2`, `framing_sv2`, `binary_sv2`, `mining_sv2`,
`common_messages_sv2`) at its path under `sv2/` in that checkout.
