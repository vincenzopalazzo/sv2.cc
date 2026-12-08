# sv2.cc

> **sv2.cc was the learning path to [libsv2](https://github.com/vincenzopalazzo/libsv2).**
> This is where I learned Stratum V2 by building it: the protocol core, the
> pool and miner simulators, the interop tests against SRI's crates, the
> key files and the DATUM Gateway integration all started here. The C
> library that came out of it is libsv2, MIT licensed, and it is what DATUM
> Gateway's Stratum V2 server builds on. New work on the library goes to
> libsv2; this repository stays as the lab, with its history.

Stratum V2 in C, written to drop into [DATUM Gateway](https://github.com/OCEAN-xyz/datum_gateway)
and to be portable enough for the [Bitaxe](https://github.com/bitaxeorg/ESP-Miner).

The goal is an SV2 mining-protocol server inside DATUM Gateway, so a Bitaxe on
SV2 mines against templates built by the operator's own Bitcoin Core node,
solo or pooled on OCEAN, with the gateway speaking the DATUM protocol to the
pool.
`doc/BRAINSTORM.md` has the reasoning, the DATUM job-model mapping and the
phasing. Phase 1 is the protocol core; phase 2, in `datum/`, is the server
inside the gateway. `doc/RUNNING.md` is the operator's walkthrough, from a
Bitcoin Core node to miners on the gateway, `doc/BITAXE.md` walks
through pointing a Bitaxe at it over SV2, and `doc/HOSTED_ENDPOINT.md` sets
up a public SV2 endpoint for many miners, as a pool hosts DATUM Gateways.

## What is here

| Path | Contents |
|------|----------|
| `src/sv2_codec.*` | Binary primitives (u8..u64, u24, u256, STR0_255, B0_32/255/64K/16M, SEQ0_*, OPTION) with bounded readers and writers |
| `src/sv2_frame.*` | 6-byte frame header, channel_msg bit |
| `src/sv2_msg_common.*` | SetupConnection, Success, Error, ChannelEndpointChanged, Reconnect |
| `src/sv2_msg_mining.*` | Open{Standard,Extended}MiningChannel and Success, OpenMiningChannelError, New{,Extended}MiningJob, SetNewPrevHash, SetTarget, UpdateChannel, CloseChannel, SetExtranoncePrefix, SubmitShares{Standard,Extended,Success,Error}, SetGroupChannel |
| `src/sv2_noise.*` | Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256 handshake (both roles), certificate signing and verification, encrypted frame transport with chunking, base58 authority keys |
| `src/sv2_crypto.h` | Symmetric crypto interface; `sv2_crypto_sodium.c` is the libsodium backend |
| `src/sv2_tests.c` | Unit tests |
| `tools/sv2_pool_sim.c` | Minimal pool-side role: handshake, channels, synthetic jobs, share validation |
| `src/sv2_keyfile.*`, `src/sv2_base58.*` | The static key and certificate a server presents, in the key file format of SRI's sv2-apps; shared by both protocol backends |
| `tools/sv2_cert.c` | Issues a server's key file where the authority key is kept (SRI's `sv2-certificate` commands) |
| `tools/sv2_miner_sim.c` | Minimal mining device: handshake with a pinned authority key, CPU mines real shares |
| `interop/` | Rust harness on the SRI reference crates, run against both simulators and the gateway |
| `datum/` | The DATUM Gateway integration: `datum_sv2.c` plus the patch DATUM needs, see `datum/README.md` |
| `third_party/datum_gateway` | Pinned DATUM Gateway submodule that `datum/build.sh` patches and builds |
| `tests/fake_bitcoind.py` | JSON-RPC stand-in for bitcoind with regtest difficulty, for the DATUM end-to-end tests |
| `tests/fake_datum_pool.py` | Stand-in for OCEAN's side of the DATUM protocol, checking every share the gateway forwards |
| `tests/bitaxe/` | ESP-Miner's own SV2 client code run on Linux against the gateway and a real regtest node, see `tests/bitaxe/README.md` |

Design rules, inherited from DATUM Gateway:

- No dynamic allocation. Every message decodes into views over the caller's
  buffer; every state machine is a fixed-size struct the caller owns.
- No OS dependencies in `src/`. The only system-level interface is
  `sv2_crypto.h`, so the same code can build against mbedTLS on ESP-IDF.
- Every read is bounds checked and every length prefix is validated against
  both the remaining payload and the type's maximum. A malformed frame is
  an error code, never a crash.
- Little endian is never assumed; byte access is explicit.

## Building

Dependencies: CMake 3.13+, a C11 compiler, libsodium, and libsecp256k1 0.4
or newer built with the `ellswift`, `schnorrsig` and `extrakeys` modules.
Distribution packages are often too old (Ubuntu 24.04 ships 0.2.0); build
libsecp256k1 from source in that case:

    git clone --depth 1 -b v0.7.1 https://github.com/bitcoin-core/secp256k1
    cmake -S secp256k1 -B secp256k1/build -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON \
        -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
        -DSECP256K1_BUILD_BENCHMARK=OFF -DCMAKE_INSTALL_PREFIX=$HOME/.local
    cmake --build secp256k1/build && cmake --install secp256k1/build

Then:

    PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig cmake -S . -B build
    cmake --build build
    ctest --test-dir build --output-on-failure

`-DSV2_SANITIZE=ON` builds with ASan and UBSan; the test suite is expected
to be clean under both.

## Testing

`ctest` runs two tests:

- `unit`: codec round trips and malformed-input rejection for every message,
  frame header layout, base58 authority keys, handshake success and every
  failure mode (wrong authority key, expired certificate, tampered
  handshake, out-of-order calls), transport chunking across the 65535-byte
  Noise frame limit, replay and tamper detection, nonce exhaustion.
- `end_to_end`: `sv2_pool_sim` and `sv2_miner_sim` complete a handshake with
  certificate verification, open an extended channel, exchange a job, and
  the pool validates three CPU-mined shares.

`tests/interop.sh` runs the SRI reference implementation against both C
roles, on standard and extended channels, and checks that a wrong authority
key is refused in both directions. Build the harness first:

    cargo build --release --manifest-path interop/Cargo.toml
    tests/interop.sh build/sv2_pool_sim build/sv2_miner_sim interop/target/release/sri_peer

Pass `-DSV2_SRI_PEER=/path/to/sri_peer` to CMake to register it with ctest.

`tests/datum_end_to_end.sh` builds nothing itself; after `datum/build.sh`
it runs a fake bitcoind, the patched gateway and the miner simulator and
checks that a block mined over SV2 is submitted and accepted:

    git submodule update --init
    PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig datum/build.sh
    tests/datum_end_to_end.sh build/datum/build/datum_gateway build/sv2_miner_sim

Build `sv2_miner_sim` in Release mode for this: the difficulty-1 search is
2^32 hashes, and a sanitizer build is several times slower. The simulators
hash with the SHA extensions on x86-64 and the SHA-2 instructions on ARMv8
(Apple Silicon, Graviton, Raspberry Pi 5) when the CPU has them.

`tests/datum_pooled_end_to_end.sh` is the same chain in pooled mode, the
way a Bitaxe mines on OCEAN: the gateway speaks the DATUM protocol to
`tests/fake_datum_pool.py`, which rebuilds and checks every share. It
mines pool shares, then blocks, and needs PyNaCl:

    tests/datum_pooled_end_to_end.sh build/datum/build/datum_gateway build/sv2_miner_sim

`tests/datum_sri_interop.sh` runs the SRI software against the gateway:
SRI's protocol crates on both channel types, the interoperability-tests-sv2
scenarios, the message generator, the mining device and the Translator
Proxy with several Stratum V1 CPU miners. `tests/sri/build.sh` builds the
SRI side at pinned revisions; `tests/sri/docker.sh` runs it all in Docker.
`tests/sri/README.md` has what it checks and what it found:

    tests/sri/build.sh build/sri
    tests/datum_sri_interop.sh build/datum/build/datum_gateway

## Running it

`doc/RUNNING.md` covers the whole path: the node, building the gateway with
the SV2 server, the configuration for solo or DATUM-pooled mining, starting
it, pointing miners at it and watching it work.

## Trying it by hand

    build/sv2_pool_sim --port 34254 --diff-shift 16
    # prints "authority: <base58>", the key a miner pins
    build/sv2_miner_sim --port 34254 --authority <base58> --shares 5

The simulators speak exactly what a Bitaxe on ESP-Miner expects, so
pointing a Bitaxe at `sv2_pool_sim` with that authority key is the next
manual check; the pool simulator will validate and accept its shares.

## License

Apache License 2.0, see `LICENSE`.
