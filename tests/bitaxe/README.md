# Bitaxe firmware in the loop

`bitaxe_host` runs ESP-Miner's own Stratum V2 client code on Linux, so the
gateway can be tested against what a Bitaxe actually sends and accepts,
without the hardware.

What runs is the firmware's code, fetched at a pinned commit:

- `components/stratum_v2/sv2_noise.c`: handshake, certificate check with the
  pinned authority key, encrypted transport.
- `components/stratum_v2/sv2_protocol.c`: every message builder and parser.
- `components/stratum/mining.c`, `mining_job.c` and `components/mining_job/asic_job.c`:
  coinbase, merkle root, block header and nonce hash.
- `components/stratum/base58.c`: the authority key decoding.

What is replaced, in this directory:

- `shim/` and `shim_impl.c`: the ESP-IDF calls that code makes (logging,
  randomness, timer, PSRAM allocation, a TCP transport over a POSIX socket).
- `bitaxe_host.c`: the FreeRTOS task wiring, following
  `main/tasks/stratum_v2_client.c` step by step, and the ASIC. The nonce
  search uses `tools/sv2_share.c`; every hit is checked again with the
  firmware's `mining_nonce_hash()` before it is submitted.

One deliberate difference: a real Bitaxe announces its expected hashrate,
around 1 TH/s, when it opens the channel, and the gateway seeds the share
difficulty from it. On a CPU that difficulty is out of reach, so
`bitaxe_host` announces 50 MH/s by default (`--hashrate`).

ESP-Miner is GPL-3.0. Nothing from it is kept in this repository; the build
fetches it next to the binary.

## Build

    PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig tests/bitaxe/build.sh
    # built: build/bitaxe/bitaxe_host

## Run on regtest

Needs `bitcoind` and `bitcoin-cli` (any recent Bitcoin Core) and the patched
gateway from `datum/build.sh`. The script starts its own node, fills the
mempool so jobs carry a merkle path, and checks that every block the device
finds is accepted:

    BITCOIN_BIN=/path/to/bitcoin/bin \
    tests/bitaxe/run.sh build/datum/build/datum_gateway build/bitaxe/bitaxe_host 2

Each regtest block is one difficulty-1 share, about 2^32 hashes: a few
minutes on four cores with the SHA extensions.

## Run against your own node

Set the node's RPC details and a payout address on its network. The gateway
runs non-pooled and nothing is sent to a pool. On mainnet the device will not
find a block; the run checks that it connects, gets work and has shares
accepted:

    NODE_RPC_URL=http://debian-ts:8332 NODE_RPC_USER=... NODE_RPC_PASS=... \
    PAYOUT_ADDRESS=bc1q... \
    tests/bitaxe/run.sh build/datum/build/datum_gateway build/bitaxe/bitaxe_host 1

## Run pooled, through a DATUM pool

The way a Bitaxe mines on OCEAN: the gateway in pooled mode, talking the
DATUM protocol to `tests/fake_datum_pool.py`, which stands in for OCEAN and
checks every share it is sent. No `bitcoind` is needed; the test uses
`tests/fake_bitcoind.py`:

    MINER_ARGS="--threads 8" \
    tests/datum_pooled_end_to_end.sh build/datum/build/datum_gateway build/bitaxe/bitaxe_host

`datum_pooled_end_to_end.sh` describes what it checks.

## What it has found

- A new block could leave the device on the old previous-block hash. The
  gateway's template thread waits only for the V1 threads to send the empty
  new-block job, so an SV2 thread could skip straight to the full job, and
  SV2, unlike V1, does not repeat the previous-block hash in each job. Every
  share after that was rejected. `datum_sv2.c` now sends `SetNewPrevHash`
  whenever a job's previous-block hash differs from the channel's.
- DATUM writes the BIP 34 height as a data push, which Bitcoin Core rejects
  for heights 1 to 16, where it expects `OP_1` to `OP_16`. Only a fresh
  regtest chain reaches those heights; `run.sh` starts above them.
