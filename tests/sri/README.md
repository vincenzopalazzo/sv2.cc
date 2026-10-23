# SRI interoperability suite

`tests/datum_sri_interop.sh` checks a DATUM Gateway's Stratum V2 server
against the SRI (Stratum V2 Reference Implementation) software in one run:

| Suite | SRI piece | What it checks |
|-------|-----------|----------------|
| `peer` | `sri_peer` (`interop/`) on the SRI protocol crates | Handshake with the gateway's authority key; an extended and a standard channel, each mining a share to `SubmitShares.Success`; both shares are blocks the node accepts; a wrong authority key fails SRI's handshake. |
| `conformance` | `sri_peer conformance` | The Mining Protocol Server scenarios of [interoperability-tests-sv2](https://github.com/stratum-mining/interoperability-tests-sv2), by scenario ID. |
| `mg` | [stratum-message-generator](https://github.com/stratum-mining/stratum-message-generator) | Scripted connections checked frame by frame (`mg_tests.py`). |
| `mining_device` | sv2-apps `mining_device`, SRI's CPU miner | A standard channel with `REQUIRES_STANDARD_JOBS` (the only kind it opens), a share, a block. |
| `tproxy` | sv2-apps `translator_sv2`, the Translator Proxy | Several Stratum V1 CPU miners aggregated into one extended channel, then without aggregation, one extended channel each on tProxy's single upstream connection; in each mode blocks from at least two of them; how far `downstream_extranonce2_size` can go. |

Each check prints one line, `PASS`, `FAIL`, `NOT EXERCISED` (a client cannot
provoke what it needs, with the reason) or `INFO` (an outcome that is
neither, such as where a gateway's limits lie). The run ends with a summary
that includes the revisions of everything SRI-side. The exit status is 1 if
any check failed.

## Running it

On Linux, after building the gateway:

    tests/sri/build.sh build/sri                      # once: the pinned SRI tools
    tests/datum_sri_interop.sh build/datum/build/datum_gateway
    tests/datum_sri_interop.sh build/datum/build/datum_gateway peer tproxy   # some suites

On macOS, or anywhere with Docker, `tests/sri/docker.sh` builds an image
with the gateway's dependencies and the SRI tools, then builds the gateway
from this checkout inside it and runs the suite:

    tests/sri/docker.sh
    tests/sri/docker.sh path/inside/repo/datum_gateway peer conformance      # another Linux build

CI runs it as the `sri-interop` job and keeps the summary as an artifact.

**Another gateway build.** The suites start the gateway with a JSON
configuration of the usual DATUM shape (`bitcoind`, `stratum`,
`stratum_v2` with `listen_port` and `authority_key_file`, `mining`,
`datum`; see `lib.sh`) and nothing else. They create the authority key
file themselves (64 hex characters), derive its public key in Python
(`authority_key.py`), wait for the SV2 port, and judge results by what the
SRI side receives and what `tests/fake_bitcoind.py` accepts, never by the
gateway's log. Any gateway binary that reads that configuration can be
given as `<datum_gateway>`.

Every share is at least difficulty 1, 2^32 hashes. sri_peer, the mining
device and cpuminer-opt all hash with the CPU's SHA instructions; on a
14-core Apple Silicon machine in Docker the whole run takes about 8
minutes, most of it the Translator Proxy suite waiting for two different
V1 miners to find a block, once per mode. `MINERS`, `MINER_THREADS`,
`TIMEOUT` (per mode) and `MODES` (`aggregated non-aggregated`) tune that
suite. `KEEP_WORKDIR=1` keeps each suite's logs (with `TMPDIR` on a mounted
directory when it runs in Docker).

## Revisions

`tests/sri/build.sh` pins:

| Piece | Revision |
|-------|----------|
| [stratum](https://github.com/stratum-mining/stratum) protocol crates (`noise_sv2`, `codec_sv2`, `framing_sv2`, `binary_sv2`, `mining_sv2`, `common_messages_sv2`) for `sri_peer`, in `interop/Cargo.toml` | `d17d24b9d6bed05c5341d46cfb4d61e072a8d534` (main, 2026-10-20) |
| [sv2-apps](https://github.com/stratum-mining/sv2-apps) (`translator_sv2`, `mining_device`) | `b2100d9a72b118c381fddf69d25d581957296198` (main, 2026-10-22); its `Cargo.lock` pins stratum-core at the same `d17d24b9` |
| stratum-message-generator | `934ac1fc9d6480c45dc4ec3436a18092e44212db` (2025-02-07) |
| [cpuminer-opt](https://github.com/JayDDee/cpuminer-opt), the V1 miners | `b34565bfaca5da9ed894a326e3ba0dfe459550a4` (v26.1) |
| interoperability-tests-sv2 | `2ed87cfb63f13067245c5d1e4a49f98f21e31c9e` (2026-10-15), scenario catalog only |
| Rust | stable for `sri_peer` and the message generator (1.99.1 in the run below); sv2-apps uses the 1.88.0 its `rust-toolchain.toml` names |

The build also writes them, with the `rustc` version, to `<out-dir>/REVISIONS`.

## interoperability-tests-sv2 and the message generator

**interoperability-tests-sv2** has, at `2ed87cfb`, no tests to run: its
`src/main.rs` prints "Hello, world!" and every row of its Suite Coverage
table is unchecked. What it has is `COVERAGE.md`, a catalog of 106
scenarios for a Mining Protocol Server (a pool, solo pool, proxy or JD
client), each with an ID, a spec basis and how a client detects the
failure. Nothing in it is tied to SRI's own roles, so the catalog fits an
external endpoint such as this gateway. It cannot be wired in today
because there is no harness, no way to give it a target, and no
implemented scenario.

`sri_peer conformance` (`interop/src/conformance.rs`) runs 46 of the
scenario IDs with the SRI crates against any endpoint: the setup,
channel-open, job-delivery and share-submission scenarios a client can
check on its own. Valid-share scenarios grind one share per channel type
and submit it in an order that keeps each check meaningful (the invalid
variants first, then the valid share, then its duplicate). M-SSE-2 is run
with a changed nonce rather than a hash just above the target. The other
60 IDs are not covered:
C-SC-1 to 3, 5 and 6, C-SCS-1, GEN-2, GEN-5 to 12, M-CC-1 to 5, M-NEMJ-9
and 10, M-OEMCS-4, M-OMCE-1, M-OSMC-2 and 4, M-SEP-1 and 2, M-SGC-1 and 2,
M-SNPH-2 and 3, M-SSE-3, 4 and 8, M-SSERR-1 and 2, M-SSOK-1 and 2, M-SSS-2
to 4 and 6 to 8, M-ST-1 to 4, M-UC-1, M-UCE-1 and 2, and the extension
scenarios X0001-*. Some need a server that groups channels or sends
`SetExtranoncePrefix`, a second share ground under other conditions, or a
new block from elsewhere.

**The message generator** can target an external pool: a test with
`"role": "client"` and a `downstream` address and key connects to it, with
no `setup_commands`. `mg_tests.py` writes six such tests per run with the
gateway's port and key. One limit: it builds on crates.io SRI crates of
early 2025, whose `mining_sv2` 2.0.0 decodes `NewMiningJob.merkle_root` as a
length-prefixed `B032`, where the spec and current SRI have a fixed `U256`.
It therefore cannot read the fields of a conformant `NewMiningJob`, from
this gateway or any other, and the test that needs a job id uses an
extended channel instead.

## Results against this repository's gateway

2026-10-23, the patched gateway from `datum/build.sh` with several
channels per connection, Docker on Apple Silicon:

| Suite | PASS | FAIL | NOT EXERCISED | INFO |
|-------|-----:|-----:|-----:|-----:|
| peer | 4 | 0 | 0 | 0 |
| conformance | 46 | 0 | 1 | 0 |
| mg | 6 | 0 | 0 | 0 |
| mining_device | 5 | 0 | 0 | 0 |
| tproxy | 10 | 0 | 0 | 1 |

- **Now passing:** M-OSMCS-2 and M-OEMCS-2, channel id uniqueness on one
  connection: a second standard and a second extended channel each get
  their own id (and prefix). The gateway used to serve one channel per
  connection and refused the second with `channel-limit-reached`, which
  left both not exercised.
- **tProxy without aggregation:** three V1 miners, three channels on the
  one connection (ids 0x310cf00d, 0x310ce00d, 0x310cd00d, each its own
  extranonce prefix), blocks from two of them after 106 s, every forwarded
  share accepted. Before, the second miner's channel was refused and tProxy
  exited.
- **Not exercised:** C-SCE-3 needs a server that refuses
  `REQUIRES_STANDARD_JOBS`, and the gateway accepts it.
- **Test fix:** `peer/blocks` failed once in three full runs: the standard
  peer opened its channel 12 ms after the extended peer's block, before the
  gateway had seen the new tip, found a share in 0.4 s on the old one, and
  the node refused that block. `peer.sh` now waits for the block and two
  seconds before opening the second channel.
- **INFO:** tProxy with `downstream_extranonce2_size 7` asks for 9 rollable
  bytes and the gateway refuses with `extranonce-size-unsupported`: DATUM's
  extranonce leaves 8. `datum/README.md` has the tProxy details.
- **Found and fixed:** C-SCE-1. The gateway answered a `SetupConnection`
  with `REQUIRES_WORK_SELECTION` with `SetupConnection.Error` flags 0;
  §3.6.3 requires the unsupported flags, here bit 1. It now sends them. A
  gateway built without the fix fails C-SCE-1 and passes everything else.
