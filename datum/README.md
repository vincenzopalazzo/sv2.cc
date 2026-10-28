# DATUM Gateway integration

This directory turns [DATUM Gateway](https://github.com/OCEAN-xyz/datum_gateway)
into a Stratum V2 pool-side endpoint. The gateway keeps everything it does
today (templates from the operator's node, the DATUM protocol to the pool,
the Stratum V1 server) and gains a second listener that speaks SV2 over
Noise to miners such as a Bitaxe.

## Layout

| Path | Purpose |
|------|---------|
| `datum_sv2.c`, `datum_sv2.h` | The SV2 server, written as a DATUM socket app. Goes into `datum_gateway/src/` unchanged. |
| `patches/0001-stratum-v2-server.patch` | The edits DATUM itself needs: a binary-mode receive callback and a per-app listen address in `datum_sockets`, `stratum_v2` config options, startup wiring in `datum_gateway.c`, the CMake source list, and the regenerated example config. |
| `build.sh` | Copies the pinned submodule in `third_party/datum_gateway`, applies the patch, drops in the sv2 core from `src/` and builds. |
| `patches-sri/0001-sri-protocol-backend.patch` | Only for `SV2_BACKEND=sri`: links the SRI protocol layer instead of `src/sv2_*.c` and libsecp256k1. |

The submodule is never modified; `build.sh` works on a copy under
`build/datum/`. To work on the patch, apply it inside the submodule, edit,
run `git diff > datum/patches/0001-stratum-v2-server.patch` and reset the
submodule.

## What the server does

- **Transport.** Each connection runs the Noise NX handshake as responder.
  The authority key lives in `stratum_v2.authority_key_file` (created on
  first start, mode 0600). Its public key is printed at startup in the
  base58 form the Bitaxe UI expects. Every thread holds its own static key
  and certificate, renewed at half of `certificate_validity_hours`.
- **Channels.** One mining channel per connection. Extended channels get a
  4-byte `extranonce_prefix` (the session id, exactly V1's extranonce1) and
  8 rollable bytes, so the coinbase parts and the DATUM share submission
  path are byte-for-byte what V1 produces. Standard channels get the full
  12-byte extranonce fixed and the gateway computes the merkle root.
- **Jobs.** The V1 thread loop is mirrored: on a new block every channel
  receives the subsidy-only job as a future job followed by
  `SetNewPrevHash`; the full job follows when the coinbaser is ready;
  routine updates are paced over the work update interval. A job whose
  previous block hash or nbits differs from the channel's goes out with
  `SetNewPrevHash`, since SV2 carries both only there; nbits alone changes
  on testnet when the minimum-difficulty rule kicks in. The SV2 job id
  packs the DATUM job index, the coinbase index and the quick-diff/empty
  flags, mirroring the V1 job id string.
- **Shares.** `SubmitShares{Extended,Standard}` go through the same checks
  as `mining.submit`, in the same order, with the same helpers: version
  rolling mask, coinbase assembly with the PoT difficulty byte, merkle
  root, H-not-zero, block detection with `assembleBlockAndSubmit`, stale
  and time checks, per-job target, duplicate detection, DATUM pool
  submission. Vardiff is the V1 policy; a quick difficulty bump sends
  `SetTarget` plus a new job.
- **Policy.** Difficulty, idle timeouts and fingerprinting reuse the
  `stratum` (V1) settings. `stratum_v2` only adds the listener, thread
  limits, the key file and certificate validity.

## Configuration

```json
"stratum_v2": {
	"listen_addr": "",
	"listen_port": 23335,
	"max_clients_per_thread": 128,
	"max_threads": 4,
	"max_clients": 512,
	"authority_key_file": "datum_sv2_authority.key",
	"certificate_validity_hours": 24
}
```

`listen_port` 0 disables the server. On a Bitaxe: protocol SV2, URL the
gateway's address, port 23335, channel type extended, authority key as
printed by the gateway. `doc/BITAXE.md` at the repository root has the
step-by-step guide, the API equivalent and the troubleshooting table;
`doc/RUNNING.md` has the whole operator path from the node to the miners.

## Testing

`tests/datum_end_to_end.sh` runs `tests/fake_bitcoind.py` (a JSON-RPC
stand-in with regtest difficulty), the patched gateway and `sv2_miner_sim`.
The miner opens an extended channel, receives the gateway's job, finds a
difficulty-1 share (2^32 hashes, a few minutes on four cores with the SHA
extensions), the gateway recognises it as a block, submits it, the fake node
accepts it and the chain advances.

`tests/datum_pooled_end_to_end.sh` runs the gateway pooled-only against
`tests/fake_datum_pool.py`, a stand-in for OCEAN's side of the DATUM
protocol: handshake, encrypted channel, client configuration, coinbasers
with payout outputs, template validation and share responses. The pool
rebuilds each share from the job data the gateway sends and checks the
hash against the claimed difficulty and the coinbase against the payouts it
handed out. The miner mines pool shares on a hard target, then blocks once
the test lowers it, and must reach the tip its own block created. With
`POOL_MIN_DIFF=131072` the test instead checks that the pool's minimum
difficulty reaches the SV2 channel.

`tests/datum_sri_interop.sh` is the SRI interoperability suite: SRI's
protocol crates (through `interop/`'s `sri_peer`), the Mining Protocol
Server scenarios of interoperability-tests-sv2, SRI's message generator,
SRI's CPU mining device and the SRI Translator Proxy with several Stratum
V1 CPU miners, each against its own gateway instance. It takes the gateway
binary as its argument and relies only on its configuration, so it runs
unchanged against another build. `tests/sri/README.md` describes the
suites, the pinned SRI revisions and how to run it, natively, in Docker
(`tests/sri/docker.sh`) or in CI:

    tests/sri/build.sh build/sri
    tests/datum_sri_interop.sh build/datum/build/datum_gateway

## SRI interoperability

What OCEAN's integration plan names, run against this gateway (2026-10-23):

| SRI piece | Result |
|-----------|--------|
| Protocol crates (`noise_sv2`, `codec_sv2`, `mining_sv2`, `common_messages_sv2` at d17d24b9) | Handshake with certificate check, `SetupConnection`, standard and extended channels, jobs, `SubmitShares.Success`, blocks submitted. A wrong authority key fails SRI's `step_2` with `InvalidCertificate`. |
| interoperability-tests-sv2 scenarios, run by `sri_peer conformance` | 44 checks pass over 46 scenario IDs; 3 cannot be exercised (one channel per connection, and `REQUIRES_STANDARD_JOBS` accepted). C-SCE-1 failed before this branch: `SetupConnection.Error` now carries the unsupported flags. |
| Message generator (934ac1fc) | 6 of 6 scripted connections pass. |
| Mining device (sv2-apps b2100d9a) | Standard channel with `REQUIRES_STANDARD_JOBS`, share accepted, block submitted. It opens no extended channels. |
| Translator Proxy (sv2-apps b2100d9a), `aggregate_channels = true` (the plan's setup) | Works. V1 shares from several miners accepted through one extended channel; each found block submitted and accepted by the node. |
| Translator Proxy, `downstream_extranonce2_size` 7 or more | Refused: the channel needs more than the gateway's 8 rollable bytes. |
| Translator Proxy, `aggregate_channels = false` | One miner works; the second is refused, because the gateway serves one channel per connection. |

**Extranonce.** DATUM's extranonce is 12 bytes: the gateway's 4-byte prefix
and 8 bytes the miner rolls. In aggregated mode tProxy asks for
`downstream_extranonce2_size + 2` bytes, the 2 holding its index for each
V1 miner; without aggregation it asks for `downstream_extranonce2_size`.
So in aggregated mode `downstream_extranonce2_size` can be 2 to 6, and
tProxy's default of 4 asks for 6. Each V1 miner then gets an 8-byte
extranonce1 (the gateway's prefix, 2 bytes of zero padding, its 2-byte
index) and rolls 4 bytes of extranonce2, and its coinbase is the one the
gateway rebuilds.

The exchange with the default configuration:

    tProxy  -> gateway  SetupConnection(mining, version 2..2, flags 0x4 REQUIRES_VERSION_ROLLING,
                                        vendor "SRI", hardware "Translator Proxy")
    gateway -> tProxy   SetupConnection.Success(used_version 2, flags 0)
    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, user_identity "bc1q….translator-proxy",
                                                  nominal_hash_rate 5e7, min_extranonce_size 6)
    gateway -> tProxy   OpenExtendedMiningChannel.Success(channel_id 0x310cf00d, target difficulty 1,
                                                          extranonce_size 8, extranonce_prefix 310cf00d)
    gateway -> tProxy   NewExtendedMiningJob (future job), SetNewPrevHash
    tProxy  -> V1 miner mining.notify; extranonce1 310cf00d0000000N, extranonce2_size 4
    tProxy  -> gateway  SubmitSharesExtended(extranonce = 0000000N + the miner's 4 bytes)
    gateway -> tProxy   SubmitShares.Success

With `downstream_extranonce2_size = 7`:

    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, …, min_extranonce_size 9)
    gateway -> tProxy   OpenMiningChannel.Error(request_id 1, "extranonce-size-unsupported")

With `aggregate_channels = false` and two miners, on the same connection:

    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, "<user_identity>.miner1", min_extranonce_size 4)
    gateway -> tProxy   OpenExtendedMiningChannel.Success(extranonce_size 8, extranonce_prefix 310cf00d)
    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 2, "<user_identity>.miner2", min_extranonce_size 4)
    gateway -> tProxy   OpenMiningChannel.Error(request_id 2, "channel-limit-reached")

On either error tProxy falls back, finds no other upstream ("All upstreams
failed after 3 retries each") and exits, disconnecting its V1 miners. The
gateway logs a warning naming the tProxy setting to change.

**User identity.** In aggregated mode tProxy sends the part of its
`user_identity` before the first `.` followed by `.translator-proxy`
(identities starting with `sri/` pass unchanged). With a Bitcoin address as
`user_identity`, the address is what the gateway pays or the pool credits,
and all the V1 miners appear as one worker, `translator-proxy`.

**Below difficulty 1.** tProxy forwards every share that meets the network
target as a block candidate, before it looks at the channel target. The
gateway, like DATUM's V1 server, rejects any share whose hash does not
start with 32 zero bits before it checks for a block. On a network whose
target is easier than difficulty 1 (regtest, or a signet at its minimum)
most of what tProxy forwards therefore comes back
`SubmitShares.Error(difficulty-too-low)`: 93 of 98 shares in a one-minute
regtest run with one CPU miner. Nothing is lost that the gateway's own V1
port would have found, since its minimum share difficulty is 1, and on
mainnet and testnet4, whose easiest target is difficulty 1, this does not
happen. The tProxy test runs its fake node at nbits `1d00ffff` for that
reason.

## The SRI protocol backend

    SV2_BACKEND=sri datum/build.sh build/datum-sri

builds the same gateway with its protocol layer (Noise, framing, message
encoding) from the Stratum V2 Reference Implementation's Rust crates
instead of `src/`. `sri-capi/` wraps the crates in a static library with a
C header, and a shim implements sv2.cc's functions on top of it, so
`datum_sv2.c` compiles unchanged; only the backend differs. The default
build is not affected: without `SV2_BACKEND` the script produces the same
binary as before. The SRI build needs cargo and, the first time, network
access for the pinned crates; it does not need libsecp256k1. Both pass
`--test`, `tests/datum_end_to_end.sh`, both modes of
`tests/datum_pooled_end_to_end.sh`, `tests/bitaxe/run.sh` and
`tests/datum_sri_interop.sh`; CI runs all but the last two on the SRI
build in its `datum-sri` job.
[`doc/SRI_BACKEND.md`](../doc/SRI_BACKEND.md) has the API, the build on a
host without root, the behaviour differences between the two gateways and
benchmark results.

## Dashboard and API

The status page gets a "Stratum V2 Server Info" table with the listen
status, the authority key miners must pin, thread and connection counts
and the hashrate estimate. The clients and threads pages list SV2
clients and threads with a `v2` prefix; kick and disconnect-all work for
them through the same commands with a `v2` flag (JSON) or a `v` prefix on
the form value. The JSON API gets three endpoints that mirror the V1 ones:
`/v1/stratum_v2_server_info`, `/v1/stratum_v2_thread_stats` and
`/v1/stratum_v2_client_list`, documented in the patched `doc/json_api.md`.
`datum_gateway --test` runs the SV2 self-tests alongside upstream's.

## Not yet done

- Group channels and `SetExtranoncePrefix` rotation.
- More than one channel per connection. The SRI Translator Proxy needs it
  for `aggregate_channels = false`; the gateway refuses the second channel
  with `channel-limit-reached`.
- Pre-staging the next height's empty job before the block arrives.
- A real Bitaxe on the bench. The firmware's SV2 code itself has been run
  against the gateway and a real regtest node (`tests/bitaxe/`); what is
  left is the hardware, the network and the device's real hashrate. The
  Bitaxe firmware reads SV2 frames into an 8 KB buffer, so its channels get
  the 2.25 KB coinbase.
