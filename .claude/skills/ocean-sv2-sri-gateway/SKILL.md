---
name: ocean-sv2-sri-gateway
description: Set up a DATUM Gateway whose Stratum V2 layer runs on the SRI (Stratum V2 Reference Implementation) Rust crates through sv2.cc's C bindings (sri-capi, SV2_BACKEND=sri), mine pooled on OCEAN through it, and point a Bitaxe or other ESP-Miner/AxeOS miner at it over Stratum V2. Use this whenever someone wants to mine on OCEAN over SV2 with DATUM, build or run the SRI-backed gateway, connect a Bitaxe, NerdQaxe or similar to a DATUM gateway, set an SV2 authority key on a miner, or check that SV2 shares reach OCEAN, even if they only say "SV2 on OCEAN", "datum with SRI" or "put my bitaxe on my own templates".
---

# DATUM Gateway on the SRI bindings, pooled to OCEAN, with a Bitaxe over SV2

The end state:

    Bitaxe --Stratum V2 (Noise)--> DATUM Gateway --DATUM protocol--> OCEAN
                                        |   (SV2 layer: SRI crates via sri-capi)
                                        +--RPC--> your Bitcoin node (templates)

The miner hashes on templates built by the user's own node; the gateway
checks each share and forwards it to OCEAN, which credits the miner's
Bitcoin address. Everything here comes from the sv2.cc repository
(github.com/vincenzopalazzo/sv2.cc): `datum/build.sh` builds the patched
gateway, `sri-capi/` is the C API over the SRI crates, and
`doc/SRI_BACKEND.md`, `doc/RUNNING.md` and `doc/BITAXE.md` are the long-form
references. Read those when a step here is not enough.

## Ground rules, and why

- **Ask before touching the miner, and back it up first.** A Bitaxe is
  someone's working device, usually already earning on OCEAN. Changing its
  pool without consent, or without a way back, can cost them hashrate or
  payouts. `scripts/axeos.py backup` saves its full settings before
  anything changes, and `point` refuses to run without that backup.
- **Leave OCEAN's own Stratum V1 endpoint as the miner's fallback pool.**
  If the gateway, the node or OCEAN's DATUM server goes away, the miner
  fails over and keeps earning. `axeos.py point` only changes the primary
  pool for that reason.
- **Never send test or fake work to OCEAN.** OCEAN is a production pool.
  Exercise the share path against the stand-in pool
  (`tests/datum_pooled_end_to_end.sh`) and only connect to OCEAN with a
  synced mainnet node and a real miner.
- **Keep secrets out of the conversation and out of logs you paste.** RPC
  passwords, cookie contents, the authority *secret* key, the gateway's key
  file (`static_private_key`) and the API admin password are secrets. Prefer `bitcoind.rpccookiefile` so no
  password exists at all. The authority *public* key (base58, printed at
  startup) is meant to be shared with miners.
- **Put the miner back when asked.** If this is a test, finish with
  `axeos.py restore` and confirm every pool field matches the backup.

## 0. Collect the inputs

Ask for whatever is missing; don't guess addresses or hosts:

| Input | Example | Notes |
|-------|---------|-------|
| Gateway host (Linux) | `192.168.1.10`, ssh `user@host` | DATUM uses epoll: Linux only. On macOS, build and test in Docker. |
| Bitcoin node | local Core or Knots, RPC on `127.0.0.1:8332` | Must be **mainnet and fully synced** (step 1). |
| Payout address | `bc1q...` | What OCEAN credits. A worker name can follow as `.name`. |
| Miner | `http://192.168.1.50` (AxeOS) | Needs firmware with SV2 (step 5). |
| Ports | SV2 `23335`, V1 `23334`, API `7152` | Change them if taken; on hosts that run many services, stay below the ephemeral range (often 32768+). |

## 1. The node: synced, reachable, notifying

The gateway gets every template from `getblocktemplate`, and Bitcoin Core
refuses that call on mainnet while it is in initial block download. So
nothing works until the node is at the tip:

```sh
bitcoin-cli getblockchaininfo | grep -E '"(blocks|headers|initialblockdownload)"'
```

`initialblockdownload` must be `false`. If it is still syncing, say how far
it is and stop here. If the sync is crawling (a hard disk or a small cache
makes it IO-bound for days), `references/node-sync.md` covers what helps,
including an assumeutxo snapshot and how to load one without stalling the
machine.

In `bitcoin.conf`, `server=1`, and a block notification so miners switch to
a new block immediately instead of on the next poll:

```
blocknotify=killall -USR1 datum_gateway
```

(or `wget -q -O /dev/null http://127.0.0.1:7152/NOTIFY` when the node and
gateway live in different containers). Restart the node after editing.

## 2. Build the gateway on the SRI layer

On the Linux host, with the gateway's dependencies and a recent stable Rust
(Debian/Ubuntu shown; built and tested with Rust 1.97 and 1.99; the first
build downloads 52 crates pinned by `sri-capi/Cargo.lock`, so it needs
access to GitHub and crates.io):

```sh
sudo apt-get install -y build-essential cmake pkg-config git curl \
    libsodium-dev libcurl4-openssl-dev libjansson-dev libmicrohttpd-dev
command -v cargo || curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
git clone https://github.com/vincenzopalazzo/sv2.cc && cd sv2.cc
git submodule update --init
SV2_BACKEND=sri \
DATUM_CMAKE_ARGS=-DCMAKE_BUILD_TYPE=Release \
RUSTFLAGS="-C target-cpu=native" \
    datum/build.sh build/datum-sri
build/datum-sri/build/datum_gateway --test; echo "self-tests exit $?"
```

- `SV2_BACKEND=sri` swaps every Noise, framing and message-encoding call to
  the SRI crates; the gateway code is otherwise identical to the default
  build. Without it you get the sv2.cc C build, which needs libsecp256k1
  0.4+ with ellswift instead of Rust.
- `RUSTFLAGS="-C target-cpu=native"` matters on x86_64: built for baseline
  x86-64, the ChaCha20-Poly1305 in the SRI crates costs three to four times
  as much per message. Build on the machine that runs the gateway (or use
  `-C target-cpu=x86-64-v3` for any AVX2 CPU).
- `--test` prints nothing on success; the exit code is the number of
  failed self-tests, so `0` is a pass.

**Optional but recommended: rehearse the whole chain offline first.**
`tests/datum_pooled_end_to_end.sh` runs the built gateway against a
stand-in DATUM pool and a CPU miner on regtest, so the share path is proven
before anything touches OCEAN:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
tests/datum_pooled_end_to_end.sh build/datum-sri/build/datum_gateway build/sv2_miner_sim 2 1
```

It ends with `N SV2 shares accepted by the DATUM pool`. This needs
`python3-nacl` and libsecp256k1 0.4+ for the sv2.cc tools.

## 3. Configure for OCEAN

Write `datum_gateway_config.json` in the directory the gateway will run
from, next to the key file issued for it on the machine that keeps the
authority key (`references/config.md` has the two commands). Start from
`references/config.md`, which has the full pooled-OCEAN file with SV2 and
explains each choice. The parts that matter most:

- `bitcoind.rpccookiefile` pointing at the node's `.cookie` (or
  `rpcuser`/`rpcpassword`), and `rpcurl`.
- `datum: {"pooled_mining_only": true}` with no `pool_host`: the defaults
  are OCEAN's DATUM server (`datum-beta1.mine.ocean.xyz:28915`) and its key.
- `mining.pool_address`: a real address of the user's; it is only paid if
  pooled mining is off or OCEAN is unreachable without `pooled_mining_only`.
- `stratum_v2.listen_port` and `active_static_key`.
- `api.admin_password`: set it, or the dashboard's client lists stay off.

## 4. Run it

Run it under a supervisor so it survives reboots; `references/config.md`
has a systemd unit. On first start check the log for:

```
Stratum V2 authority public key: <base58>
Stratum V2 Server Init complete. Authority key: <base58>
DATUM Server MOTD: ...
DATUM Pool Min Diff: 131072
```

The base58 key is what the miner pins. **Back up the authority secret
key** where it is kept: losing it means re-keying every miner. The key
file on the gateway only needs renewing before its certificate ends. If the DATUM lines never
appear, the gateway can't reach OCEAN; with `pooled_mining_only` it will
also refuse miners until it does (that is deliberate).

## 5. Point the miner at the gateway

Ask the user before this step and say exactly what will change. Then,
with `scripts/axeos.py` from this skill's directory (Python 3 standard
library only, run from any machine that can reach the miner's web UI):

```sh
python3 scripts/axeos.py check   http://MINER-IP
python3 scripts/axeos.py backup  http://MINER-IP --out miner-before-sv2.json
python3 scripts/axeos.py point   http://MINER-IP --backup miner-before-sv2.json \
    --host GATEWAY-IP --port 23335 --user bc1q....worker1 --key <base58 authority key>
```

- `check` reports model, firmware and whether it supports SV2 (the
  `stratumProtocol` field). Firmware without it (for example AxeOS 2.13)
  needs an update first; don't try to force SV2 on it.
- `point` changes only the primary pool (protocol SV2, extended channel,
  pinned key, TLS off since SV2 is already encrypted), restarts the miner
  and waits for it to come back. The fallback pool is left alone.
- The `--user` is the Bitcoin address OCEAN should credit, optionally with
  `.worker`; the gateway passes it to OCEAN as is.

Newer ESP-Miner releases also expose `PUT /api/system/pools/0` and a
`stratumV2RequireAuth` flag (see `doc/BITAXE.md`); the script uses
`PATCH /api/system`, which is what AxeOS 2.14 accepts.

## 6. Verify end to end

Give it time: OCEAN's minimum share difficulty (131072 in October 2026,
OCEAN can change it) applies to the SV2 channel, so the expected time per
accepted share is `difficulty × 2^32 / hashrate`: about 9 minutes at
1 TH/s, about 2 hours at 77 GH/s. A quiet first hour on a small Bitaxe is
normal.

- **Miner**: `axeos.py status http://MINER-IP` shows the protocol, pool,
  `isUsingFallbackStratum` (must be false) and shares. AxeOS resets
  `sharesAccepted` when it switches between primary and fallback, so read
  it together with the fallback flag.
- **Gateway**: the dashboard (`http://GATEWAY:7152/`) lists the miner with a
  `v2` prefix; at debug level the log shows `SV2 SetupConnection from ...`
  and `SV2 extended channel ... opened for <user>`, then the channel raised
  to OCEAN's minimum difficulty.
- **OCEAN**: `https://ocean.xyz/stats/<payout address>` shows the worker and
  its last share time once a share is accepted. "Offline" there only means
  no share recently.

## 7. Undo (when it was a test, or when asked)

```sh
python3 scripts/axeos.py restore http://MINER-IP --backup miner-before-sv2.json
```

It writes the primary pool back, restarts, and compares every pool field
with the backup, printing `RESTORED` or the fields that differ. AxeOS never
reports the old pool password; the script writes `x` (ESP-Miner's default)
unless `--password` says otherwise, so mention that to the user.

## When something goes wrong

`references/troubleshooting.md` maps symptoms on both sides (handshake
loops, wrong key, no jobs, difficulty, fallback) to causes and fixes.
