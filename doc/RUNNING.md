# Running a pool and mining on it

This is the operator's walkthrough: take a Bitcoin Core node, put a DATUM
Gateway with the Stratum V2 server from this repository in front of it, and
point miners at it. When it is done the gateway *is* the pool your miners
connect to, and every template they hash on was built by your own node.

If you only want to see the protocol work, skip to
[Without a node or a miner](#without-a-node-or-a-miner) at the end; it needs
nothing but this repository and a few minutes of CPU.

## What "running a pool" means here

The gateway builds block templates locally and serves them to your miners
over Stratum V1 and Stratum V2 at the same time. What happens to the reward
depends on one setting, `datum.pool_host`:

| Mode | `datum.pool_host` | Who gets paid | When to use it |
|------|-------------------|---------------|----------------|
| Solo (non-pooled) | `""` | The block pays `mining.pool_address` in full | Home mining, testing, running your own private pool for your own machines |
| Pooled (DATUM) | A DATUM server, by default OCEAN's `datum-beta1.mine.ocean.xyz:28915` | The pool pays out for shares; you still choose the transactions | You want steady payouts but not someone else's template |

Both modes serve miners identically, so the miner-facing steps below are the
same either way. Solo is the simpler place to start, and the one that makes
a private pool of your own machines work with no third party involved.

## 1. A Bitcoin Core node

The gateway needs a synced node it can reach over RPC. In `bitcoin.conf`:

```
server=1
rpcuser=datum
rpcpassword=something only you know
# Let the node tell the gateway about new blocks the moment they arrive.
blocknotify=killall -USR1 datum_gateway
```

The `blocknotify` line matters more than it looks: without it the gateway
only notices a new block on its next poll, and every second of delay is a
second your miners spend on a dead template. The gateway also accepts an
HTTP notification instead, `wget -q -O /dev/null http://localhost:7152/NOTIFY`,
which is what you want when the node and the gateway are in different
containers. Restart the node after editing, and make sure it is fully synced
before you expect the gateway to hand out work.

## 2. Build the gateway with Stratum V2

The Stratum V2 server is not in the upstream OCEAN build. Build the patched
gateway from this repository:

```sh
git submodule update --init
PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig datum/build.sh
# built: build/datum/build/datum_gateway
```

`datum/build.sh` copies the pinned gateway submodule, applies the patch in
`datum/patches/`, drops in the SV2 sources and runs CMake. Nothing in the
submodule is touched. The dependencies are the gateway's own (cmake,
pkgconf, libcurl, jansson, libsodium, libmicrohttpd) plus libsecp256k1 0.4
or newer with the `ellswift`, `schnorrsig` and `extrakeys` modules; the
top-level `README.md` has the commands to build libsecp256k1 from source if
your distribution ships an older one.

## 3. Write the configuration

The gateway reads `datum_gateway_config.json` from the working directory,
or whatever `-c` points at. A complete solo-mining configuration with both
listeners:

```json
{
	"bitcoind": {
		"rpcuser": "datum",
		"rpcpassword": "something only you know",
		"rpcurl": "http://127.0.0.1:8332",
		"work_update_seconds": 40,
		"notify_fallback": true
	},
	"stratum": {
		"listen_port": 23334,
		"vardiff_min": 16384,
		"fingerprint_miners": true
	},
	"stratum_v2": {
		"listen_port": 23335,
		"active_static_key": "datum_sv2_key.toml"
	},
	"mining": {
		"pool_address": "bc1q... your own address",
		"coinbase_tag_primary": "my gateway",
		"coinbase_tag_secondary": "my gateway"
	},
	"api": {
		"listen_port": 7152,
		"admin_password": "pick something long"
	},
	"logger": {
		"log_to_console": true,
		"log_level_console": 2
	},
	"datum": {
		"pool_host": "",
		"pooled_mining_only": false
	}
}
```

Points worth getting right:

- **`mining.pool_address`** must be a real Bitcoin address. In solo mode it
  receives the whole block; the gateway refuses to start fully without it.
- **`datum.pool_host: ""` requires `pooled_mining_only: false`.** The
  gateway rejects the combination of no pool and pooled-only, because that
  configuration can never mine. For pooled mining, drop both keys to take
  the OCEAN defaults, or set `pool_host` to your DATUM server.
- **`api.admin_password`** protects the dashboard's admin pages and
  commands and the client lists in the JSON API. Without it those are
  unavailable. Set it to something real or turn the API off; do not run
  the API on a reachable interface without it.
- **Difficulty, vardiff, idle timeouts and fingerprinting live in the
  `stratum` section and apply to both protocols.** `stratum_v2` only adds
  the listener, its thread limits, the authority key file and the
  certificate lifetime. Lower `vardiff_min` for small machines; a Bitaxe is
  happy around a few thousand, a big farm wants it high.
- **`stratum_v2.listen_port: 0`** disables Stratum V2 entirely, leaving a
  stock V1 gateway.
- **Signet, including Mutinynet, does not work with stock DATUM.** The
  gateway calls `getblocktemplate` with only the `segwit` rule, and Bitcoin
  Core refuses signet templates without the `signet` rule. Adding that rule
  to the call in `datum_blocktemplates.c` is enough to test the SV2 and
  DATUM share flow on signet templates, but the gateway still cannot sign
  signet blocks, so every block it submits there is rejected. Mainnet and
  regtest need no change.

`datum/README.md` lists every `stratum_v2` key with its default.

### Pooled on OCEAN

To mine on OCEAN, drop `pool_host` and `pooled_mining_only` from the
`datum` section; the defaults are OCEAN's DATUM server and its public key:

```json
"datum": {
	"pooled_mining_only": true
}
```

which is the same as writing out `"pool_host": "datum-beta1.mine.ocean.xyz"`,
`"pool_port": 28915` and OCEAN's `pool_pubkey`. Nothing else changes for
Stratum V2: the gateway still builds every template from your node, the
miners still connect to the gateway over SV2, and the gateway speaks the
DATUM protocol to OCEAN on their behalf. Each SV2 share takes the same path
as a V1 share: it is checked locally, then sent to OCEAN with the job's
coinbase and merkle branches, and OCEAN credits it to the miner's username.
With the default `pool_pass_full_users: true` that is the address the
miner connected with; a username starting with `.` is appended to
`mining.pool_address` as a worker name.

OCEAN configures the gateway when it connects. At debug level the log
shows it (values as of October 2026; OCEAN can change them):

```
DATUM Server MOTD: DATUM Prime - v0.3.2 - "Prepare for ludicrous speed!"
DATUM Pool Payout Scriptsig: (len 23) a914413b5901fe4e591c95405fd446b5b002da575bf087
DATUM Pool Coinbase Tag:     "< OCEAN.XYZ >"
DATUM Pool Min Diff:         131072
```

The minimum difficulty applies to Stratum V2 channels exactly as to V1
connections: a channel opens at it, so its `Open*MiningChannel.Success`
carries the minimum and the channel's first job follows with no `SetTarget`
in between. A Bitaxe at about 1 TH/s therefore finds an accepted share
every nine to ten minutes on OCEAN. That is expected, not a fault; shares
are credited by difficulty, so fewer, harder shares earn the same.

With `pooled_mining_only: true`, the gateway drops its V1 and V2 miners
while it cannot reach OCEAN, so they fail over to their backup pool instead
of mining blocks that would pay only `mining.pool_address`.
Some firmware stays on the backup pool once it has failed over; a Bitaxe on
AxeOS 2.14 does until it restarts (`doc/BITAXE.md`, Troubleshooting).

## 4. Start it

```sh
cd /var/lib/datum        # wherever the key file and config should live
/path/to/datum_gateway -c /etc/datum/datum_gateway_config.json
```

Three lines in the log tell you the pool is up:

```
Stratum V2 authority public key: 9bDx7oC6aY3kZDkMHqA4dGgu3Yhw2G1QJtTXt1XBZYKm4MNFyZ
Stratum V2 Server Init complete. Authority key: 9bDx7oC6aY3kZDkMHqA4dGgu3Yhw2G1QJtTXt1XBZYKm4MNFyZ
Stratum V1 Server Init complete.
```

`datum_sv2_key.toml` is a key file issued on another machine, the one that
keeps the authority key (`datum/README.md`, "Keys": `sv2_cert keygen`
once, then `sv2_cert issue-certificate`). **Back the authority secret up
and do not lose it.** Miners pin its public key, shown above, so a new
authority key means reconfiguring every miner; renewing the key file does
not. The key is also on the dashboard at `http://gateway:7152/`, in the
"Stratum V2 Server Info" table.

Open the ports your miners need: 23335 for Stratum V2, 23334 for Stratum V1,
7152 for the dashboard. The Stratum V2 transport is encrypted and
authenticated end to end, so it needs no TLS proxy, but the dashboard and
the V1 port are as exposed as any other service and belong on a trusted
network.

### On a host short of memory

DATUM keeps the last 32 templates in a ring, about 17 MB each with full
blocks. Every new template, one every `work_update_seconds`, goes into the
oldest slot, which nothing has touched for about 20 minutes. When the host is
short of memory, the kernel swaps those slots out, and each new template
waits for them to be read back. On a box with a busy spinning disk, a parse
that takes 4 ms took up to 70 s. The gateway sends the pool no new work in
the meantime, so the pool sends nothing back either. After 60 s DATUM drops
the pool connection and reconnects.

The log shows it as `calling datum_gbt_parser` followed, seconds later, by
the template's `height:` line, then `No data received from server in over
60 seconds`. `tools/monitor` alerts on both, and on the process's major page
faults.

Under systemd, keep the gateway out of swap and protect its memory from
reclaim:

```ini
[Service]
MemorySwapMax=0
MemoryLow=768M
```

The gateway uses about 500 MB once the ring is full, so 768M covers it.

Do the same for whatever carries the gateway's traffic to the node or the
pool. On the live host the node was reached over Tailscale, and the host
resolved names through it too. Swapped out, tailscaled froze for 23 s to
2 minutes at a time (its log says `time jump detected (slept 43s)`). Each
freeze cut the template fetches and DNS together, and a freeze over a
minute cost the pool connection. `MemorySwapMax=0` and `MemoryLow=256M` on
`tailscaled.service` keep it in RAM.

## 5. Point miners at it

**A Bitaxe on Stratum V2** is the case this repository was built for and has
its own guide: `doc/BITAXE.md`. In short, set the pool's protocol to `SV2`,
the URL to the gateway, the port to 23335, the channel type to `extended`,
and paste the authority key from step 4.

**Any other SV2 mining device** needs the same four things: host, port,
extended channel, authority public key in the base58 form the gateway
prints. The gateway accepts standard channels too and computes the merkle
root itself for those.

**Stratum V1 miners** keep working unchanged on port 23334. Running both is
normal and the two share difficulty policy, statistics and the block
submission path, so a mixed farm behaves as one pool.

**Stratum V1 miners through the SRI Translator Proxy** (`translator_sv2`
from [sv2-apps](https://github.com/stratum-mining/sv2-apps)) reach the SV2
port instead, with the proxy's V1 port facing the miners. It works with
channel aggregation on (all miners behind one channel) or off (one channel
per miner on the proxy's single connection, so each miner is its own
worker). Keep `downstream_extranonce2_size` as below, or the gateway
refuses the channel and the proxy exits:

```toml
# aggregated: 2 to 6, the proxy asks for 2 bytes more than this, and the
# gateway rolls 8; not aggregated: up to 8
downstream_extranonce2_size = 4
# false: one channel per miner, up to stratum_v2.max_channels_per_connection
# (64) on the connection, each counted in stratum_v2.max_clients
aggregate_channels = true

[[upstreams]]
address = "gateway.lan"
port = 23335
authority_pubkey = "<the base58 key from step 4>"
# aggregated, the proxy sends "<address>.translator-proxy" for all its
# miners; not aggregated, "<address>.<the miner's V1 username>" for each
user_identity = "bc1qexample..."
```

The rest of the proxy's configuration (its V1 listen port, difficulty
settings, monitoring) is as in its own examples. If miners behind it cannot
connect, look for an `asked for` warning from `sv2_open_channel` in the
gateway log: it names the setting to change. `datum/README.md` has the
message exchange for each case.

**Usernames** follow DATUM's existing rules: a Bitcoin address, optionally
followed by `.` and a worker name, for example
`bc1qexample....rack1`. A username starting with `.` is treated as a worker
name appended to `mining.pool_address`. In solo mode the address in the
username is what a found block pays; in pooled mode it is what the pool
credits. The gateway's own `doc/usernames.md` covers the corner cases,
including splitting shares between addresses.

## 6. Watch it work

- **Dashboard**, `http://gateway:7152/`: the "Stratum V2 Server Info" table
  shows the listen status, the authority key, threads, connections, open
  channels and a hashrate estimate. The clients page lists SV2 miners with a
  `v2` prefix next to the V1 ones, with their difficulty, share counts and
  hashrate. Kicking a client and emptying a thread work for both protocols.
- **JSON API**, for scripts and monitoring: `/v1/stratum_v2_server_info`
  needs no login, `/v1/stratum_v2_client_list` needs the admin password
  over HTTP Digest, for example
  `curl --digest --user admin http://gateway:7152/v1/stratum_v2_client_list`.
- **Log**: at debug level each connection prints its `SetupConnection`
  (vendor and firmware) and the channel it opens with the assigned
  difficulty. A found block prints `BLOCK FOUND` and the submission result,
  exactly as on V1.
- **The pool**, in pooled mode: the dashboard's DATUM section and
  `/v1/decentralized_client_stats` count the shares the pool accepted and
  rejected. A rising accepted count means SV2 work is reaching the pool and
  passing its checks.
- **The node**: `bitcoin-cli getblockcount` after a found block, and
  `getblocktemplate` traffic in the gateway log, confirm the template path
  is live.

If miners connect but never get work, the node is the usual cause: not
synced, RPC credentials wrong, or `blocknotify` not firing. The gateway logs
its Bitcoin Core state on every failure.

## Without a node or a miner

Two ways to exercise the whole stack on one machine.

**The simulators**, for the protocol alone. `sv2_pool_sim` is a minimal
pool: it runs the handshake, opens channels, hands out synthetic jobs and
validates shares. `sv2_miner_sim` is a mining device that pins the pool's
key and CPU mines real shares.

```sh
cmake -S . -B build && cmake --build build
build/sv2_pool_sim --port 34254 --diff-shift 16
# prints "authority: <base58>"
build/sv2_miner_sim --port 34254 --authority <base58> --shares 5
```

The pool simulator speaks what ESP-Miner expects, so pointing a real Bitaxe
at it with that authority key is a good first hardware test, with no node
and no real money involved.

**The end-to-end test**, for the whole chain. `tests/datum_end_to_end.sh`
starts a fake bitcoind that hands out regtest-difficulty templates, the
patched gateway, and the miner simulator; the first share the gateway
accepts is a block, which it submits and the fake node accepts.

```sh
PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig datum/build.sh
tests/datum_end_to_end.sh build/datum/build/datum_gateway build/sv2_miner_sim
```

Use a release build of the miner simulator: the difficulty-1 search is 2^32
hashes, a few minutes on four cores with the SHA extensions, and several
times that under a sanitizer.

**The pooled end-to-end test**, for the chain a Bitaxe on OCEAN uses.
`tests/datum_pooled_end_to_end.sh` puts `tests/fake_datum_pool.py`, a
stand-in for OCEAN's side of the DATUM protocol, behind the gateway. The
pool configures the gateway, hands out coinbasers with payout outputs,
validates templates and rebuilds every share it receives from the job data
the gateway sends, so a share only counts if the SV2 path produced exactly
the work DATUM expects. The test mines pool shares, then blocks, and checks
that the miner moves to the new tip:

```sh
tests/datum_pooled_end_to_end.sh build/datum/build/datum_gateway build/sv2_miner_sim
# or with ESP-Miner's own SV2 client code, see tests/bitaxe/README.md
tests/datum_pooled_end_to_end.sh build/datum/build/datum_gateway build/bitaxe/bitaxe_host
# OCEAN's minimum difficulty reaches the SV2 channel
POOL_MIN_DIFF=131072 tests/datum_pooled_end_to_end.sh build/datum/build/datum_gateway build/sv2_miner_sim
```

It needs PyNaCl (`python3-nacl` on Debian and Ubuntu, `pip install pynacl`
elsewhere).

**The SRI suite**, for the reference implementation in front of the
gateway. `tests/datum_sri_interop.sh` runs SRI's protocol crates, its
conformance scenarios, message generator and mining device, and the SRI
Translator Proxy with several V1 CPU miners, with the settings above:

```sh
tests/sri/build.sh build/sri
tests/datum_sri_interop.sh build/datum/build/datum_gateway
# or, on a Mac, all of it in Docker
tests/sri/docker.sh
```

`tests/sri/README.md` lists what each suite checks and what they found.

## Checklist

1. Node synced, RPC reachable, `blocknotify` set.
2. Gateway built with `datum/build.sh`.
3. `mining.pool_address` set; `datum.pool_host` chosen and consistent with
   `pooled_mining_only`.
4. `stratum_v2.listen_port` open, authority key file backed up.
5. Authority key copied into each miner, channel type extended.
6. Dashboard shows the miner, its difficulty and rising shares.
