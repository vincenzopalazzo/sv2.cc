# Hosting a Stratum V2 endpoint like OCEAN's

OCEAN's Stratum V1 endpoints are DATUM Gateways running on OCEAN's servers:
miners that do not run a gateway of their own connect to one of these, and
the gateway builds their work from OCEAN's node and submits their shares to
OCEAN under each miner's address. With the Stratum V2 server in this
repository the same gateway can offer an SV2 endpoint. This page is the
setup: what runs where, the settings, and how to operate it.

`mineonsv2.hedwig.sh` is a working instance of this setup, described at the
end.

## What runs where

    miner --SV2 (Noise, encrypted)--> [TCP proxy] --> DATUM Gateway --DATUM protocol--> pool
                                                          |
                                                    Bitcoin Core (templates)

    authority machine (offline): authority key, sv2_cert --bundle--> gateway

- **The gateway** ends the miners' encrypted sessions, builds jobs from its
  node's templates and the pool's payouts, checks shares and forwards them
  to the pool under each miner's username.
- **The authority key** is what miners pin. It stays on a machine that is
  not on the internet; the gateway only holds its own static key and a
  certificate the authority signed for it (sv2-spec#234, section 4.8).
- **A TCP proxy** is optional. It must forward bytes, not end the session:
  an HTTP or TLS proxy (a Cloudflare Tunnel, for example) cannot carry SV2.

## What you need

- A Bitcoin Core node close to the gateway. DATUM gives each
  `getblocktemplate` call 5 s, and mainnet templates reach 4 MB: a node
  across a slow link means failed template fetches.
- The gateway: `datum/build.sh build/datum` (the sv2.cc build; see
  `datum/README.md`). libsecp256k1 0.4 or newer.
- `sv2_cert`, built with the sv2.cc tools (`cmake -S . -B build && cmake
  --build build --target sv2_cert`), on the authority machine.

## Keys and certificates

On the authority machine:

    sv2_cert keygen authority.key                       # once; prints the public key miners pin
    sv2_cert issue -a authority.key -o gateway.bundle -d 30
    sv2_cert show gateway.bundle                        # validity, authority, static key

An existing gateway's `authority_key_file` works as `authority.key` as it is,
so miners keep the key they already pin. Copy `gateway.bundle` to the
gateway (mode 0600). Each gateway behind the same name gets a bundle of its
own, all from the same authority.

**Renewal**: issue a new bundle (it carries a new static key) and put it in
place with one rename. The gateway reads the file every minute and takes a
bundle that passes its checks for the next handshakes, with no restart;
connected miners keep their sessions. It warns every hour once less than a
quarter of the validity is left. A weekly renewal of a 30 day certificate
leaves three weeks of slack.

**Changing the authority key**: give clients that can trust several keys
both the old and the new one, switch the gateways to bundles from the new
authority, then drop the old key. A Bitaxe has one key field per pool and
needs its key changed at the switch.

## Gateway settings

```json
{
	"bitcoind": {
		"rpcurl": "http://127.0.0.1:8332", "rpcuser": "...", "rpcpassword": "...",
		"work_update_seconds": 40, "notify_fallback": true
	},
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": 23334 },
	"stratum_v2": {
		"listen_addr": "0.0.0.0",
		"listen_port": 3336,
		"certificate_file": "/srv/datum/gateway.bundle",
		"max_threads": 4,
		"max_clients_per_thread": 512,
		"max_clients": 2048,
		"max_channels_per_connection": 64
	},
	"mining": { "pool_address": "<fallback payout address>", "coinbase_tag_secondary": "<your tag>" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": 7152, "admin_password": "..." },
	"logger": { "log_to_file": true, "log_file": "/srv/datum/datum.log", "log_level_file": 1 },
	"datum": { "pooled_mining_only": true, "pool_pass_full_users": true }
}
```

- `certificate_file` replaces `authority_key_file`: the gateway never reads
  or creates an authority key, refuses to start on a bundle that does not
  verify or is out of date, and warns if an authority key file sits next to
  it.
- `pool_pass_full_users` sends each miner's username to the pool as is, so
  a miner connecting as `bc1q...address.worker` is paid to that address.
  DATUM does not check that the username is an address; a public endpoint
  should refuse channels whose username is not one.
- `pooled_mining_only` drops the miners when the pool is unreachable, so
  they fail over to their backup pool instead of mining solo.
- `max_clients` counts channels as well as connections: a proxy without
  channel aggregation opens one channel per miner.
- Keep V1 and the API on localhost unless they are meant to be public.

## Running it

A systemd unit, restarted when it exits, kept out of swap (a gateway whose
template store is swapped out stops answering the pool in time):

```ini
[Unit]
Description=DATUM Gateway, public Stratum V2 endpoint
After=network-online.target bitcoind.service
Wants=network-online.target

[Service]
User=datum
WorkingDirectory=/srv/datum
ExecStart=/srv/datum/datum_gateway -c /srv/datum/datum.json
Restart=always
RestartSec=10
MemorySwapMax=0
MemoryLow=768M

[Install]
WantedBy=multi-user.target
```

## Exposing it

**Directly**: open the SV2 port to the internet on the gateway's host and
point a DNS name at it. The gateway sees each miner's address.

**Behind a TCP proxy**: when the gateway should not be on a public address,
put a TCP proxy in front. The gateway then sees every miner as the proxy,
so per-address limits belong in the proxy. haproxy:

```
defaults
	mode tcp
	option tcplog
	option clitcpka
	option srvtcpka
	timeout connect 5s
	timeout client 2h
	timeout server 2h

frontend sv2
	bind :3336
	bind :::3336 v6only
	maxconn 2048
	stick-table type ipv6 size 100k expire 10m store conn_cur,conn_rate(10s)
	tcp-request connection track-sc0 src
	tcp-request connection reject if { sc0_conn_cur gt 64 }
	tcp-request connection reject if { sc0_conn_rate gt 30 }
	default_backend gateway

backend gateway
	server gw 127.0.0.1:23385
```

The idle timeouts are long because a miner at a pool's minimum difficulty
can go many minutes between shares. During a test phase, an `acl` with
`tcp-request connection reject if !allowed` limits the endpoint to known
addresses.

If the proxy and the gateway are on different networks, a reverse SSH
tunnel from the gateway's host carries the traffic without opening a port
there:

    ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
        -R 127.0.0.1:23385:127.0.0.1:23385 tunnel@proxy-host

with the key restricted to that one forward in the proxy host's
`authorized_keys`:

    restrict,port-forwarding,permitlisten="127.0.0.1:23385",command="/bin/false" ssh-ed25519 AAAA...

The SV2 session runs from the miner to the gateway either way: the proxy
and the tunnel only carry encrypted bytes.

## Telling miners how to connect

Publish the host, the port, the authority public key and the username rule
(a Bitcoin address, optionally `.worker`). On a Bitaxe: pool URL and port,
protocol SV2, the key in the SV2 authority field, channel type extended.
Say who runs the endpoint, and that miners can check their address on the
pool's dashboard: the operator of any endpoint sees the shares it forwards.

## Checking it

- `sv2_miner_sim --host <name> --port 3336 --authority <key> --user <address> --jobs 1`
  completes the handshake, opens a channel and takes a job without
  submitting a share; with another `--authority` it must fail with
  "certificate rejected".
- `tools/monitor/sv2_datum_monitor.py` shows the gateway, its miners and the
  pool's view of the payout address.
- The log names every certificate event: `certificate renewed`,
  `Refusing the new Stratum V2 certificate bundle`, and the expiry warnings.
- Load tests run against the stand-in pool (`tests/fake_datum_pool.py`),
  never against a real pool.

## Limits today

- The SRI build (`SV2_BACKEND=sri`) cannot serve a pre-issued certificate
  until SRI's `noise_sv2` can (stratum#2437); it needs `authority_key_file`
  on the host.
- Miners choose nothing on a hosted endpoint: the template is the host's.
  Phase 2 of the integration plan (Job Declaration) lets miners bring their
  own.

## The instance at mineonsv2.hedwig.sh

- The gateway runs on a home server with the node on another machine; a
  Hetzner VPS holds the public address.
- haproxy on the VPS forwards port 3336 into a reverse SSH tunnel to the
  gateway, which listens on localhost only. Caddy on the same VPS serves the
  page at `https://mineonsv2.hedwig.sh`.
- Authority key `9au6wSs6v5TE3gK4eaoCYoa1rLyGF5vCkKv2qQzvk8ih5nhVerj`, the
  bundle valid for 30 days.
- Until the pool's go-ahead, haproxy accepts only known addresses.
