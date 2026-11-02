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

- **The gateway** ends the miners' encrypted sessions, builds jobs from its
  node's templates and the pool's payouts, checks shares and forwards them
  to the pool under each miner's username.
- **The authority key** is what miners pin: they accept the gateway only if
  its certificate is signed by that key. Here the gateway holds the key
  and signs its own certificates; #51 lets the key stay on another machine
  (see "The authority key").
- **A TCP proxy** is optional. It must forward bytes, not end the session:
  an HTTP or TLS proxy (a Cloudflare Tunnel, for example) cannot carry SV2.

## What you need

- A Bitcoin Core node close to the gateway. DATUM gives each
  `getblocktemplate` call 5 s, and mainnet templates reach 4 MB: a node
  across a slow link means failed template fetches.
- The gateway: `datum/build.sh build/datum` (the sv2.cc build; see
  `datum/README.md`). libsecp256k1 0.4 or newer.

## The authority key

`stratum_v2.authority_key_file` holds the authority secret. The gateway
creates it on first start (mode 0600) and prints the public key at startup
and on its dashboard: that is the key miners pin. Each SV2 thread signs a
certificate for its own static key and renews it at half of
`certificate_validity_hours`.

Whoever has this file can pose as the endpoint to every miner that pins its
key, and the only way out is giving every miner a new key. So:

- keep a copy off the server, so a lost server does not mean a new key for
  every miner;
- several gateways behind one name each need the same file, and each of
  them then holds the secret.

With #51 the secret leaves the server: `sv2_cert` issues each gateway a
bundle (its own static key and a certificate the authority signed
elsewhere), `stratum_v2.certificate_file` takes the place of
`authority_key_file`, a renewed bundle is taken without a restart, and
clients can trust the old and the new authority key while it changes. That
is the setup a pool should run.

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
		"authority_key_file": "/srv/datum/authority.key",
		"certificate_validity_hours": 24,
		"max_threads": 4,
		"max_clients_per_thread": 512,
		"max_clients": 2048,
		"max_channels_per_connection": 64,
		"require_address_usernames": true
	},
	"mining": { "pool_address": "<fallback payout address>", "coinbase_tag_secondary": "<your tag>" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": 7152, "admin_password": "..." },
	"logger": { "log_to_file": true, "log_file": "/srv/datum/datum.log", "log_level_file": 1 },
	"datum": { "pooled_mining_only": true, "pool_pass_full_users": true }
}
```

- `pool_pass_full_users` sends each miner's username to the pool as is, so
  a miner connecting as `bc1q...address.worker` is paid to that address.
  `require_address_usernames` refuses a channel, with `unknown-user`, whose
  username is not an address on the network of `mining.pool_address`; a
  public endpoint should turn it on.
- `pooled_mining_only` drops the miners when the pool is unreachable, so
  they fail over to their backup pool instead of mining solo.
- `max_clients` counts channels as well as connections: a proxy without
  channel aggregation opens one channel per miner.
- Keep V1 and the API on localhost unless they are meant to be public.

## Running it

A systemd unit, restarted when it exits, kept out of swap (a gateway whose
template store is swapped out stops answering the pool in time; see
`doc/RUNNING.md`):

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
protocol SV2, the key in the SV2 authority field, channel type extended
(`doc/BITAXE.md`). Say who runs the endpoint, and that miners can check
their address on the pool's dashboard: the operator of any endpoint sees
the shares it forwards.

## Checking it

- `sv2_miner_sim --host <name> --port 3336 --authority <key> --user <address> --jobs 1`
  completes the handshake, opens a channel and takes a job without
  submitting a share; with another key it must fail the certificate check.
- `tools/monitor/sv2_datum_monitor.py` shows the gateway, its miners and the
  pool's view of the payout address.
- Load tests run against the stand-in pool (`tests/fake_datum_pool.py`),
  never against a real pool.

## Limits today

- The authority secret sits on the gateway until #51.
- Miners choose nothing on a hosted endpoint: the template is the host's.
  Phase 2 of the integration plan (Job Declaration) lets miners bring their
  own.

## The instance at mineonsv2.hedwig.sh

- The gateway runs on a home server with the node on another machine; a
  Hetzner VPS holds the public address.
- haproxy on the VPS forwards port 3336 into a reverse SSH tunnel to the
  gateway, which listens on localhost only. Caddy on the same VPS serves the
  page at `https://mineonsv2.hedwig.sh`.
- The gateway is built from #51 and serves a certificate issued with
  `sv2_cert`, valid for 30 days; it holds no authority secret. Authority key
  `9au6wSs6v5TE3gK4eaoCYoa1rLyGF5vCkKv2qQzvk8ih5nhVerj`.
- Until the pool's go-ahead, haproxy accepts only known addresses.
