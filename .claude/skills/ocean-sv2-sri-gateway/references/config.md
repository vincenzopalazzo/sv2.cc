# Gateway configuration for OCEAN with Stratum V2

## datum_gateway_config.json

Fill in the `<...>` values. With the cookie file no RPC password exists; if
the node uses `rpcauth`/`rpcpassword` instead, replace `rpccookiefile` with
`rpcuser` and `rpcpassword` and keep the file mode 0600.

```json
{
	"bitcoind": {
		"rpccookiefile": "<datadir>/.cookie",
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
		"pool_address": "<the user's own bc1... address>",
		"coinbase_tag_primary": "<short tag>",
		"coinbase_tag_secondary": "<short tag>"
	},
	"api": {
		"listen_port": 7152,
		"admin_password": "<long random string>"
	},
	"logger": {
		"log_to_console": true,
		"log_level_console": 2
	},
	"datum": {
		"pooled_mining_only": true
	}
}
```

Why each part is there:

- **`bitcoind`**: `rpcurl` is the node's RPC port (mainnet default 8332;
  check `rpcport` in `bitcoin.conf`). The node writes a new cookie on each
  restart; the gateway rereads the file when a call comes back 401. The
  gateway's user needs read access to
  it (same user, or the node's group with `rpccookieperms=group`).
- **`stratum`**: the V1 listener, and also where difficulty, vardiff, idle
  timeouts and fingerprinting for **both** protocols live. In pooled mode
  OCEAN's minimum difficulty overrides a lower `vardiff_min`, so the value
  matters little here.
- **`stratum_v2`**: `listen_port: 0` would disable SV2. `listen_addr`
  (default all interfaces) can bind one LAN address. The key file is
  relative to the working directory: run the gateway from a fixed
  directory, or give an absolute path.
- **`mining.pool_address`**: required. In pooled mode it is only paid for
  blocks found while not connected to OCEAN, which `pooled_mining_only`
  prevents; it also takes miner usernames that start with `.` as workers.
- **`api`**: the dashboard and JSON API. Without `admin_password` the
  client lists and admin actions are off. Keep port 7152 on a trusted
  network.
- **`datum`**: with no `pool_host`, the defaults are OCEAN's DATUM server
  `datum-beta1.mine.ocean.xyz:28915` and its built-in public key.
  `pooled_mining_only: true` drops miners while OCEAN is unreachable, so
  they fail over to their fallback pool instead of mining solo. Usernames
  are passed to OCEAN as is (`pool_pass_full_users` defaults to true), so
  each miner's `user` is the address OCEAN credits.
- **Debug logging**: `log_level_console: 1` shows the SV2 setup and
  channel lines and OCEAN's MOTD and minimum difficulty; set it back to 2
  once things work.

## systemd unit

`/etc/systemd/system/datum-gateway.service`, with the gateway and its config
in `/var/lib/datum` (the authority key file is created there):

```ini
[Unit]
Description=DATUM Gateway (Stratum V2 on SRI) pooled to OCEAN
After=network-online.target bitcoind.service
Wants=network-online.target

[Service]
User=<user that can read the node's cookie>
WorkingDirectory=/var/lib/datum
ExecStart=/var/lib/datum/datum_gateway -c /var/lib/datum/datum_gateway_config.json
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Copy the built binary (`build/datum-sri/build/datum_gateway`) there. The
SRI build links the Rust code and its own libsecp256k1 statically: at run
time it needs the gateway's usual libraries (libcurl, jansson, libsodium,
libmicrohttpd) plus `libgcc_s`, and no libsecp256k1. Then `sudo systemctl daemon-reload && sudo
systemctl enable --now datum-gateway` and `journalctl -u datum-gateway -f`.

With `blocknotify=killall -USR1 datum_gateway` in `bitcoin.conf`, the node
signals the process by name; that works across users only if the node runs
as root or the same user. Otherwise use the HTTP form,
`blocknotify=wget -q -O /dev/null http://127.0.0.1:7152/NOTIFY`.

`datum_sv2_key.toml` is issued on another machine, the one that keeps the
authority key: `sv2_cert keygen` once (keep its `secret_key` there, backed
up), then `sv2_cert issue-certificate --valid-for 2592000 --toml
datum_sv2_key.toml` with `SV2_AUTHORITY_SECRET_KEY` set, and copy the file
to the gateway (mode 0600). Renew it before the 30 days end by moving a new
file into place; the gateway takes it within a minute. `datum/README.md`,
"Keys", has the details.
