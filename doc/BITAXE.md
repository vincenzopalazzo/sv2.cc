# Mining with a Bitaxe over Stratum V2

This guide connects a Bitaxe running ESP-Miner (AxeOS) to a DATUM Gateway
built with the Stratum V2 server from this repository. When it is done the
Bitaxe hashes on templates built by your own Bitcoin Core node, the
connection to the gateway is encrypted and the Bitaxe verifies the gateway's
identity with a pinned key.

Every setting below was taken from the ESP-Miner sources and from the
gateway code in `datum/`; the section on troubleshooting maps the exact
log lines each side prints.

## Prerequisites

- A Bitcoin Core node the gateway can reach over RPC, as for any DATUM
  Gateway install.
- DATUM Gateway built with `datum/build.sh` from this repository and
  running, with a `stratum_v2` section in its configuration. The stock
  OCEAN build has no Stratum V2 listener. `doc/RUNNING.md` covers that
  side end to end; the next section is the short version.
- A Bitaxe on an ESP-Miner release with Stratum V2 support. The pool
  settings page shows a **Protocol** selector with `SV2` when the firmware
  has it; older firmware only has Stratum V1 and needs an update first.
- Network access from the Bitaxe to the gateway's Stratum V2 port
  (23335 by default). The Stratum V1 port (23334) can stay open for other
  miners; the two servers run side by side.

## 1. Enable the Stratum V2 server in DATUM Gateway

Add a `stratum_v2` section to the gateway's configuration file. All keys
except the port and the key file have sensible defaults, so the minimum
is:

```json
"stratum_v2": {
	"listen_port": 23335,
	"active_static_key": "datum_sv2_key.toml"
}
```

The key file holds the static key and the certificate the gateway
presents, issued on the machine that keeps the authority key
(`datum/README.md`, "Keys"); the gateway never holds the authority
secret. Its `authority_public_key` is the key the Bitaxe pins.

The full set of keys, with defaults:

| Key | Default | Meaning |
|-----|---------|---------|
| `listen_addr` | `""` (all interfaces) | IP address to bind |
| `listen_port` | `23335` | TCP port; `0` disables the server |
| `max_clients_per_thread` | `128` | Connections per server thread |
| `max_threads` | `4` | Server threads |
| `max_clients` | `512` | Total connections before new ones are refused |
| `active_static_key` | `""` | Key file with the static key and certificate, read again within a minute when it changes |
| `static_private_key`, `certificate`, `authority_public_key` | `""` | The same three values inline, in place of the file |

Difficulty, vardiff, idle timeouts and miner fingerprinting are shared with
the Stratum V1 server and come from the existing `stratum` section. Nothing
there needs to change for a Bitaxe.

The authority key file is created on the first start if it does not exist,
with mode 0600. Keep it: the Bitaxe pins the matching public key, so a new
file means every miner has to be reconfigured. Back it up together with the
configuration file.

Start the gateway and look for these two lines in the log:

```
Stratum V2 authority public key: 9bDx7oC6aY3kZDkMHqA4dGgu3Yhw2G1QJtTXt1XBZYKm4MNFyZ
Stratum V2 Server Init complete. Authority key: 9bDx7oC6aY3kZDkMHqA4dGgu3Yhw2G1QJtTXt1XBZYKm4MNFyZ
```

The key is also shown in the **Stratum V2 Server Info** table on the
gateway dashboard. Copy it exactly; it is the value the Bitaxe needs. The
example above is illustrative, your gateway prints its own.

Open the port on any firewall between the Bitaxe and the gateway. The
protocol is encrypted end to end, so no TLS proxy or VPN is required for
the transport itself, although the usual advice about not exposing the
gateway to the internet still applies.

## 2. Configure the Bitaxe in AxeOS

Open the Bitaxe web interface, go to **Settings**, and edit the primary
pool (or the fallback pool, if you want Stratum V2 only as a backup):

| Field | Value |
|-------|-------|
| Protocol | `SV2` |
| Stratum URL | Gateway hostname or IP, without a scheme or port, for example `192.168.1.10` |
| Stratum Port | `23335`, or whatever `listen_port` you chose |
| Stratum User | Your Bitcoin address, optionally followed by `.` and a worker name, for example `bc1q....worker1` |
| Stratum Password | Anything, it is not used on SV2 (`x` is fine) |
| SV2 Channel Type | `extended` |
| SV2 Authority Pubkey | The base58 key printed by the gateway |
| SV2 Require Auth | On |

Notes on these values:

- **Stratum User.** The gateway treats the Stratum V2 user identity exactly
  like a Stratum V1 username. In non-pooled mode it must be a valid Bitcoin
  address; in pooled mode it is passed to the pool by the rules in the
  gateway's `doc/usernames.md`. A user starting with `.` is a worker name
  appended to the gateway's own `mining.pool_address`.
- **Channel type.** `extended` is the right choice. The gateway hands the
  Bitaxe the coinbase in two parts with 8 bytes of rollable extranonce,
  which is byte for byte what a Stratum V1 miner gets, so all the DATUM
  share and block handling applies unchanged. `standard` also works but the
  gateway then computes the merkle root for every share.
- **Authority key and Require Auth.** With the key set the Bitaxe checks
  the certificate the gateway presents during the handshake and refuses to
  mine on a gateway that does not hold the matching secret key. With
  **Require Auth** on, the Bitaxe also refuses to start without a key
  configured, which protects you from silently losing verification after a
  factory reset. Leaving the key empty still encrypts the connection, but
  the Bitaxe logs `No authority pubkey configured, server identity will not
  be verified`.

Save and restart the Bitaxe. Within a few seconds the pool status on the
Bitaxe home page should show the connection as up and the first job as
received.

### Setting the same thing through the Bitaxe API

The pool settings can be written without the UI. Replace the address and
key, and use `pools/0` for the primary pool or `pools/1` for the fallback:

```sh
curl -X PUT http://BITAXE-IP/api/system/pools/0 \
    -H 'Content-Type: application/json' \
    -d '{
        "stratumProtocol": "SV2",
        "stratumURL": "192.168.1.10",
        "stratumPort": 23335,
        "stratumUser": "bc1q....worker1",
        "stratumPassword": "x",
        "stratumV2ChannelType": "extended",
        "stratumV2AuthorityPubkey": "9bDx7oC6aY3kZDkMHqA4dGgu3Yhw2G1QJtTXt1XBZYKm4MNFyZ",
        "stratumV2RequireAuth": true
    }'
curl -X POST http://BITAXE-IP/api/system/restart
```

## 3. Check that it works

On the gateway:

- The **Clients** page of the dashboard lists the Bitaxe with a `v2`
  prefix, its user, difficulty and share counts. The **Stratum V2 Server
  Info** table on the home page counts connections and open channels and
  shows a hashrate estimate.
- With the log level at debug, the gateway prints a line for the setup
  and one for the channel:

```
SV2 SetupConnection from 192.168.1.50: vendor="bitaxe" firmware="v2.x.y" flags=0x4
SV2 extended channel 0000002a opened for bc1q....worker1 (192.168.1.50), diff 512
```

On the Bitaxe:

- The home page shows the pool as connected, a rising accepted share
  count, and the difficulty the gateway assigned. The starting difficulty
  comes from the hashrate the Bitaxe announces when it opens the channel
  and then follows the gateway's vardiff, so it settles at whatever the
  `stratum` section allows.
- The serial or web log shows the handshake completing, `SetupConnection`
  accepted, the channel opened and `NewExtendedMiningJob` arriving.

A block found by the Bitaxe goes the same way as a Stratum V1 block: the
gateway assembles and submits it to Bitcoin Core (and to the pool when in
pooled mode) and logs `BLOCK FOUND`.

## Mining on OCEAN

With the gateway in pooled mode (`doc/RUNNING.md`, "Pooled on OCEAN"), the
chain is:

    Bitaxe --Stratum V2--> DATUM Gateway --DATUM protocol--> OCEAN
                                 |
                                 +--RPC--> your Bitcoin Core node

Nothing on the Bitaxe changes: it still connects to the gateway over SV2
with the gateway's authority key. The gateway builds the template from your
node, takes the coinbase payouts from OCEAN, checks each share the Bitaxe
submits and forwards it to OCEAN over the DATUM protocol. Set **Stratum
User** to the Bitcoin address OCEAN should credit, optionally with a
`.worker` suffix; the gateway passes it to OCEAN as is.

Expect a higher difficulty than in solo mode. OCEAN sends the gateway a
minimum share difficulty (131072 in October 2026), and the Bitaxe's channel
opens at it. At about 1 TH/s that is one
accepted share every nine to ten minutes. The Bitaxe's own accepted share
count and the dashboard's DATUM accepted share count should rise together;
the DATUM count is the number of shares OCEAN accepted.

`tests/datum_pooled_end_to_end.sh` runs this whole chain on one machine, with
ESP-Miner's SV2 client code in place of the Bitaxe and a stand-in pool in
place of OCEAN; see `tests/bitaxe/README.md`.

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| Bitaxe logs `SV2 authentication required but no authority pubkey configured` | **Require Auth** is on but the key field is empty. Paste the key from the gateway log or dashboard, or turn Require Auth off. |
| Bitaxe logs `Noise handshake failed, reconnecting...` in a loop | The key on the Bitaxe does not match the gateway's authority key, or a different gateway answers on that port. Compare the key with the `Stratum V2 authority public key` line in the gateway log; the base58 string must match exactly. Also happens if the gateway's certificate is expired, which the gateway renews automatically, or if the two clocks differ by more than the certificate validity. |
| Bitaxe logs `Invalid decoded length (expected 38)` | The key was pasted incompletely or with extra characters. It is 50 to 52 base58 characters and the gateway prints it on one line. |
| Bitaxe reconnects immediately after the handshake with no job | The gateway refused `SetupConnection` (it needs version rolling, which the Bitaxe always requests) or the gateway has no job yet because Bitcoin Core is still syncing or the RPC connection is down. Check the gateway log for its Bitcoin Core status. |
| Bitaxe logs `OpenChannel rejected by pool` | The user identity was empty or the gateway is at `max_clients`. With the gateway at debug level the rejection reason is logged next to `sv2_open_channel`. |
| Connection refused or timeout | `listen_port` is 0, `listen_addr` binds an interface the Bitaxe cannot reach, or a firewall blocks the port. Verify with `nc -vz GATEWAY 23335` from a machine on the Bitaxe's network. |
| Shares rejected as stale after every block | Normal for one or two shares at each block change. If it persists, the network path between the Bitaxe and the gateway is slow; the gateway sends the new block's job before the full template like Stratum V1 does. |
| Gateway logs `Kicking SV2 client ... for being idle` | The connection did not finish `SetupConnection` within `stratum.idle_timeout_no_subscribe` seconds, or finished it but opened no channel within `stratum.idle_timeout_no_shares`. Usually the Bitaxe was mid-restart; if it repeats, capture the Bitaxe log around the `SetupConnection.Success`. |
| Difficulty stuck at 131072 and shares come minutes apart on OCEAN | Normal: that is OCEAN's minimum share difficulty, which the gateway applies to every channel in pooled mode. See "Mining on OCEAN". |
| Bitaxe disconnected while the gateway logs DATUM connection errors | With `datum.pooled_mining_only` on, the gateway drops its miners while OCEAN is unreachable so they fail over to their fallback pool. AxeOS 2.14 then stays on the fallback until it restarts, even once the gateway is back on OCEAN: restart it from the web UI or with `curl -X POST http://BITAXE/api/system/restart`. The gateway also loses OCEAN when it cannot fetch templates for 60 s (no new work, so the pool sends nothing back): check the node first. |
| Gateway refuses to start with `authority_key_file and certificate_validity_hours are not accepted` after an upgrade | The gateway no longer holds the authority secret. Issue a key file with that same key (`SV2_AUTHORITY_SECRET_KEY` set to the old file's 64 hex digits, `datum/README.md`, "Keys"), keep the old file off the gateway, and set `active_static_key`; the Bitaxes keep their configuration. |
| Bitaxe fails the handshake with `certificate rejected` | The certificate ran out, or the Bitaxe's clock is outside its window (the gateway warns as the end nears). Issue and move a renewed key file into place; check the Bitaxe's time. |

Two limits of the Bitaxe firmware are handled on the gateway side and need
no configuration: ESP-Miner drops the connection on any frame larger than
its receive buffer, 2 KB up to version 2.14 and 8 KB from 2.15, and does not
say which version it runs, so the gateway gives any client announcing itself
as `bitaxe` DATUM's 500 byte coinbase, whose largest job stays under 2 KB
(with the 2.25 KB coinbase, OCEAN's jobs reached 2237 bytes and a Bitaxe on
2.14.2 reconnected every two seconds). It is also laid out the way AxeOS
reads the payouts it shows: DATUM's 755 byte coinbase, the V1 default,
carries the extranonce in an output, and AxeOS showed no payouts on it
(`Coinbase outputs: 0` in its log). And the Bitaxe's
extended channel asks for at least 2 bytes of rollable extranonce, which
the gateway's 8 bytes cover.

## Switching back to Stratum V1

Set **Protocol** to `Stratum V1`, port `23334` (or the gateway's
`stratum.listen_port`) and leave the SV2 fields as they are; they are
ignored on V1. The gateway's Stratum V1 listener is unaffected by the
`stratum_v2` section.
