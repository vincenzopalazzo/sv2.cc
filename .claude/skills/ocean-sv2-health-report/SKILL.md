---
name: ocean-sv2-health-report
description: Read-only health check of a running DATUM Gateway mining setup (Bitcoin node, gateway with its Stratum V1/V2 servers, the DATUM connection to OCEAN, and Bitaxe or other AxeOS miners), written up as a Markdown report with a verdict per component and the fixes to make. Use this whenever someone asks whether their DATUM/OCEAN/SV2 mining setup is working, wants a status or health report of their gateway or Bitaxe, asks why shares aren't showing on OCEAN, wants to check a setup after installing it, or says "evaluate my setup", "check my miner", "is my gateway OK", even if they don't say "report".
---

# Health report for a DATUM Gateway setup mining on OCEAN

This skill looks at a running setup and writes down what it finds. It
never changes anything: no restarts, no miner settings, no config edits, no
RPC calls that write. The point is a trustworthy picture the user can act on
(or hand to someone else), so if a check needs a change to run, say so in
the report instead of making the change.

    miner(s) --SV1/SV2--> DATUM Gateway --DATUM--> OCEAN
                              |
                              +--RPC--> Bitcoin node

`scripts/health.py` (Python 3 standard library) collects everything and
runs the checks; you turn its draft into the final report.

## 1. Collect the inputs

Ask for what you don't know; don't scan networks to find miners. The
easiest case is running on the gateway's own machine with its config file:
`--config` then supplies the API address, node RPC URL and credentials
(cookie or user/password), the admin password for the client lists and the
log file, all read in memory and never written out.

| Input | Flag | Where it comes from |
|-------|------|---------------------|
| Gateway config | `--config /path/datum_gateway_config.json` | The `-c` argument of the running gateway (`ps -o args= -C datum_gateway`), or `datum_gateway_config.json` in its working directory. |
| Gateway host checks | `--local --unit datum-gateway` | On the gateway's machine: process, RSS, SV2 backend (SRI or sv2.cc C), systemd restarts, last hour of logs. Several gateways on one host are told apart by their config file. |
| Miners | `--miner http://MINER-IP` (repeat) | AxeOS web address of each miner. |
| Address miners use for the gateway | `--gateway-host 192.168.1.10` | Taken from the config's `listen_addr` when set; otherwise ask. Lets the script check each miner points at this gateway. |
| OCEAN account | `--ocean-address bc1q...` | Defaults to the addresses the miners mine to. Uses OCEAN's public API. |

Without the config (running elsewhere, or the user would rather not), pass
`--gateway-api http://HOST:7152`, `--node-rpc URL` with `--node-cookie
FILE` or `--node-auth-env VAR` (`user:password` in that variable), and
`--admin-password-env VAR` for the client lists; have the user export
those variables themselves (`read -s VAR; export VAR`). Never put a
password or cookie on the command line or in the report.

## 2. Run the collector

Run it where the node RPC and the gateway API are reachable, usually on
the gateway host itself; it can be piped through ssh without copying it:

```sh
ssh user@gateway-host 'python3 - --config /var/lib/datum/datum_gateway_config.json \
    --local --unit datum-gateway --miner http://192.168.1.50 \
    --json /tmp/health.json --md /tmp/health.md' < scripts/health.py
scp user@gateway-host:/tmp/health.json user@gateway-host:/tmp/health.md reports/
```

It prints `overall OK|WARN|FAIL` and exits 0, 1 or 2 accordingly. A
source that can't be reached becomes a FAIL or WARN check rather than an
error, so a partial picture still comes out; say in the report which
sources were not checked and why.

## 3. Write the report

Start from the Markdown draft. It already has the verdict, the check table
and the data sections; it leaves two places for you, marked with HTML
comments:

- **Summary** (top): two to four sentences answering the question the user
  actually has: *is this setup earning on OCEAN through the gateway, and
  what needs attention first?* Lead with the answer.
- **What to do** (bottom): one item per WARN or FAIL, most important first,
  each with the concrete fix (the command, the setting, the person to ask).
  If everything is fine, write "Nothing needed."

Read `references/interpreting.md` before writing: it explains the checks
that look alarming but aren't (long gaps between shares at OCEAN's
difficulty, AxeOS share counters resetting, the one-block job race) and
the ones that matter more than they look (a miner silently on its
fallback pool, a mismatched authority key, a node still in IBD). Getting
those right is most of the value of the report.

Keep the check table and data sections as the script wrote them; fix only
what is factually wrong, and if you do, say why. Remove the HTML comment
markers once filled. Save the result as
`reports/health-<YYYYMMDD-HHMM>.md` (or where the user asks), keep the JSON
next to it, and tell the user the verdict and the top action in the chat.

If the user wants to share it, offer to publish the report as an artifact.

## When the setup is not the one this expects

- **No Stratum V2** (stock gateway): the SV2 checks report it as disabled
  or missing; that's a finding, not an error.
- **Solo mode** (`Non-Pooled Mode and Ready`): skip the OCEAN section and
  say the gateway is not pooled.
- **Miners that aren't AxeOS** (S19, Avalon, ...): there is no common API;
  rely on the gateway's client list (needs the admin password) and OCEAN's
  worker list, and note that the miner itself was not checked.
- **Several gateways**: run the collector once per gateway and write one
  report with a section per gateway.
