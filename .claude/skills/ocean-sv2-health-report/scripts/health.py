#!/usr/bin/env python3
"""Read-only health check of a DATUM Gateway mining setup, as JSON and Markdown.

    health.py --gateway-api http://GW:7152 [--gateway-host 192.168.1.10]
              [--admin-password-env DATUM_ADMIN_PASSWORD]
              [--node-rpc http://127.0.0.1:8332 --node-cookie ~/.bitcoin/.cookie | --node-auth-env BTC_RPC_AUTH]
              [--miner http://192.168.1.50 ...] [--ocean-address bc1q... ...]
              [--local [--unit datum-gateway | --log-file PATH]]
              --json health.json --md health.md

Every source is optional except the gateway API; whatever is given is read
with GET requests or read-only RPC calls only. Secrets (cookie, RPC
password, API admin password) are read from files or environment variables
and never written to the output. Standard library only.
"""

import argparse
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NOW = time.time()
OK, INFO, WARN, FAIL = "ok", "info", "warn", "fail"
RANK = {OK: 0, INFO: 0, WARN: 1, FAIL: 2}
TWO32 = 4294967296


class Report:
    def __init__(self):
        self.checks = []
        self.data = {}

    def check(self, component, name, status, detail):
        self.checks.append({"component": component, "check": name, "status": status, "detail": detail})

    def overall(self):
        worst = max((RANK[c["status"]] for c in self.checks), default=0)
        return {0: OK, 1: WARN, 2: FAIL}[worst]


def http_json(url, timeout=15, auth=None):
    req = urllib.request.Request(url, headers={"User-Agent": "datum-health/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code != 401 or not auth:
            raise
        challenge = e.headers.get_all("WWW-Authenticate") or []
    # The gateway (libmicrohttpd) asks for SHA-256 digest auth, which urllib's
    # digest handler does not implement, so answer the challenge here (RFC 7616).
    req.add_header("Authorization", digest_header(url, "GET", auth[0], auth[1], challenge))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def digest_header(url, method, user, password, challenges):
    import hashlib
    import secrets
    params, algo = None, None
    for ch in challenges:
        if not ch.lower().startswith("digest "):
            continue
        p = dict((k.lower(), v.strip('"')) for k, v in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', ch[7:]))
        a = p.get("algorithm", "MD5").upper()
        if a in ("SHA-256", "MD5") and (params is None or a == "SHA-256"):
            params, algo = p, a
    if params is None:
        raise RuntimeError(f"no supported digest challenge in {challenges}")
    h = (lambda s: hashlib.sha256(s.encode()).hexdigest()) if algo == "SHA-256" else (lambda s: hashlib.md5(s.encode()).hexdigest())
    uri = urllib.parse.urlsplit(url).path or "/"
    ha1 = h(f"{user}:{params['realm']}:{password}")
    ha2 = h(f"{method}:{uri}")
    cnonce, nc = secrets.token_hex(8), "00000001"
    fields = [f'username="{user}"', f'realm="{params["realm"]}"', f'nonce="{params["nonce"]}"', f'uri="{uri}"',
              f"algorithm={algo}"]
    if "auth" in params.get("qop", "").split(","):
        resp = h(f"{ha1}:{params['nonce']}:{nc}:{cnonce}:auth:{ha2}")
        fields += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
    else:
        resp = h(f"{ha1}:{params['nonce']}:{ha2}")
    fields.append(f'response="{resp}"')
    if "opaque" in params:
        fields.append(f'opaque="{params["opaque"]}"')
    return "Digest " + ", ".join(fields)


def ago(seconds):
    if seconds is None:
        return "never"
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} d"


def expected_share_seconds(difficulty, hashrate_hs):
    if not difficulty or not hashrate_hs:
        return None
    return float(difficulty) * TWO32 / float(hashrate_hs)


# --- node -----------------------------------------------------------------

def load_config(a, rep):
    """Fill in what the gateway's own config file says, keeping secrets in memory only."""
    path = os.path.realpath(os.path.expanduser(a.config))
    with open(path) as f:
        c = json.load(f)
    a.config = path
    api, b = c.get("api", {}), c.get("bitcoind", {})
    v1, v2, dt = c.get("stratum", {}), c.get("stratum_v2", {}), c.get("datum", {})
    if not a.gateway_api:
        a.gateway_api = f"http://{api.get('listen_addr') or '127.0.0.1'}:{api.get('listen_port', 7152)}"
    if not a.gateway_host:
        a.gateway_host = v2.get("listen_addr") or v1.get("listen_addr") or None
    if not a.node_rpc and b.get("rpcurl"):
        a.node_rpc = b["rpcurl"]
    if not (a.node_cookie or a.node_auth_env):
        if b.get("rpccookiefile"):
            a.node_cookie = b["rpccookiefile"]
        elif b.get("rpcuser"):
            a.secret_node_auth = f"{b['rpcuser']}:{b.get('rpcpassword', '')}"
    if not a.admin_password_env and api.get("admin_password"):
        a.secret_admin_password = api["admin_password"]
    logger = c.get("logger", {})
    if not a.log_file and logger.get("log_to_file") and logger.get("log_file"):
        a.log_file = logger["log_file"]
    rep.data["config"] = {
        "path": path, "api": a.gateway_api, "node_rpc": a.node_rpc,
        "node_auth": "cookie" if a.node_cookie else ("user/password" if getattr(a, "secret_node_auth", None) else "none"),
        "v1_port": v1.get("listen_port", 23334), "v2_port": v2.get("listen_port"),
        "pool_host": dt.get("pool_host", "(default: OCEAN)") or "(none: solo)", "pooled_mining_only": dt.get("pooled_mining_only", True),
        "pool_address_set": bool(c.get("mining", {}).get("pool_address")),
        "admin_password_set": bool(api.get("admin_password")),
    }


def node_auth(a):
    if getattr(a, "secret_node_auth", None):
        return a.secret_node_auth
    if a.node_cookie:
        with open(os.path.expanduser(a.node_cookie)) as f:
            return f.read().strip()
    if a.node_auth_env:
        v = os.environ.get(a.node_auth_env, "")
        if not v:
            raise RuntimeError(f"environment variable {a.node_auth_env} is empty")
        return v
    raise RuntimeError("no node credentials (--node-cookie or --node-auth-env)")


def rpc(a, method, params=None):
    body = json.dumps({"jsonrpc": "1.0", "id": "health", "method": method, "params": params or []}).encode()
    req = urllib.request.Request(a.node_rpc, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Basic " + base64.b64encode(node_auth(a).encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise RuntimeError("RPC authentication failed (401)") from None
        out = json.loads(e.read() or b"{}")
    if out.get("error"):
        raise RuntimeError(out["error"].get("message", str(out["error"])))
    return out["result"]


def check_node(a, rep):
    C = "node"
    try:
        bci = rpc(a, "getblockchaininfo")
        net = rpc(a, "getnetworkinfo")
        hdr = rpc(a, "getblockheader", [bci["bestblockhash"]])
    except Exception as e:  # noqa: BLE001 - reported, not raised
        rep.check(C, "RPC reachable", FAIL, f"{a.node_rpc}: {e}")
        return None
    try:
        cs = rpc(a, "getchainstates")
    except Exception:  # noqa: BLE001 - older Core has no getchainstates
        cs = None
    tip_age = NOW - hdr["time"]
    node = {
        "chain": bci["chain"], "blocks": bci["blocks"], "headers": bci["headers"],
        "ibd": bci["initialblockdownload"], "verificationprogress": bci["verificationprogress"],
        "pruned": bci.get("pruned"), "tip_age_s": int(tip_age), "tip_hash": bci["bestblockhash"],
        "version": net.get("subversion"), "connections": net.get("connections"),
        "connections_in": net.get("connections_in"), "connections_out": net.get("connections_out"),
        "networkactive": net.get("networkactive"),
        "chainstates": [{"blocks": c.get("blocks"), "snapshot": bool(c.get("snapshot_blockhash")),
                         "validated": c.get("validated")} for c in (cs or {}).get("chainstates", [])],
    }
    rep.data["node"] = node
    rep.check(C, "RPC reachable", OK, f"{node['version']} on {node['chain']}")
    if node["chain"] != "main":
        rep.check(C, "mainnet", WARN, f"chain is {node['chain']}; OCEAN pays only for mainnet work")
    if node["ibd"]:
        rep.check(C, "synced", FAIL, f"initial block download, {node['blocks']} of {node['headers']} headers "
                  f"({node['verificationprogress'] * 100:.2f}%): getblocktemplate refuses until it ends")
    elif node["headers"] - node["blocks"] > 2:
        rep.check(C, "synced", WARN, f"{node['headers'] - node['blocks']} blocks behind its headers")
    else:
        rep.check(C, "synced", OK, f"height {node['blocks']}, headers {node['headers']}")
    if tip_age < 0:
        rep.check(C, "tip age", OK if tip_age > -7200 else WARN,
                  f"last block's timestamp is {ago(-tip_age)} in the future (allowed up to 2 h; common on testnets)")
    elif tip_age > 5400:
        rep.check(C, "tip age", WARN, f"last block {ago(tip_age)} ago (unusual but possible; check peers if it persists)")
    else:
        rep.check(C, "tip age", OK, f"last block {ago(tip_age)} ago")
    if not node["networkactive"]:
        rep.check(C, "peers", FAIL, "network activity is off (setnetworkactive false)")
    elif not node["connections"]:
        rep.check(C, "peers", FAIL, "no peers")
    elif node["connections"] < 4:
        rep.check(C, "peers", WARN, f"only {node['connections']} peers")
    else:
        rep.check(C, "peers", OK, f"{node['connections']} peers ({node['connections_out']} out, {node['connections_in']} in)")
    if len(node["chainstates"]) > 1:
        rep.check(C, "assumeutxo", INFO, "snapshot chainstate active; the background chainstate is still validating "
                  + str([c["blocks"] for c in node["chainstates"]]))
    warnings = net.get("warnings") or bci.get("warnings")
    if warnings and warnings != [""]:
        rep.check(C, "warnings", WARN, str(warnings)[:300])
    return node


# --- gateway --------------------------------------------------------------

def check_gateway(a, rep, node):
    C = "gateway"
    base = a.gateway_api.rstrip("/")
    gw = {}
    try:
        gw["datum"] = http_json(base + "/v1/decentralized_client_stats")
    except Exception as e:  # noqa: BLE001
        hint = "" if a.config else " (if the gateway runs, api.listen_addr may bind another address: pass --config)"
        rep.check(C, "API reachable", FAIL, f"{base}: {e}{hint}")
        return None
    rep.check(C, "API reachable", OK, base)
    for key, path in (("v1", "/v1/stratum_server_info"), ("v2", "/v1/stratum_v2_server_info"),
                      ("job", "/v1/current_stratum_job")):
        try:
            gw[key] = http_json(base + path)
        except Exception as e:  # noqa: BLE001
            gw[key] = {"error": str(e)}
    pw = os.environ.get(a.admin_password_env, "") if a.admin_password_env else getattr(a, "secret_admin_password", "")
    if pw:
        for key, path in (("clients_v1", "/v1/stratum_client_list"), ("clients_v2", "/v1/stratum_v2_client_list")):
            try:
                gw[key] = http_json(base + path, auth=("admin", pw))
            except Exception as e:  # noqa: BLE001
                gw[key] = {"error": str(e)}
    rep.data["gateway"] = gw

    d = gw["datum"]
    ready = d.get("ready", "?")
    pool = d.get("poolHost", "N/A")
    if ready == "Ready":
        rep.check(C, "ready", OK, f"pooled on {pool}, up {ago(d.get('uptime'))}")
    elif ready.startswith("Non-Pooled"):
        rep.check(C, "ready", WARN, f"{ready}: not mining for a pool (poolHost {pool})")
    else:
        rep.check(C, "ready", FAIL, f"{ready} (poolHost {pool})")
    if "ocean" not in pool.lower() and pool != "N/A":
        rep.check(C, "pool", INFO, f"pool is {pool}, not OCEAN")
    acc, rej = d.get("acceptedShares", 0), d.get("rejectedShares", 0)
    if pool == "N/A":
        pass  # solo: nothing goes to a pool
    elif acc + rej:
        share = rej / (acc + rej) * 100
        rep.check(C, "pool share acceptance", WARN if share > 2 else OK,
                  f"{acc} accepted, {rej} rejected by the pool ({share:.1f}% rejected) since start; min diff {d.get('poolMinDiff')}")
    else:
        rep.check(C, "pool share acceptance", INFO,
                  f"no share sent to the pool yet in {ago(d.get('uptime'))} of uptime; min diff {d.get('poolMinDiff')}")

    v2 = gw.get("v2", {})
    if "error" in v2:
        rep.check(C, "SV2 server", WARN, f"no /v1/stratum_v2_server_info ({v2['error']}): not a Stratum V2 build?")
    elif not v2.get("enabled"):
        rep.check(C, "SV2 server", WARN, "Stratum V2 is disabled (listen_port 0)")
    elif not v2.get("listening"):
        rep.check(C, "SV2 server", FAIL, f"enabled on port {v2.get('listenPort')} but not listening")
    else:
        rep.check(C, "SV2 server", OK, f"port {v2.get('listenPort')}, {v2.get('totalConnections')} connections, "
                  f"{v2.get('totalChannels')} channels, ~{v2.get('estimatedHashrate') or 0:.3f} TH/s")
    v1 = gw.get("v1", {})
    if "error" not in v1:
        rep.check(C, "V1 server", INFO, f"{v1.get('totalConnections')} connections, "
                  f"{v1.get('totalWorkSubscriptions')} subscriptions, ~{v1.get('estimatedHashrate') or 0:.3f} TH/s")

    job = gw.get("job", {})
    if "error" in job or "block_height" not in job:
        rep.check(C, "current job", FAIL if ready == "Ready" else WARN, f"no current job: {job.get('error', job)}")
    elif node:
        want = node["blocks"] + 1
        if job["block_height"] == want:
            rep.check(C, "current job", OK, f"job for height {job['block_height']} on the node's tip")
        else:
            rep.check(C, "current job", WARN if abs(job["block_height"] - want) <= 1 else FAIL,
                      f"job for height {job['block_height']}, node tip + 1 is {want} "
                      "(one block apart can be a race; more means stale templates or a different node)")
    else:
        rep.check(C, "current job", INFO, f"job for height {job['block_height']} (no node RPC to compare)")

    for key in ("clients_v1", "clients_v2"):
        lst = gw.get(key)
        if not lst or "error" in lst:
            if lst and "error" in lst:
                rep.check(C, f"{key} list", WARN, f"admin endpoint failed: {lst['error']}")
            continue
        for thread in lst.values():
            for c in thread.values():
                if not c.get("subscribed"):
                    continue
                who = f"{key[-2:]} {c.get('auth_username')} ({c.get('remote_host')}, {c.get('useragent') or 'no agent'})"
                rp = c.get("rejected_percentage") or 0
                st = WARN if rp > 2 else OK
                rep.check(C, "client", st, f"{who}: diff {c.get('vdiff')}, {c.get('accepted_count')} accepted / "
                          f"{c.get('rejected_count')} rejected ({rp:.1f}%), last share "
                          f"{'none yet' if c.get('last_share', -1) < 0 else ago(c.get('last_share')) + ' ago'}, "
                          f"connected {ago(c.get('sid_time'))}")
    return gw


def check_local(a, rep):
    C = "gateway host"
    loc = {}
    procs = gateway_processes()
    loc["all_gateways"] = procs
    pids = [p["pid"] for p in procs]
    if a.config:
        # the gateway this report is about: started with this config, or from its directory without -c
        pids = [p["pid"] for p in procs if p["config"] == a.config]
    if len(procs) > 1:
        rep.check(C, "other gateways", INFO, "; ".join(f"pid {p['pid']}: {p['config']}" for p in procs))
    if not pids:
        rep.check(C, "process", FAIL, "no datum_gateway process on this host"
                  + (f" started with {a.config}" if a.config else ""))
    else:
        pid = pids[0]
        loc["pid"] = pid
        try:
            with open(f"/proc/{pid}/status") as f:
                rss = next((l.split()[1] for l in f if l.startswith("VmRSS:")), "0")
            loc["rss_mb"] = int(rss) // 1024
            exe = os.readlink(f"/proc/{pid}/exe")
            loc["exe"] = exe
            loc["backend"] = detect_backend(exe)
        except OSError as e:
            loc["error"] = str(e)
        rep.check(C, "process", OK if len(pids) == 1 else WARN,
                  f"pid {pid}, RSS {loc.get('rss_mb', '?')} MB, {loc.get('exe', '?')}"
                  + ("" if len(pids) == 1 else f" ({len(pids)} gateways share one configuration: {pids})"))
        if loc.get("backend"):
            rep.check(C, "SV2 backend", INFO, loc["backend"])
    if a.unit and shutil.which("systemctl"):
        out = subprocess.run(["systemctl", "show", a.unit, "-p", "ActiveState,SubState,NRestarts,ActiveEnterTimestamp"],
                             capture_output=True, text=True).stdout
        props = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        loc["unit"] = props
        restarts = int(props.get("NRestarts", "0") or 0)
        st = OK if props.get("ActiveState") == "active" and restarts == 0 else WARN
        if props.get("ActiveState") != "active":
            st = FAIL
        rep.check(C, f"unit {a.unit}", st, f"{props.get('ActiveState')}/{props.get('SubState')} since "
                  f"{props.get('ActiveEnterTimestamp')}, {restarts} restarts")
    lines = read_log(a)
    if lines is None:
        rep.check(C, "log", INFO, "not checked (no --unit, and no log file configured)")
    else:
        loc["log"] = summarize_log(lines)
        s = loc["log"]
        st = WARN if s["errors"] or s["pool_disconnects"] else OK
        rep.check(C, "log (last hour)", st, f"{s['lines']} lines, {s['errors']} errors, {s['warnings']} warnings, "
                  f"{s['pool_disconnects']} pool connection problems, {s['blocks_found']} blocks found")
    rep.data["local"] = loc


def gateway_processes():
    """Every datum_gateway on this host with the config file it was started with."""
    out = []
    if not shutil.which("pgrep"):
        return out
    for p in subprocess.run(["pgrep", "-x", "datum_gateway"], capture_output=True, text=True).stdout.split():
        pid = int(p)
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = [x.decode(errors="replace") for x in f.read().split(b"\0") if x]
            cwd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            continue
        cfg = "datum_gateway_config.json"
        for i, arg in enumerate(argv):
            if arg in ("-c", "--config") and i + 1 < len(argv):
                cfg = argv[i + 1]
            elif arg.startswith("--config="):
                cfg = arg.split("=", 1)[1]
        out.append({"pid": pid, "config": os.path.realpath(os.path.join(cwd, cfg))})
    return out


def detect_backend(exe):
    try:
        ldd = subprocess.run(["ldd", exe], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        ldd = ""
    if "libsecp256k1" in ldd:
        return "sv2.cc C (links libsecp256k1)"
    # the sri-capi symbols, or the SRI crates' source paths in Rust panic locations
    try:
        hits = subprocess.run(["grep", "-a", "-c", "-E", "sv2_sri_noise|noise.sv2", exe],
                              capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        hits = "0"
    if hits and hits != "0":
        return "SRI crates via sri-capi (SV2_BACKEND=sri)"
    return "unknown (no libsecp256k1 and no SRI crates found: a gateway without Stratum V2?)"


def read_log(a):
    try:
        if a.unit and shutil.which("journalctl"):
            r = subprocess.run(["journalctl", "-u", a.unit, "--since", "-1h", "-o", "cat", "--no-pager", "-q"],
                               capture_output=True, text=True, timeout=60)
            if r.returncode == 0 and r.stdout:
                return r.stdout.splitlines()
        if a.log_file:
            with open(a.log_file, errors="replace") as f:
                return f.readlines()[-20000:]
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


# What datum_protocol.c logs when the connection to the pool breaks or stalls
POOL_TROUBLE = re.compile(r"getaddrinfo:|connect\(\.\.\.\) error|Connection timed out!|No data received from server"
                          r"|No share acceptance response|Socket error|Socket hangup")


def summarize_log(lines):
    s = {"lines": len(lines), "errors": 0, "warnings": 0, "pool_disconnects": 0, "blocks_found": 0, "samples": []}
    for l in lines:
        u = l.upper()
        if "ERROR" in u or "FATAL" in u:
            s["errors"] += 1
            if len(s["samples"]) < 8:
                s["samples"].append(l.strip()[:200])
        elif "WARN" in u:
            s["warnings"] += 1
        if POOL_TROUBLE.search(l):
            s["pool_disconnects"] += 1
        if "BLOCK FOUND" in u:
            s["blocks_found"] += 1
    return s


# --- miners ---------------------------------------------------------------

def check_miner(a, rep, url, gw):
    C = "miner"
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        d = http_json(url.rstrip("/") + "/api/system/info", timeout=10)
    except Exception as e:  # noqa: BLE001
        rep.check(C, url, FAIL, f"unreachable: {e}")
        return None
    name = d.get("hostname", url)
    hr_gh = d.get("hashRate_1h") or d.get("hashRate") or 0
    m = {
        "url": url, "hostname": name, "model": d.get("ASICModel"), "firmware": d.get("version"),
        "protocol": d.get("stratumProtocol", "SV1"), "primary": f"{d.get('stratumURL')}:{d.get('stratumPort')}",
        "user": d.get("stratumUser"), "on_fallback": bool(d.get("isUsingFallbackStratum")),
        "fallback": f"{d.get('fallbackStratumURL')}:{d.get('fallbackStratumPort')}",
        "hashrate_ghs_1h": hr_gh, "expected_ghs": d.get("expectedHashrate"),
        "pool_difficulty": d.get("poolDifficulty"), "shares_accepted": d.get("sharesAccepted"),
        "shares_rejected": d.get("sharesRejected"), "rejected_reasons": d.get("sharesRejectedReasons"),
        "temp": d.get("temp"), "vr_temp": d.get("vrTemp"), "overheat": d.get("overheat_mode"),
        "uptime_s": d.get("uptimeSeconds"), "block_height": d.get("blockHeight"),
        "wifi_rssi": d.get("wifiRSSI"), "response_ms": d.get("responseTime"),
        "authority_key": d.get("stratumV2AuthorityPubkey"),
    }
    exp = expected_share_seconds(m["pool_difficulty"], hr_gh * 1e9)
    m["expected_share_s"] = int(exp) if exp else None
    label = f"{name} ({m['model']}, {m['firmware']})"
    if not hr_gh:
        rep.check(C, f"{name} hashing", FAIL, f"{label}: no hashrate (power fault, ASIC off or just restarted)")
    else:
        low = m["expected_ghs"] and hr_gh < 0.8 * float(m["expected_ghs"])
        rep.check(C, f"{name} hashing", WARN if low else OK,
                  f"{label}: {hr_gh:.1f} GH/s over 1 h (AxeOS expects {float(m['expected_ghs'] or 0):.1f} at its frequency), up {ago(m['uptime_s'])}")
    if m["on_fallback"]:
        rep.check(C, f"{name} pool", WARN, f"on its FALLBACK pool {m['fallback']}: not mining through the primary {m['primary']}")
    else:
        rep.check(C, f"{name} pool", OK, f"primary {m['protocol']} {m['primary']} as {m['user']}")
    v2 = (gw or {}).get("v2", {})
    if m["protocol"] == "SV2" and v2.get("authorityPubKey"):
        if m["authority_key"] != v2["authorityPubKey"]:
            rep.check(C, f"{name} authority key", FAIL, "pinned key differs from the gateway's authority key: the handshake fails")
        else:
            rep.check(C, f"{name} authority key", OK, "matches the gateway")
    if a.gateway_host and m["protocol"] == "SV2" and not m["on_fallback"]:
        port = v2.get("listenPort")
        if d.get("stratumURL") != a.gateway_host or (port and d.get("stratumPort") != port):
            rep.check(C, f"{name} target", WARN, f"primary is {m['primary']}, the gateway is {a.gateway_host}:{port}")
    if m["overheat"]:
        rep.check(C, f"{name} temperature", FAIL, f"overheat mode on (chip {m['temp']} C, VR {m['vr_temp']} C)")
    else:
        rep.check(C, f"{name} temperature", INFO, f"chip {m['temp']} C, VR {m['vr_temp']} C")
    node = rep.data.get("node")
    if node and m["block_height"] and not m["on_fallback"] and m["block_height"] < node["blocks"]:
        rep.check(C, f"{name} job height", WARN, f"working on height {m['block_height']}, node tip is {node['blocks']}")
    acc, rej = m["shares_accepted"] or 0, m["shares_rejected"] or 0
    rep.check(C, f"{name} shares", WARN if rej and rej / max(acc + rej, 1) > 0.02 else INFO,
              f"{acc} accepted, {rej} rejected since the last restart or pool switch"
              + (f"; reasons {m['rejected_reasons']}" if m["rejected_reasons"] else "")
              + (f"; at difficulty {m['pool_difficulty']} one share is expected every {ago(exp)}" if exp else ""))
    return m


# --- OCEAN ----------------------------------------------------------------

def check_ocean(rep, address, miners):
    C = "OCEAN"
    base = "https://api.ocean.xyz/v1"
    try:
        full = http_json(f"{base}/userinfo_full/{urllib.parse.quote(address)}")["result"]
        hr = http_json(f"{base}/user_hashrate/{urllib.parse.quote(address)}")["result"]
    except Exception as e:  # noqa: BLE001
        rep.check(C, address[:14] + "...", WARN, f"api.ocean.xyz unreachable or unknown address: {e}")
        return None
    workers = {}
    for w in full.get("workers", []):
        workers.update(w)
    o = {"address": address, "workers": {}, "hashrate": {k: int(v) for k, v in hr.items() if k.startswith("hashrate_")},
         "last_share_ts": int(hr.get("lastest_share_ts") or 0), "unpaid": full.get("user_full", {}).get("unpaid")}
    for wname, w in workers.items():
        ts = int(w.get("lastest_share_ts") or 0)
        o["workers"][wname] = {"last_share_age_s": int(NOW - ts) if ts else None,
                               "hashrate_300s": int(w.get("hashrate_300s") or 0),
                               "shares_in_tides": w.get("shares_in_tides")}
    last = o["last_share_ts"]
    rep.check(C, address[:14] + "...", INFO,
              f"24 h {o['hashrate'].get('hashrate_86400s', 0) / 1e9:.1f} GH/s, 3 h {o['hashrate'].get('hashrate_10800s', 0) / 1e9:.1f} GH/s, "
              f"last share {ago(NOW - last) + ' ago' if last else 'never'}, unpaid {o['unpaid']} BTC")
    for m in miners:
        if not m or not m.get("user") or not m["user"].startswith(address):
            continue
        wname = m["user"].split(".", 1)[1] if "." in m["user"] else None
        w = o["workers"].get(wname) if wname else None
        exp = m.get("expected_share_s")
        if wname and w is None:
            rep.check(C, f"worker {wname}", WARN if exp and (m.get("uptime_s") or 0) > 3 * exp else INFO,
                      "not listed on OCEAN yet (no share credited to this worker name)")
            continue
        age = (w or {}).get("last_share_age_s") if w else (int(NOW - last) if last else None)
        label = f"worker {wname}" if wname else "account"
        if age is None:
            rep.check(C, label, INFO, "no share credited yet")
        elif exp and age > 4 * exp and not m.get("on_fallback"):
            rep.check(C, label, WARN, f"last share {ago(age)} ago, but one is expected every {ago(exp)} "
                      "(4x overdue: fewer than 2% of healthy runs look like this)")
        else:
            rep.check(C, label, OK, f"last share {ago(age)} ago" + (f", expected every {ago(exp)}" if exp else ""))
    return o


# --- output ---------------------------------------------------------------

def markdown(rep, a):
    when = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    icon = {OK: "OK", INFO: "info", WARN: "WARN", FAIL: "FAIL"}
    out = [f"# Mining setup health report, {when}", "",
           f"**Overall: {icon[rep.overall()]}**", "",
           "## Summary", "", "<!-- ASSESSMENT: replace with 2 to 4 sentences: is the setup earning on OCEAN through the gateway, "
           "and what, if anything, needs attention first -->", "",
           "## Checks", "", "| Component | Check | Status | Detail |", "|---|---|---|---|"]
    order = {"node": 0, "gateway": 1, "gateway host": 2, "miner": 3, "OCEAN": 4}
    for c in sorted(rep.checks, key=lambda c: (order.get(c["component"], 9), -RANK[c["status"]])):
        detail = str(c["detail"]).replace("|", "\\|")
        out.append(f"| {c['component']} | {c['check']} | {icon[c['status']]} | {detail} |")
    n = rep.data.get("node")
    if n:
        out += ["", "## Node", "", f"- {n['version']}, chain {n['chain']}, height {n['blocks']} / headers {n['headers']}, "
                f"IBD {n['ibd']}, pruned {n['pruned']}", f"- tip {n['tip_hash']}, " + (f"{ago(n['tip_age_s'])} old" if n["tip_age_s"] >= 0 else f"timestamp {ago(-n['tip_age_s'])} in the future"),
                f"- peers {n['connections']} ({n['connections_out']} out, {n['connections_in']} in)"]
    g = rep.data.get("gateway")
    if g:
        d, v2, job = g.get("datum", {}), g.get("v2", {}), g.get("job", {})
        out += ["", "## Gateway", "", f"- API {a.gateway_api}: {d.get('ready')}, pool {d.get('poolHost')}, up {ago(d.get('uptime'))}",
                f"- pool shares: {d.get('acceptedShares')} accepted ({d.get('acceptedSharesDiff')} diff), "
                f"{d.get('rejectedShares')} rejected, pool min diff {d.get('poolMinDiff')}",
                f"- Stratum V2: port {v2.get('listenPort')}, authority key `{v2.get('authorityPubKey')}`, "
                f"{v2.get('totalConnections')} connections, {v2.get('totalChannels')} channels"]
        if "block_height" in job:
            out.append(f"- current job: height {job['block_height']}, {job.get('size')} bytes, value {job.get('block_value')} sat")
    cfg = rep.data.get("config")
    if cfg:
        out.append(f"- config {cfg['path']}: pool {cfg['pool_host']}, pooled_mining_only {cfg['pooled_mining_only']}, "
                   f"V1 port {cfg['v1_port']}, V2 port {cfg['v2_port']}, node RPC {cfg['node_rpc']} ({cfg['node_auth']}), "
                   f"admin password {'set' if cfg['admin_password_set'] else 'not set'}")
    loc = rep.data.get("local")
    if loc:
        out.append(f"- host: backend {loc.get('backend', '?')}, RSS {loc.get('rss_mb', '?')} MB")
        for s in (loc.get("log") or {}).get("samples", []):
            out.append(f"  - log: `{s}`")
    miners = [m for m in rep.data.get("miners", []) if m]
    if miners:
        out += ["", "## Miners", "", "| Miner | Model / firmware | Pool | GH/s 1 h | Difficulty | Expected share every | Shares acc/rej | Temp | Up |",
                "|---|---|---|---:|---:|---|---|---|---|"]
        for m in miners:
            pool = ("FALLBACK " + m["fallback"]) if m["on_fallback"] else f"{m['protocol']} {m['primary']}"
            out.append(f"| {m['hostname']} | {m['model']} {m['firmware']} | {pool} | {m['hashrate_ghs_1h']:.1f} | "
                       f"{m['pool_difficulty']} | {ago(m['expected_share_s']) if m['expected_share_s'] else '?'} | "
                       f"{m['shares_accepted']}/{m['shares_rejected']} | {m['temp']} C | {ago(m['uptime_s'])} |")
    for o in rep.data.get("ocean", []):
        if not o:
            continue
        out += ["", f"## OCEAN: {o['address']}", "",
                "| Window | Hashrate |", "|---|---:|"]
        for k in ("hashrate_300s", "hashrate_3600s", "hashrate_10800s", "hashrate_86400s"):
            out.append(f"| {k[9:]} | {o['hashrate'].get(k, 0) / 1e9:.1f} GH/s |")
        for wname, w in o["workers"].items():
            out.append(f"\n- worker `{wname}`: last share {ago(w['last_share_age_s']) + ' ago' if w['last_share_age_s'] is not None else 'never'}")
    out += ["", "## What to do", "", "<!-- ACTIONS: replace with the fixes for every WARN and FAIL above, most important first, "
            "or 'Nothing needed.' -->", "", "---", "",
            "Collected read-only by `health.py` (GET requests and read-only RPC only). Raw data: the JSON file written alongside."]
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", help="the gateway's JSON config: fills in the API address, node RPC and credentials, "
                   "admin password and log file (secrets stay in memory)")
    p.add_argument("--gateway-api", help="gateway API base URL, e.g. http://127.0.0.1:7152 (or from --config)")
    p.add_argument("--gateway-host", help="the address miners use for the gateway, to check they point at it")
    p.add_argument("--admin-password-env", help="name of the env var holding api.admin_password (for client lists)")
    p.add_argument("--node-rpc", help="node RPC URL, e.g. http://127.0.0.1:8332")
    p.add_argument("--node-cookie", help="node .cookie file")
    p.add_argument("--node-auth-env", help="name of the env var holding user:password for the node RPC")
    p.add_argument("--miner", action="append", default=[], help="AxeOS miner URL (repeat for more)")
    p.add_argument("--ocean-address", action="append", default=[], help="payout address to look up on OCEAN "
                   "(default: the addresses the miners use)")
    p.add_argument("--no-ocean", action="store_true", help="skip api.ocean.xyz")
    p.add_argument("--local", action="store_true", help="also check the gateway process, binary and logs on this host")
    p.add_argument("--unit", help="systemd unit of the gateway (with --local)")
    p.add_argument("--log-file", help="gateway log file (with --local, when there is no unit)")
    p.add_argument("--json", required=True, help="write the raw data and checks here")
    p.add_argument("--md", required=True, help="write the Markdown report draft here")
    a = p.parse_args()

    rep = Report()
    if a.config:
        try:
            load_config(a, rep)
        except (OSError, ValueError) as e:
            p.error(f"cannot read --config {a.config}: {e}")
    if not a.gateway_api:
        p.error("give --gateway-api or --config")
    node = check_node(a, rep) if a.node_rpc else None
    if not a.node_rpc:
        rep.check("node", "RPC", INFO, "not checked (no --node-rpc)")
    gw = check_gateway(a, rep, node)
    if a.local:
        check_local(a, rep)
    rep.data["miners"] = [check_miner(a, rep, u, gw) for u in a.miner]
    addrs = list(a.ocean_address)
    if not addrs:
        for m in rep.data["miners"]:
            u = (m or {}).get("user") or ""
            addr = u.split(".", 1)[0]
            if re.fullmatch(r"(bc1|tb1|[13])[a-zA-Z0-9]{20,90}", addr) and addr not in addrs:
                addrs.append(addr)
    rep.data["ocean"] = [] if a.no_ocean else [check_ocean(rep, x, rep.data["miners"]) for x in addrs]
    rep.data["collected_at"] = int(NOW)
    rep.data["overall"] = rep.overall()

    with open(a.json, "w") as f:
        json.dump({"overall": rep.overall(), "checks": rep.checks, "data": rep.data}, f, indent=2, sort_keys=True)
    with open(a.md, "w") as f:
        f.write(markdown(rep, a))
    counts = {s: sum(1 for c in rep.checks if c["status"] == s) for s in (FAIL, WARN, OK, INFO)}
    print(f"overall {rep.overall().upper()}: {counts[FAIL]} fail, {counts[WARN]} warn, {counts[OK]} ok, {counts[INFO]} info")
    print(f"wrote {a.json} and {a.md}")
    return {OK: 0, WARN: 1, FAIL: 2}[rep.overall()]


if __name__ == "__main__":
    sys.exit(main())
