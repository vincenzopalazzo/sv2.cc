#!/usr/bin/env python3
#
# sv2.cc
# Stratum V2 in C for DATUM Gateway and the Bitaxe
#
# Copyright (c) 2026 Vincenzo Palazzo and contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Live monitor for DATUM Gateways serving Stratum V2.

    sv2_datum_monitor.py CONFIG.json

Built to watch the two builds of the gateway side by side (sv2.cc's own C
protocol layer and the SRI one), on the same host, mining to the same pool.
Every interval it samples, for each gateway: its JSON API, its process (CPU,
memory, threads, open files, through the systemd unit's main PID) and the
lines its log grew by (warnings, errors, channel opens, connection resets,
pool share answers, new blocks, failed template fetches). It also samples
the miners (AxeOS), the pool's public view of the payout address (OCEAN)
and the template node (Bitcoin Core RPC, including how long
getblocktemplate takes, since DATUM gives up after 5 seconds).

It serves:
    /              a dashboard of all of it, updated live
    /json          current state, alerts and short trends, for bots
    /history.json  the samples behind the dashboard's charts
    /healthz       200, for uptime checks

Nothing it publishes carries a secret: no RPC credentials, no admin
password, no LAN address (masked in log lines too), no miner URL.
Standard library only; run it on the gateways' host.
"""

import base64
import collections
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

TICK = os.sysconf("SC_CLK_TCK")
IP_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

# what the gateway's log says, counted per sample
LOG_EVENTS = {
	"warn": re.compile(r"\bWARN\b"),
	"error": re.compile(r"\b(ERROR|FATAL)\b"),
	"channel_open": re.compile(r"SV2 (extended|standard) channel \S+ opened"),
	"reset": re.compile(r"Connection reset by peer"),
	"client_closed": re.compile(r"SV2 client connection closed"),
	"pool_share_ok": re.compile(r"Share accepted"),
	"pool_share_rejected": re.compile(r"Share rejected|share was rejected", re.I),
	"new_block": re.compile(r"NEW NETWORK BLOCK:"),
	"template_fail": re.compile(r"Could not fetch new template"),
	"pool_timeout": re.compile(r"No data received from server in over"),
	"block_found": re.compile(r"BLOCK FOUND"),
}
# a template parse is the log's "calling datum_gbt_parser" up to its
# "height:" line, a few ms when the gateway's memory is in RAM
PARSE_START = re.compile(r"calling datum_gbt_parser")
PARSE_END = re.compile(r"\] DEBUG: height: ")
LOG_TIME = re.compile(r"^\d{4}-\d\d-\d\d (\d\d):(\d\d):(\d\d\.\d+)")
SLOW_PARSE_S = 5
EVENT_KINDS = tuple(LOG_EVENTS) + ("slow_template",)


def now():
	return time.time()


def get_json(url, timeout=6, data=None, headers=None):
	req = urllib.request.Request(url, data=data, headers=headers or {})
	with urllib.request.urlopen(req, timeout=timeout) as r:
		return json.loads(r.read())


def mask(line):
	return IP_RE.sub("x.x.x.x", line)


class Series:
	"""A bounded time series: (t, value) pairs, oldest dropped first."""

	def __init__(self, maxlen):
		self.d = collections.deque(maxlen=maxlen)

	def add(self, t, v):
		if v is not None:
			self.d.append((round(t), v))

	def since(self, t0):
		# a copy first: the web server reads while the sampler appends
		return [p for p in list(self.d) if p[0] >= t0]

	def slope_per_min(self, window_s):
		"""Least-squares slope over the last window_s seconds, per minute."""
		pts = self.since(now() - window_s)
		if len(pts) < 10:
			return None
		mx = sum(p[0] for p in pts) / len(pts)
		my = sum(p[1] for p in pts) / len(pts)
		den = sum((p[0] - mx) ** 2 for p in pts)
		if not den:
			return None
		return 60.0 * sum((p[0] - mx) * (p[1] - my) for p in pts) / den


class Gateway:
	def __init__(self, cfg, maxlen):
		self.cfg = cfg
		self.name = cfg["name"]
		self.log_path = os.path.expanduser(cfg.get("log", ""))
		self.log_pos = None
		self.events = collections.deque(maxlen=5000)   # (t, kind)
		self.recent_lines = collections.deque(maxlen=30)
		self.last_cpu = None                            # (t, cpu seconds, major faults, pid)
		self.parse_start = None                         # a template parse's start, seconds into the log's day
		self.job_key = None
		self.job_since = None
		self.state = {}
		self.hist = {k: Series(maxlen) for k in ("rss_mb", "cpu_pct", "hashrate_ths", "channels", "pool_accepted")}

	def pid(self):
		unit = self.cfg.get("unit")
		if not unit:
			return None
		out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True, text=True).stdout.strip()
		return int(out) if out.isdigit() and out != "0" else None

	def sample_process(self, t):
		pid = self.pid()
		p = {"running": pid is not None}
		if not pid:
			self.last_cpu = None
			return p
		try:
			st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
			majflt = int(st[9])
			cpu_s = (int(st[11]) + int(st[12])) / TICK
			start_ticks = int(st[19])
			status = open(f"/proc/{pid}/status").read()
			field = lambda k: int(re.search(rf"{k}:\s+(\d+)", status).group(1))
			uptime = float(open("/proc/uptime").read().split()[0])
			p.update(
				binary=os.path.basename(os.readlink(f"/proc/{pid}/exe")),
				rss_mb=round(field("VmRSS") / 1024, 1),
				swap_mb=round(field("VmSwap") / 1024, 1),
				threads=field("Threads"),
				fds=len(os.listdir(f"/proc/{pid}/fd")),
				uptime_s=round(uptime - start_ticks / TICK),
			)
			if self.last_cpu and self.last_cpu[3] == pid and t > self.last_cpu[0]:
				dt = t - self.last_cpu[0]
				p["cpu_pct"] = round(100.0 * (cpu_s - self.last_cpu[1]) / dt, 2)
				# pages read back from swap or evicted files: each one waits on the disk
				p["major_faults_per_min"] = round(60.0 * (majflt - self.last_cpu[2]) / dt)
			self.last_cpu = (t, cpu_s, majflt, pid)
		except (OSError, AttributeError, ValueError, IndexError):
			p["running"] = False
		return p

	def sample_log(self, t):
		if not self.log_path or not os.path.exists(self.log_path):
			return
		size = os.path.getsize(self.log_path)
		if self.log_pos is None or size < self.log_pos:
			# first look, or the log was rotated: count from here on
			self.log_pos = size if self.log_pos is None else 0
			if self.log_pos == size:
				return
		with open(self.log_path, errors="replace") as f:
			f.seek(self.log_pos)
			for line in f:
				for kind, rx in LOG_EVENTS.items():
					if rx.search(line):
						self.events.append((t, kind))
						if kind in ("warn", "error", "block_found", "template_fail"):
							self.recent_lines.append(mask(line.rstrip())[:240])
				self.time_parse(t, line)
			self.log_pos = f.tell()

	def time_parse(self, t, line):
		m = LOG_TIME.match(line)
		if not m:
			return
		if PARSE_START.search(line):
			self.parse_start = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
		elif self.parse_start is not None and PARSE_END.search(line):
			took = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3)) - self.parse_start
			if took < 0:
				took += 86400
			self.parse_start = None
			if took >= SLOW_PARSE_S:
				self.events.append((t, "slow_template"))
				self.recent_lines.append(f"{line[:23]} template parse took {took:.1f} s")

	def counts(self, window_s):
		t0 = now() - window_s
		c = collections.Counter(k for (t, k) in self.events if t >= t0)
		return {k: c.get(k, 0) for k in EVENT_KINDS}

	def sample(self, t):
		api = self.cfg["api"].rstrip("/")
		s = {"name": self.name, "label": self.cfg.get("label", self.name), "public_url": self.cfg.get("public_url"),
		     "sv2_port": self.cfg.get("sv2_port")}
		s["process"] = self.sample_process(t)
		self.sample_log(t)
		try:
			d = get_json(api + "/v1/decentralized_client_stats")
			s["api_ok"] = True
			s["ready"] = d.get("ready")
			s["pool_host"] = d.get("poolHost")
			s["miner_tag"] = d.get("minerTag")
			s["pool_min_diff"] = d.get("poolMinDiff")
			s["pool_accepted"] = d.get("acceptedShares")
			s["pool_accepted_diff"] = d.get("acceptedSharesDiff")
			s["pool_rejected"] = d.get("rejectedShares")
			s["pool_rejected_diff"] = d.get("rejectedSharesDiff")
		except Exception as e:
			s["api_ok"] = False
			s["api_error"] = type(e).__name__
		try:
			v2 = get_json(api + "/v1/stratum_v2_server_info")
			s["sv2"] = {"listening": v2.get("listening"), "connections": v2.get("totalConnections"),
			            "channels": v2.get("totalChannels"), "hashrate_ths": v2.get("estimatedHashrate"),
			            "authority_key": v2.get("authorityPubKey")}
		except Exception:
			s["sv2"] = None
		try:
			j = get_json(api + "/v1/current_stratum_job")
			key = (j.get("block_height"), j.get("tx_count"), j.get("block_value"), j.get("previous_block"))
			if key != self.job_key:
				self.job_key, self.job_since = key, t
			s["job"] = {"height": j.get("block_height"), "tx_count": j.get("tx_count"), "value_btc": (j.get("block_value") or 0) / 1e8,
			            "previous_block": j.get("previous_block"), "unchanged_s": round(t - self.job_since)}
		except Exception:
			s["job"] = None
		s["log_15m"] = self.counts(900)
		s["log_1h"] = self.counts(3600)
		s["log_recent"] = list(self.recent_lines)[-10:]
		pr = s["process"]
		self.hist["rss_mb"].add(t, pr.get("rss_mb"))
		self.hist["cpu_pct"].add(t, pr.get("cpu_pct"))
		self.hist["hashrate_ths"].add(t, (s.get("sv2") or {}).get("hashrate_ths"))
		self.hist["channels"].add(t, (s.get("sv2") or {}).get("channels"))
		self.hist["pool_accepted"].add(t, s.get("pool_accepted"))
		# DATUM's template store is a ring of 32 slots, each touched up to the
		# largest template it has held, so memory climbs for the first hours
		# with the mempool; a trend means something only after that
		up = pr.get("uptime_s") or 0
		s["rss_slope_mb_per_min_3h"] = None
		if up > 4 * 3600:
			sl = self.hist["rss_mb"].slope_per_min(3 * 3600)
			s["rss_slope_mb_per_min_3h"] = round(sl, 3) if sl is not None else None
		self.state = s
		return s


class Miner:
	def __init__(self, cfg, port_to_gateway, maxlen):
		self.cfg = cfg
		self.ports = port_to_gateway
		self.state = {}
		self.zero_since = None
		self.hist = {k: Series(maxlen) for k in ("hashrate_ghs", "temp_c")}

	def sample(self, t):
		s = {"name": self.cfg["name"]}
		try:
			d = get_json(self.cfg["url"].rstrip("/") + "/api/system/info", timeout=5)
		except Exception as e:
			s.update(reachable=False, error=type(e).__name__)
			self.state = s
			return s
		hr = d.get("hashRate")
		port = d.get("stratumPort")
		s.update(
			reachable=True, hostname=d.get("hostname"), model=d.get("ASICModel"), firmware=d.get("version"),
			hashrate_ghs=round(float(hr), 1) if hr is not None else None,
			temp_c=d.get("temp"), vr_temp_c=d.get("vrTemp"), power_w=round(float(d["power"]), 1) if "power" in d else None,
			shares_accepted=d.get("sharesAccepted"), shares_rejected=d.get("sharesRejected"),
			best_session_diff=d.get("bestSessionDiff"), pool_difficulty=d.get("poolDifficulty"),
			protocol=d.get("stratumProtocol", "SV1"), on_fallback=bool(d.get("isUsingFallbackStratum")),
			gateway=self.ports.get(port) if not d.get("isUsingFallbackStratum") else "fallback",
			uptime_s=d.get("uptimeSeconds"), wifi_rssi=d.get("wifiRSSI"),
			# AxeOS reads these from the core regulator: a fault, or input
			# that sags under load, means the supply or the regulator
			power_fault=d.get("power_fault"),
			input_v=round(float(d["voltage"]) / 1000, 2) if d.get("voltage") else None,
		)
		if s["hashrate_ghs"] == 0:
			self.zero_since = self.zero_since or t
		else:
			self.zero_since = None
		s["zero_hashrate_s"] = round(t - self.zero_since) if self.zero_since else 0
		self.hist["hashrate_ghs"].add(t, s["hashrate_ghs"])
		self.hist["temp_c"].add(t, s["temp_c"])
		self.state = s
		return s


class Ocean:
	API = "https://api.ocean.xyz/v1"

	def __init__(self, address):
		self.address = address
		self.state = {}

	def sample(self, t):
		if not self.address:
			return {}
		s = {"address": self.address, "stats_url": f"https://ocean.xyz/stats/{self.address}"}
		try:
			info = get_json(f"{self.API}/userinfo_full/{self.address}", timeout=15).get("result") or {}
			rates = (get_json(f"{self.API}/user_hashrate_full/{self.address}", timeout=15).get("result") or {}).get("workers") or {}
			workers = []
			for entry in info.get("workers", []):
				for name, v in entry.items():
					r = (rates.get(name) or [{}])[0]
					last = int(v.get("lastest_share_ts") or 0)
					workers.append({"name": name, "last_share_ts": last, "last_share_age_s": round(t - last) if last else None,
					                "hashrate_5m_ghs": round(int(r.get("hashrate_300s", 0)) / 1e9, 1),
					                "hashrate_3h_ghs": round(int(r.get("hashrate_10800s", 0)) / 1e9, 1),
					                "shares_in_tides": v.get("shares_in_tides")})
			s["workers"] = workers
			s["unpaid_btc"] = (info.get("user_full") or {}).get("unpaid")
			s["ok"] = True
		except Exception as e:
			s["ok"] = False
			s["error"] = type(e).__name__
		s["sampled_ts"] = round(t)
		self.state = s
		return s


class Node:
	def __init__(self, cfg, maxlen):
		self.cfg = cfg or {}
		self.state = {}
		self.hist = {"gbt_ms": Series(maxlen)}

	def rpc(self, method, params=None, timeout=10):
		pw_file = os.path.expanduser(self.cfg.get("rpcpassword_file", ""))
		pw = open(pw_file).read().strip() if pw_file and os.path.exists(pw_file) else ""
		auth = base64.b64encode(f"{self.cfg.get('rpcuser', '')}:{pw}".encode()).decode()
		body = json.dumps({"jsonrpc": "1.0", "id": "mon", "method": method, "params": params or []}).encode()
		d = get_json(self.cfg["rpcurl"], timeout=timeout, data=body,
		             headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
		if d.get("error"):
			raise RuntimeError(d["error"].get("message", "rpc error"))
		return d["result"]

	def sample(self, t, with_gbt):
		if not self.cfg.get("rpcurl"):
			return {}
		s = {"label": self.cfg.get("label", "template node")}
		try:
			bc = self.rpc("getblockchaininfo")
			s.update(ok=True, chain=bc.get("chain"), blocks=bc.get("blocks"), headers=bc.get("headers"),
			         ibd=bc.get("initialblockdownload"), pruned=bc.get("pruned"))
			s["peers"] = self.rpc("getconnectioncount")
			mp = self.rpc("getmempoolinfo")
			s["mempool_tx"] = mp.get("size")
			s["mempool_mb"] = round(mp.get("bytes", 0) / 1e6, 1)
			if with_gbt:
				t0 = time.monotonic()
				g = self.rpc("getblocktemplate", [{"rules": ["segwit"]}], timeout=15)
				ms = round((time.monotonic() - t0) * 1000)
				s["gbt_ms"] = ms
				s["gbt_tx"] = len(g.get("transactions", []))
				self.hist["gbt_ms"].add(t, ms)
			else:
				s["gbt_ms"] = self.state.get("gbt_ms")
				s["gbt_tx"] = self.state.get("gbt_tx")
		except Exception as e:
			s.update(ok=False, error=type(e).__name__ + (": " + str(e)[:80] if isinstance(e, RuntimeError) else ""))
		self.state = s
		return s


class Monitor:
	def __init__(self, cfg):
		self.cfg = cfg
		self.interval = int(cfg.get("interval_s", 30))
		maxlen = int(cfg.get("history_hours", 24) * 3600 / self.interval)
		self.gateways = [Gateway(g, maxlen) for g in cfg["gateways"]]
		# a miner is on a gateway by the port it mines to: SV2, or V1 for
		# firmware without SV2
		ports = {g[k]: g["name"] for g in cfg["gateways"] for k in ("sv2_port", "v1_port") if g.get(k)}
		self.miners = [Miner(m, ports, maxlen) for m in cfg.get("miners", [])]
		self.ocean = Ocean(cfg.get("ocean_address"))
		self.node = Node(cfg.get("node"), maxlen)
		self.lock = threading.Lock()
		self.snapshot = {"status": "starting", "alerts": [], "generated_ts": round(now())}
		self.last_ocean = 0
		self.last_gbt = 0
		self.history_file = os.path.expanduser(cfg.get("history_file", "")) or None
		self.history_lines = 0
		self.load_history()

	def series_map(self):
		out = {}
		for g in self.gateways:
			for k, ser in g.hist.items():
				out[("g", g.name, k)] = ser
		for m in self.miners:
			for k, ser in m.hist.items():
				out[("m", m.cfg["name"], k)] = ser
		for k, ser in self.node.hist.items():
			out[("n", "node", k)] = ser
		return out

	def load_history(self):
		"""Charts survive a restart: the samples of the last history_hours."""
		if not self.history_file or not os.path.exists(self.history_file):
			return
		t0 = now() - float(self.cfg.get("history_hours", 24)) * 3600
		smap = self.series_map()
		with open(self.history_file, errors="replace") as f:
			for line in f:
				self.history_lines += 1
				try:
					rec = json.loads(line)
				except ValueError:
					continue
				if rec.get("t", 0) < t0:
					continue
				for key, v in rec.get("v", {}).items():
					kind, name, metric = key.split("|", 2)
					ser = smap.get((kind, name, metric))
					if ser is not None:
						ser.add(rec["t"], v)

	def save_sample(self, t):
		if not self.history_file:
			return
		vals = {}
		for (kind, name, metric), ser in self.series_map().items():
			if ser.d and ser.d[-1][0] == round(t):
				vals[f"{kind}|{name}|{metric}"] = ser.d[-1][1]
		with open(self.history_file, "a") as f:
			f.write(json.dumps({"t": round(t), "v": vals}) + "\n")
		self.history_lines += 1
		# keep the file near the window: rewrite it once it holds twice that
		limit = 2 * int(float(self.cfg.get("history_hours", 24)) * 3600 / self.interval)
		if self.history_lines > limit:
			t0 = now() - float(self.cfg.get("history_hours", 24)) * 3600
			with open(self.history_file, errors="replace") as f:
				keep = [l for l in f if l.startswith("{") and json.loads(l).get("t", 0) >= t0]
			tmp = self.history_file + ".tmp"
			with open(tmp, "w") as f:
				f.writelines(keep)
			os.replace(tmp, self.history_file)
			self.history_lines = len(keep)

	def alerts(self, gws, miners, ocean, node):
		out = []
		add = lambda level, who, msg: out.append({"level": level, "source": who, "message": msg})
		for g in gws:
			n = g["label"]
			if not g["process"].get("running"):
				add("alert", n, "gateway process is not running")
			if not g.get("api_ok"):
				add("alert", n, f"API unreachable ({g.get('api_error')})")
			elif g.get("ready") != "Ready":
				add("alert", n, f"not ready: {g.get('ready')}")
			c = g["log_15m"]
			if c["reset"] >= 10:
				add("alert", n, f"{c['reset']} miner connection resets in 15 min (reconnect loop)")
			if c["template_fail"]:
				add("warn", n, f"{c['template_fail']} failed template fetches in 15 min")
			if c["slow_template"]:
				add("warn", n, f"{c['slow_template']} template parses over {SLOW_PARSE_S} s in 15 min (the host is short of memory or disk)")
			if c["pool_timeout"]:
				add("warn", n, f"{c['pool_timeout']} pool connections dropped after 60 s without data in 15 min")
			pr = g["process"]
			if (pr.get("uptime_s") or 0) > 600 and (pr.get("major_faults_per_min") or 0) > 100:
				add("warn", n, f"{pr['major_faults_per_min']} major page faults a minute (memory read back from disk)")
			if c["error"]:
				add("warn", n, f"{c['error']} error lines in the log in 15 min")
			if c["pool_share_rejected"]:
				add("warn", n, f"{c['pool_share_rejected']} shares rejected by the pool in 15 min")
			if c["block_found"]:
				add("alert", n, "BLOCK FOUND: check the log")
			job = g.get("job") or {}
			if job.get("unchanged_s", 0) > 300:
				add("alert", n, f"no new work for {job['unchanged_s']} s")
			sl = g.get("rss_slope_mb_per_min_3h")
			if sl is not None and sl > 1:
				add("warn", n, f"memory growing {sl} MB/min over the last 3 h")
		for m in miners:
			if not m.get("reachable"):
				add("warn", m["name"], "miner unreachable")
				continue
			if m.get("on_fallback"):
				add("warn", m["name"], "mining on its fallback pool, not through a gateway")
			if m.get("zero_hashrate_s", 0) > 300:
				add("warn", m["name"], f"hashrate 0 for {m['zero_hashrate_s']} s")
			if m.get("power_fault"):
				add("warn", m["name"], f"{m['power_fault']} (input {m.get('input_v')} V)")
		if node:
			if not node.get("ok"):
				add("alert", "node", f"template node RPC failing ({node.get('error')})")
			else:
				if node.get("gbt_ms") and node["gbt_ms"] > 5000:
					add("alert", "node", f"getblocktemplate took {node['gbt_ms']} ms (DATUM gives up at 5000)")
				elif node.get("gbt_ms") and node["gbt_ms"] > 2000:
					add("warn", "node", f"getblocktemplate took {node['gbt_ms']} ms")
				if node.get("headers") and node.get("blocks") is not None and node["headers"] - node["blocks"] > 1:
					add("warn", "node", f"node {node['headers'] - node['blocks']} blocks behind its headers")
				if node.get("peers") == 0:
					add("alert", "node", "node has no peers")
		# a worker switched off on purpose stays on the address's stats for
		# days; ocean_ignore_workers leaves it out
		ignore = set(self.cfg.get("ocean_ignore_workers", []))
		for w in (ocean.get("workers") or []):
			age = w.get("last_share_age_s")
			limit = int(self.cfg.get("ocean_share_age_warn_s", 7200))
			if w["name"] not in ignore and age is not None and age > limit:
				add("warn", "ocean", f"worker {w['name']}: no share accepted by OCEAN for {age // 60} min")
		return out

	def tick(self):
		t = now()
		gws = [g.sample(t) for g in self.gateways]
		miners = [m.sample(t) for m in self.miners]
		if t - self.last_ocean >= int(self.cfg.get("ocean_interval_s", 300)):
			self.ocean.sample(t)
			self.last_ocean = t
		with_gbt = t - self.last_gbt >= int(self.cfg.get("gbt_interval_s", 120))
		node = self.node.sample(t, with_gbt)
		if with_gbt:
			self.last_gbt = t
		alerts = self.alerts(gws, miners, self.ocean.state, node)
		status = "alert" if any(a["level"] == "alert" for a in alerts) else "warn" if alerts else "ok"
		snap = {
			"generated_ts": round(t), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)),
			"status": status, "alerts": alerts, "interval_s": self.interval,
			"title": self.cfg.get("title", "DATUM Gateway with Stratum V2"),
			"gateways": gws, "miners": miners, "ocean": self.ocean.state, "node": node,
			"trends": {
				g.name: {"rss_mb_1h_ago": self._ago(g.hist["rss_mb"], 3600), "cpu_pct_avg_1h": self._avg(g.hist["cpu_pct"], 3600)}
				for g in self.gateways
			},
		}
		with self.lock:
			self.snapshot = snap
		self.save_sample(t)

	@staticmethod
	def _ago(series, s):
		pts = series.since(now() - s)
		return pts[0][1] if pts else None

	@staticmethod
	def _avg(series, s):
		pts = series.since(now() - s)
		return round(sum(p[1] for p in pts) / len(pts), 2) if pts else None

	def history(self, hours):
		t0 = now() - hours * 3600
		with self.lock:
			return {
				"gateways": {g.name: {k: s.since(t0) for k, s in g.hist.items()} for g in self.gateways},
				"miners": {m.cfg["name"]: {k: s.since(t0) for k, s in m.hist.items()} for m in self.miners},
				"node": {k: s.since(t0) for k, s in self.node.hist.items()},
			}

	def run(self):
		while True:
			try:
				self.tick()
			except Exception as e:
				sys.stderr.write(f"tick failed: {type(e).__name__}: {e}\n")
			time.sleep(self.interval)


def make_handler(mon):
	class H(http.server.BaseHTTPRequestHandler):
		def send(self, code, body, ctype):
			data = body.encode() if isinstance(body, str) else body
			self.send_response(code)
			self.send_header("Content-Type", ctype)
			self.send_header("Content-Length", str(len(data)))
			self.send_header("Cache-Control", "no-store")
			self.send_header("Access-Control-Allow-Origin", "*")
			self.end_headers()
			try:
				self.wfile.write(data)
			except (BrokenPipeError, ConnectionResetError):
				pass  # the client gave up waiting; nothing to report

		def do_GET(self):
			path = self.path.split("?", 1)[0].rstrip("/") or "/"
			if path == "/":
				self.send(200, DASHBOARD, "text/html; charset=utf-8")
			elif path == "/json":
				with mon.lock:
					body = json.dumps(mon.snapshot, indent=1)
				self.send(200, body, "application/json")
			elif path == "/history.json":
				q = self.path.split("?", 1)[1] if "?" in self.path else ""
				m = re.search(r"hours=(\d+(\.\d+)?)", q)
				hours = min(float(m.group(1)), 24.0) if m else 6.0
				self.send(200, json.dumps(mon.history(hours)), "application/json")
			elif path == "/healthz":
				self.send(200, "ok\n", "text/plain")
			else:
				self.send(404, "not found\n", "text/plain")

		def log_message(self, fmt, *args):
			pass

	return H


DASHBOARD = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SV2 DATUM monitor</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#16181d;--mute:#6b7280;--line:#e5e7eb;--ok:#15803d;--warn:#b45309;--alert:#b91c1c;--a:#2563eb;--b:#9333ea}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--ink:#e6e8ec;--mute:#9aa3b2;--line:#262b35;--ok:#4ade80;--warn:#fbbf24;--alert:#f87171;--a:#60a5fa;--b:#c084fc}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--line)}
h1{font-size:18px;margin:0}h2{font-size:15px;margin:0 0 10px}main{padding:16px 20px;max-width:1280px;margin:0 auto}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.ok{color:var(--ok)}.warn{color:var(--warn)}.alert{color:var(--alert)}.pill.ok{background:color-mix(in srgb,var(--ok) 15%,transparent)}
.pill.warn{background:color-mix(in srgb,var(--warn) 18%,transparent)}.pill.alert{background:color-mix(in srgb,var(--alert) 18%,transparent)}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));margin-bottom:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;min-width:0}
.kv{display:grid;grid-template-columns:auto 1fr;gap:3px 12px}.kv div:nth-child(odd){color:var(--mute)}.kv div:nth-child(even){text-align:right;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{padding:5px 6px;border-bottom:1px solid var(--line);text-align:right}th:first-child,td:first-child{text-align:left}th{color:var(--mute);font-weight:500}
.mute{color:var(--mute)}.small{font-size:12px}svg{display:block;width:100%;height:70px}.legend{font-size:12px;color:var(--mute)}
.sw{display:inline-block;width:10px;height:3px;border-radius:2px;vertical-align:middle;margin-right:4px}
ul{margin:0;padding-left:18px}code,.log{font:12px ui-monospace,SFMono-Regular,Menlo,monospace}.log{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--mute);max-height:180px;overflow:auto}
a{color:var(--a)}
</style></head><body>
<header><div><h1 id="title">SV2 DATUM monitor</h1><div class="small mute" id="sub">loading</div></div><div><span id="status" class="pill">…</span></div></header>
<main>
<div class="card" id="alerts-card" style="margin-bottom:16px"><h2>Alerts</h2><div id="alerts" class="mute">none</div></div>
<div class="card" style="margin-bottom:16px"><h2>Gateways side by side</h2><div style="overflow-x:auto"><table id="cmp"></table></div></div>
<div class="grid" id="charts"></div>
<div class="grid"><div class="card"><h2>Miners</h2><div style="overflow-x:auto"><table id="miners"></table></div></div>
<div class="card"><h2>Pool (OCEAN)</h2><div id="ocean" class="kv"></div><h2 style="margin-top:14px">Template node</h2><div id="node" class="kv"></div></div></div>
<div class="grid" id="logs"></div>
<p class="small mute">JSON for bots: <a href="json">/json</a> · chart data: <a href="history.json">/history.json</a> · refreshes every 15 s</p>
</main>
<script>
const $=s=>document.querySelector(s);
const fmt=(v,d=1)=>v==null?'–':(typeof v==='number'?v.toLocaleString(undefined,{maximumFractionDigits:d}):String(v));
const age=s=>s==null?'–':s<90?s+' s':s<5400?Math.round(s/60)+' min':(s/3600).toFixed(1)+' h';
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function spark(series,colors){const all=series.flat();if(!all.length)return '<div class="small mute">no data yet</div>';
 const xs=all.map(p=>p[0]),ys=all.map(p=>p[1]);let x0=Math.min(...xs),x1=Math.max(...xs),y0=Math.min(...ys),y1=Math.max(...ys);
 if(x1===x0)x1=x0+1;if(y1===y0){y1+=1;y0=Math.max(0,y0-1)}const W=600,H=70;
 const path=s=>s.map((p,i)=>(i?'L':'M')+((p[0]-x0)/(x1-x0)*W).toFixed(1)+','+(H-4-(p[1]-y0)/(y1-y0)*(H-8)).toFixed(1)).join('');
 return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${series.map((s,i)=>`<path d="${path(s)}" fill="none" stroke="${colors[i]}" stroke-width="1.6" vector-effect="non-scaling-stroke"/>`).join('')}</svg>
 <div class="legend">${fmt(y0,1)} – ${fmt(y1,1)}</div>`}
let hist=null;
async function load(){
 let d;try{d=await (await fetch('json',{cache:'no-store'})).json()}catch(e){$('#sub').textContent='monitor unreachable';return}
 $('#title').textContent=d.title;document.title=d.title;
 $('#sub').textContent='updated '+new Date(d.generated_ts*1000).toLocaleTimeString()+' · every '+d.interval_s+' s';
 const st=$('#status');st.textContent=d.status;st.className='pill '+d.status;
 $('#alerts').innerHTML=d.alerts.length?'<ul>'+d.alerts.map(a=>`<li class="${a.level}"><b>${esc(a.source)}</b>: ${esc(a.message)}</li>`).join('')+'</ul>':'<span class="ok">all clear</span>';
 const g=d.gateways,col=['var(--a)','var(--b)'];
 const rows=[['Build',x=>x.process.binary],['Status',x=>x.process.running?(x.api_ok?(x.ready==='Ready'?'<span class="ok">Ready</span>':`<span class="alert">${esc(x.ready)}</span>`):'<span class="alert">API down</span>'):'<span class="alert">not running</span>'],
  ['Public dashboard',x=>x.public_url?`<a href="${esc(x.public_url)}">${esc(x.public_url.replace('https://',''))}</a>`:'–'],['SV2 port',x=>x.sv2_port],
  ['Uptime',x=>age(x.process.uptime_s)],['SV2 connections / channels',x=>x.sv2?`${x.sv2.connections} / ${x.sv2.channels}`:'–'],
  ['Hashrate estimate (TH/s)',x=>fmt(x.sv2&&x.sv2.hashrate_ths,3)],['Pool shares accepted',x=>fmt(x.pool_accepted,0)],['Pool shares rejected',x=>fmt(x.pool_rejected,0)],
  ['Work height / txs',x=>x.job?`${x.job.height} / ${fmt(x.job.tx_count,0)}`:'–'],['Work unchanged for',x=>x.job?age(x.job.unchanged_s):'–'],
  ['CPU (% of a core)',x=>fmt(x.process.cpu_pct,2)],['Memory RSS / swap (MB)',x=>`${fmt(x.process.rss_mb,0)} / ${fmt(x.process.swap_mb,1)}`],['Major page faults a minute',x=>fmt(x.process.major_faults_per_min,0)],['Memory trend (MB/min, 3 h, after 4 h up)',x=>fmt(x.rss_slope_mb_per_min_3h,2)],
  ['Threads / open files',x=>`${fmt(x.process.threads,0)} / ${fmt(x.process.fds,0)}`],['Channel opens / resets (1 h)',x=>`${x.log_1h.channel_open} / ${x.log_1h.reset}`],
  ['Warnings / errors (1 h)',x=>`${x.log_1h.warn} / ${x.log_1h.error}`],['Template fetch failures / slow parses (1 h)',x=>`${x.log_1h.template_fail} / ${x.log_1h.slow_template}`],['Pool timeouts (1 h)',x=>x.log_1h.pool_timeout],['Pool share answers ok / rejected (1 h)',x=>`${x.log_1h.pool_share_ok} / ${x.log_1h.pool_share_rejected}`]];
 $('#cmp').innerHTML='<tr><th></th>'+g.map((x,i)=>`<th><span class="sw" style="background:${col[i%2]}"></span>${esc(x.label)}</th>`).join('')+'</tr>'+rows.map(r=>'<tr><td>'+r[0]+'</td>'+g.map(x=>'<td>'+(r[1](x)??'–')+'</td>').join('')+'</tr>').join('');
 $('#miners').innerHTML='<tr><th>Miner</th><th>Gateway</th><th>GH/s</th><th>°C</th><th>W / input V</th><th>Shares ok/rej</th><th>Best</th><th>Up</th></tr>'+d.miners.map(m=>m.reachable?
  `<tr><td>${esc(m.name)} <span class="small mute">${esc(m.model||'')} ${esc(m.firmware||'')} ${esc(m.protocol||'')}</span></td><td class="${m.on_fallback?'warn':''}">${esc(m.gateway||'–')}</td><td>${fmt(m.hashrate_ghs,0)}</td><td>${fmt(m.temp_c,0)}</td><td>${fmt(m.power_w,1)} / ${fmt(m.input_v,2)}</td><td>${fmt(m.shares_accepted,0)} / ${fmt(m.shares_rejected,0)}</td><td>${fmt(m.best_session_diff,0)}</td><td>${age(m.uptime_s)}</td></tr>`:
  `<tr><td>${esc(m.name)}</td><td colspan="7" class="warn">unreachable</td></tr>`).join('');
 const o=d.ocean||{};let oh='';
 if(o.address){oh+=`<div>Address</div><div><a href="${esc(o.stats_url)}"><code>${esc(o.address.slice(0,10))}…${esc(o.address.slice(-6))}</code></a></div>`;
  (o.workers||[]).forEach(w=>{oh+=`<div>${esc(w.name)} last share</div><div>${age(w.last_share_age_s)} ago</div><div>${esc(w.name)} hashrate 5 m / 3 h</div><div>${fmt(w.hashrate_5m_ghs,0)} / ${fmt(w.hashrate_3h_ghs,0)} GH/s</div>`});
  oh+=`<div>Unpaid</div><div>${fmt(o.unpaid_btc,8)} BTC</div>`}
 $('#ocean').innerHTML=oh||'<div class="mute">no data</div><div></div>';
 const n=d.node||{};$('#node').innerHTML=n.ok?`<div>Node</div><div>${esc(n.label)} (${esc(n.chain)})</div><div>Height / headers</div><div>${n.blocks} / ${n.headers}</div><div>Peers</div><div>${n.peers}</div><div>getblocktemplate</div><div>${fmt(n.gbt_ms,0)} ms, ${fmt(n.gbt_tx,0)} txs</div><div>Mempool</div><div>${fmt(n.mempool_tx,0)} txs, ${fmt(n.mempool_mb,1)} MB</div>`:`<div class="alert">RPC failing</div><div>${esc(n.error||'')}</div>`;
 $('#logs').innerHTML=g.map(x=>`<div class="card"><h2>${esc(x.label)}: recent warnings and errors</h2><div class="log">${x.log_recent.length?x.log_recent.map(esc).join('\n'):'none since the monitor started'}</div></div>`).join('');
 drawCharts(d);}
async function loadHist(){try{hist=await (await fetch('history.json?hours=6',{cache:'no-store'})).json()}catch(e){}}
function drawCharts(d){if(!hist)return;const names=d.gateways.map(x=>x.name),labels=d.gateways.map(x=>x.label),col=['var(--a)','var(--b)'];
 const pick=k=>names.map(n=>(hist.gateways[n]||{})[k]||[]);const legend=labels.map((l,i)=>`<span class="sw" style="background:${col[i%2]}"></span>${esc(l)}`).join(' &nbsp; ');
 const mn=Object.keys(hist.miners||{});
 $('#charts').innerHTML=[['Memory RSS (MB), 6 h',pick('rss_mb')],['CPU (% of a core), 6 h',pick('cpu_pct')],['SV2 hashrate estimate (TH/s), 6 h',pick('hashrate_ths')]]
  .map(c=>`<div class="card"><h2>${c[0]}</h2>${spark(c[1],col)}<div class="legend">${legend}</div></div>`).join('')+
  `<div class="card"><h2>Miner hashrate (GH/s), 6 h</h2>${spark(mn.map(m=>hist.miners[m].hashrate_ghs||[]),['var(--ok)','var(--warn)'])}<div class="legend">${mn.map((m,i)=>`<span class="sw" style="background:${['var(--ok)','var(--warn)'][i%2]}"></span>${esc(m)}`).join(' &nbsp; ')}</div></div>`+
  `<div class="card"><h2>getblocktemplate (ms), 6 h</h2>${spark([hist.node.gbt_ms||[]],['var(--a)'])}</div>`;}
loadHist().then(load);setInterval(load,15000);setInterval(loadHist,60000);
</script></body></html>
"""


def main():
	if len(sys.argv) != 2:
		sys.exit(__doc__)
	cfg = json.load(open(sys.argv[1]))
	mon = Monitor(cfg)
	threading.Thread(target=mon.run, daemon=True).start()
	host, port = cfg.get("listen", "127.0.0.1:7199").rsplit(":", 1)
	srv = http.server.ThreadingHTTPServer((host, int(port)), make_handler(mon))
	srv.daemon_threads = True
	srv.serve_forever()


if __name__ == "__main__":
	main()
