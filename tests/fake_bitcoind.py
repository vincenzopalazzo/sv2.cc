#!/usr/bin/env python3
"""A stand-in for bitcoind's JSON-RPC, just enough for DATUM Gateway.

Serves getblocktemplate, getbestblockhash, submitblock and preciousblock on
a regtest-like chain: by default the target is the regtest maximum (nbits
0x207fffff), so any share DATUM accepts at difficulty 1 is also a valid
block.  Blocks are checked for a correct header hash and a matching
previous block hash, then the chain advances and the next template builds
on the new tip.

    fake_bitcoind.py --port 18443 [--state /path/to/state.json] [--nbits 1b00ffff]

--nbits starts the chain at a harder target, so shares are only shares.  A
test can then make the next block easy again with the non-bitcoind RPC
method "setnbits" (one hex string parameter); templates use the new target
from the next getblocktemplate on.  "setmocktime" sets the clock templates
take their time from, as bitcoind's does (0 for the real one).

The state file records the height, every accepted block hash and each
block's coinbase scriptSig, so a test can assert on them after the run (the
scriptSig carries the miner's extranonce, which says who found the block).
"""
import argparse
import hashlib
import json
import os
import random
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REGTEST_NBITS = 0x207FFFFF


def nbits_to_target(nbits):
    exp, mant = nbits >> 24, nbits & 0x007FFFFF
    return mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def read_varint(b, pos):
    n = b[pos]
    if n < 0xFD:
        return n, pos + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[pos + 1:pos + 1 + size], "little"), pos + 1 + size


def coinbase_script_sig(raw):
    """The first input's scriptSig of the first transaction of a block."""
    _, pos = read_varint(raw, 80)
    pos += 4  # version
    if raw[pos] == 0 and raw[pos + 1] == 1:  # segwit marker and flag
        pos += 2
    _, pos = read_varint(raw, pos)  # input count
    pos += 36  # null prevout
    n, pos = read_varint(raw, pos)
    return raw[pos:pos + n]


def fake_tx(seed):
    rnd = random.Random(seed)
    data = bytes([0x02, 0, 0, 0]) + bytes(rnd.getrandbits(8) for _ in range(120))
    txid = sha256d(data)
    return {
        "data": data.hex(),
        "txid": txid[::-1].hex(),
        "hash": txid[::-1].hex(),
        "fee": 1000 + seed,
        "sigops": 4,
        "weight": len(data) * 4,
        "depends": [],
    }


class Chain:
    def __init__(self, state_path, nbits=REGTEST_NBITS):
        self.state_path = state_path
        self.nbits = nbits
        self.height = 100
        self.tip = sha256d(b"genesis-of-the-fake-chain")
        self.blocks = []
        self.coinbase_scripts = []
        self.template_serial = 0
        self.mocktime = 0
        self.save()

    def save(self):
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"height": self.height, "tip": self.tip[::-1].hex(), "blocks": self.blocks, "coinbase_scripts": self.coinbase_scripts}, f)
        os.replace(tmp, self.state_path)

    def template(self):
        self.template_serial += 1
        now = self.mocktime or int(time.time())
        txs = [fake_tx(self.height * 10 + i) for i in range(3)]
        return {
            "capabilities": ["proposal"],
            "version": 0x20000000,
            "rules": ["csv", "segwit", "taproot"],
            "vbavailable": {},
            "vbrequired": 0,
            "previousblockhash": self.tip[::-1].hex(),
            "transactions": txs,
            "coinbaseaux": {},
            "coinbasevalue": 5000000000 + sum(t["fee"] for t in txs),
            "longpollid": "%s%d" % (self.tip[::-1].hex(), self.template_serial),
            "target": nbits_to_target(self.nbits).to_bytes(32, "big").hex(),
            "mintime": now - 600,
            "mutable": ["time", "transactions", "prevblock"],
            "noncerange": "00000000ffffffff",
            "sigoplimit": 80000,
            "sizelimit": 4000000,
            "weightlimit": 4000000,
            "curtime": now,
            "bits": "%08x" % self.nbits,
            "height": self.height + 1,
            "default_witness_commitment": "6a24aa21a9ed" + ("e2" * 32),
        }

    def submit(self, block_hex):
        try:
            raw = bytes.fromhex(block_hex)
        except ValueError:
            return "invalid-hex"
        if len(raw) < 81:
            return "too-short"
        header = raw[:80]
        prev = header[4:36]
        h = sha256d(header)
        # DATUM submits every block twice on purpose (a redundant thread and
        # a synchronous call); bitcoind answers the second copy "duplicate"
        if h[::-1].hex() in self.blocks:
            return "duplicate"
        if prev != self.tip:
            return "inconclusive-not-best-prevblk"
        if int.from_bytes(h, "little") > nbits_to_target(struct.unpack_from("<I", header, 72)[0]):
            return "high-hash"
        if raw[80] == 0:
            return "bad-txns"
        try:
            script = coinbase_script_sig(raw)
        except (IndexError, KeyError):
            return "bad-cb-length"
        self.tip = h
        self.height += 1
        self.blocks.append(h[::-1].hex())
        self.coinbase_scripts.append(script.hex())
        self.save()
        print("fake_bitcoind: accepted block %d %s" % (self.height, h[::-1].hex()), flush=True)
        return None


class Handler(BaseHTTPRequestHandler):
    chain = None

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        try:
            req = json.loads(body)
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return
        method = req.get("method")
        params = req.get("params") or []
        result, error = None, None
        if method == "getblocktemplate":
            result = self.chain.template()
        elif method == "getbestblockhash":
            result = self.chain.tip[::-1].hex()
        elif method == "submitblock":
            result = self.chain.submit(params[0] if params else "")
        elif method == "preciousblock":
            result = None
        elif method == "setnbits" and params:
            self.chain.nbits = int(params[0], 16)
            print("fake_bitcoind: nbits now %08x" % self.chain.nbits, flush=True)
        elif method == "setmocktime" and params:
            self.chain.mocktime = int(params[0])
            print("fake_bitcoind: mocktime %d" % self.chain.mocktime, flush=True)
        else:
            error = {"code": -32601, "message": "Method not found"}
        out = json.dumps({"result": result, "error": error, "id": req.get("id")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18443)
    ap.add_argument("--state", default="")
    ap.add_argument("--nbits", type=lambda v: int(v, 16), default=REGTEST_NBITS)
    args = ap.parse_args()
    Handler.chain = Chain(args.state, args.nbits)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("fake_bitcoind: listening on 127.0.0.1:%d height %d" % (args.port, Handler.chain.height), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
