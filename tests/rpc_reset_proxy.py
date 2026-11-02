#!/usr/bin/env python3
"""An HTTP proxy in front of the node that resets kept-alive connections.

It answers the first request on a connection and keeps the connection
open, as Bitcoin Core does; the second request on it gets a TCP reset
instead of an answer. That is what a client sees when the node closed an
idle connection while the path between them was down, so the FIN never
arrived: the client reuses the connection and the node answers with a
reset. A client that cannot send its request again on a new connection
loses the request.

    rpc_reset_proxy.py --port PORT --upstream UPSTREAM_PORT

Each request goes to the upstream node on a connection of its own. One
line per reset goes to stdout ("reset N").
"""

import argparse
import socket
import struct
import sys
import threading

resets = 0
lock = threading.Lock()


def read_request(c):
    data = b""
    while b"\r\n\r\n" not in data:
        d = c.recv(65536)
        if not d:
            return None
        data += d
    head, body = data.split(b"\r\n\r\n", 1)
    clen = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            clen = int(v.strip())
    while len(body) < clen:
        d = c.recv(65536)
        if not d:
            return None
        body += d
    return head, body


def forward(head, body, upstream):
    u = socket.create_connection(("127.0.0.1", upstream), timeout=10)
    u.sendall(head + b"\r\n\r\n" + body)
    resp = b""
    while True:
        d = u.recv(65536)
        if not d:
            break
        resp += d
    u.close()
    rhead, _, rbody = resp.partition(b"\r\n\r\n")
    lines = [l for l in rhead.split(b"\r\n") if not l.lower().startswith((b"connection:", b"content-length:"))]
    lines[0] = lines[0].replace(b"HTTP/1.0", b"HTTP/1.1")
    lines += [b"Content-Length: %d" % len(rbody), b"Connection: keep-alive"]
    return b"\r\n".join(lines) + b"\r\n\r\n" + rbody


def serve(c, upstream):
    global resets
    n = 0
    try:
        while True:
            req = read_request(c)
            if req is None:
                return
            n += 1
            if n == 2:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                with lock:
                    resets += 1
                    print(f"reset {resets}", flush=True)
                return
            c.sendall(forward(req[0], req[1], upstream))
    except OSError:
        pass
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--upstream", type=int, required=True)
    args = ap.parse_args()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(64)
    print("listening", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c, args.upstream), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
