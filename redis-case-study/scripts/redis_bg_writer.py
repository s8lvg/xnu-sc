#!/usr/bin/env python3
"""Background tenant: SET random keys with random values at a fixed rate."""

import argparse
import os
import socket
import time


def resp(*parts: bytes) -> bytes:
    out = [b"*%d\r\n" % len(parts)]
    for p in parts:
        out.append(b"$%d\r\n%s\r\n" % (len(p), p))
    return b"".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=6393)
    ap.add_argument("--rate", type=float, required=True, help="writes per second")
    ap.add_argument("--size", type=int, default=192)
    ap.add_argument("--keyspace", type=int, default=1000000)
    args = ap.parse_args()

    s = socket.create_connection(("127.0.0.1", args.port))
    period = 1.0 / args.rate
    t_next = time.perf_counter()
    rnd = int.from_bytes(os.urandom(4), "little")
    while True:
        rnd = (rnd * 1103515245 + 12345) & 0x7FFFFFFF
        key = b"bg:%07d" % (rnd % args.keyspace)
        s.sendall(resp(b"SET", key, os.urandom(args.size)))
        s.recv(64)
        t_next += period
        delay = t_next - time.perf_counter()
        if delay > 0:
            time.sleep(delay)


if __name__ == "__main__":
    raise SystemExit(main())
