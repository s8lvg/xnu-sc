#!/usr/bin/env python3
"""Populate Redis with mixed-size keys to perturb allocator state.

This intentionally uses only the Python standard library so it can run on the
lab hosts without extra packages. It speaks enough RESP to issue SET/DEL.
"""

from __future__ import annotations

import argparse
import os
import random
import socket
import sys
from typing import Iterable


def resp_command(*parts: bytes | str) -> bytes:
    out = [f"*{len(parts)}\r\n".encode()]
    for part in parts:
        if isinstance(part, str):
            part = part.encode()
        out.append(f"${len(part)}\r\n".encode())
        out.append(part)
        out.append(b"\r\n")
    return b"".join(out)


def read_reply(sock: socket.socket):
    prefix = sock.recv(1)
    if not prefix:
        raise RuntimeError("Redis closed connection")
    line = b""
    while not line.endswith(b"\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("Redis closed connection while reading reply")
        line += chunk
    if prefix == b"+":
        return line[:-2].decode(errors="replace")
    if prefix == b":":
        return int(line[:-2])
    if prefix == b"-":
        raise RuntimeError(line[:-2].decode(errors="replace"))
    if prefix == b"$":
        n = int(line[:-2])
        if n < 0:
            return None
        data = b""
        while len(data) < n + 2:
            data += sock.recv(n + 2 - len(data))
        return data[:n]
    raise RuntimeError(f"unsupported Redis reply prefix {prefix!r}")


def batched(items: list[bytes], batch_size: int) -> Iterable[list[bytes]]:
    for i in range(0, len(items), batch_size):
        yield items[i : i + batch_size]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=6392)
    p.add_argument("--prefix", default="pollute")
    p.add_argument("--objects", type=int, default=20000)
    p.add_argument(
        "--sizes",
        default="64,96,128,160,192,224,256,320,384,512",
        help="comma-separated Redis value sizes",
    )
    p.add_argument("--delete-frac", type=float, default=0.35)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--batch", type=int, default=500)
    args = p.parse_args()

    sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
    if not sizes:
        raise SystemExit("no sizes configured")
    rnd = random.Random(args.seed)

    keys = [f"{args.prefix}:{i:08d}".encode() for i in range(args.objects)]
    values = {
        size: bytes(rnd.getrandbits(8) for _ in range(size))
        for size in sorted(set(sizes))
    }

    with socket.create_connection((args.host, args.port), timeout=30) as sock:
        sock.settimeout(120)

        commands: list[bytes] = []
        for key in keys:
            size = rnd.choice(sizes)
            commands.append(resp_command("SET", key, values[size]))

        for batch in batched(commands, args.batch):
            sock.sendall(b"".join(batch))
            for _ in batch:
                read_reply(sock)

        del_count = int(args.objects * args.delete_frac)
        delete_keys = rnd.sample(keys, del_count) if del_count else []
        commands = [resp_command("DEL", key) for key in delete_keys]
        for batch in batched(commands, args.batch):
            sock.sendall(b"".join(batch))
            for _ in batch:
                read_reply(sock)

    print(
        f"polluted redis port={args.port} prefix={args.prefix} "
        f"objects={args.objects} deleted={len(delete_keys)} sizes={','.join(map(str, sizes))}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
