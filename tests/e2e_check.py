#!/usr/bin/env python3
"""对运行中的 srcp 隧道做一次 TCP echo 与 PROXY v2 检查。"""

import argparse
import hashlib
import os
import socket


def read_all(sock: socket.socket) -> bytes:
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def check_echo(port: int, size: int) -> None:
    payload = os.urandom(size)
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        received = read_all(sock)
    if received != payload:
        raise SystemExit(
            f"echo mismatch: sent {len(payload)} bytes ({hashlib.sha256(payload).hexdigest()}), "
            f"received {len(received)} bytes ({hashlib.sha256(received).hexdigest()})"
        )
    print(f"echo ok: {size} bytes")


def check_proxy_v2(port: int) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        reader = sock.makefile("rb")
        line = reader.readline()
        if b"->" not in line:
            raise SystemExit(f"PROXY v2 header missing: {line!r}")
        sock.sendall(b"ping\n")
        echoed = reader.readline()
        if echoed != b"ping\n":
            raise SystemExit(f"PROXY stream echo mismatch: {echoed!r}")
    print(f"proxy v2 ok: {line.decode().strip()}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--echo-bytes", type=int, default=4 * 1024 * 1024)
    args = parser.parse_args()
    check_echo(args.echo_port, args.echo_bytes)
    check_proxy_v2(args.proxy_port)


if __name__ == "__main__":
    main()
