#!/usr/bin/env python3
"""对运行中的 srcp 隧道做一次 TCP/UDP echo 与 PROXY v2 检查。"""

import argparse
import hashlib
import os
import socket
import struct

PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"


def proxy_v2_header(family: int, source: tuple[str, int], destination: tuple[str, int]) -> bytes:
    if family & 0xF0 == 0x10:
        address = socket.inet_aton(source[0]) + socket.inet_aton(destination[0])
    else:
        address = socket.inet_pton(socket.AF_INET6, source[0]) + socket.inet_pton(
            socket.AF_INET6, destination[0]
        )
    address += struct.pack("!HH", source[1], destination[1])
    return (
        PROXY_V2_SIGNATURE
        + bytes([0x21, family])
        + struct.pack("!H", len(address))
        + address
    )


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


def udp_roundtrip(port: int, payload: bytes, attempts: int = 5) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    try:
        for _ in range(attempts):
            sock.sendto(payload, ("127.0.0.1", port))
            try:
                received, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if received != payload:
                raise SystemExit(
                    f"udp echo mismatch: sent {len(payload)} bytes, "
                    f"received {len(received)} bytes"
                )
            return
        raise SystemExit(f"udp echo timeout: {len(payload)} bytes on port {port}")
    finally:
        sock.close()


def check_udp_echo(port: int, size: int) -> None:
    payload = os.urandom(size)
    udp_roundtrip(port, payload)
    print(f"udp echo ok: {size} bytes")


def check_udp_proxy_v2(port: int) -> None:
    # 目标只接受带合法 PP v2 DGRAM 头的数据报；无头数据会被丢弃，
    # 因此能收到 echo 就证明出口 PP 已生效。
    udp_roundtrip(port, b"udp-ping\n")
    print("udp proxy v2 ok")


def check_tcp_ingress_proxy(port: int) -> None:
    header = proxy_v2_header(
        0x11, ("198.51.100.23", 34567), ("203.0.113.9", port)
    )
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(header + b"ingress-ping\n")
        reader = sock.makefile("rb")
        echoed = reader.readline()
        if echoed != b"ingress-ping\n":
            raise SystemExit(f"TCP ingress PP echo mismatch: {echoed!r}")
    print("tcp ingress proxy ok")


def check_tcp_ingress_proxy_v1(port: int) -> None:
    header = (
        f"PROXY TCP4 198.51.100.23 203.0.113.9 34567 {port}\r\n".encode()
    )
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(header + b"v1-ingress\n")
        reader = sock.makefile("rb")
        echoed = reader.readline()
        if echoed != b"v1-ingress\n":
            raise SystemExit(f"TCP ingress PP v1 echo mismatch: {echoed!r}")
    print("tcp ingress proxy v1 ok")


def check_udp_ingress_proxy(port: int) -> None:
    payload = b"udp-ingress\n"
    header = proxy_v2_header(
        0x12, ("198.51.100.23", 34567), ("203.0.113.9", port)
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    try:
        for _ in range(5):
            sock.sendto(header + payload, ("127.0.0.1", port))
            try:
                received, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if received != payload:
                raise SystemExit(
                    f"UDP ingress PP echo mismatch: {received!r}"
                )
            print("udp ingress proxy ok")
            return
        raise SystemExit("UDP ingress PP timeout (header dropped?)")
    finally:
        sock.close()


def check_udp_flow_limit(port: int) -> None:
    first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    first.settimeout(2)
    second.settimeout(2)
    try:
        first.sendto(b"first\n", ("127.0.0.1", port))
        data, _ = first.recvfrom(65535)
        if data != b"first\n":
            raise SystemExit(f"udp limited first flow mismatch: {data!r}")

        second.sendto(b"second\n", ("127.0.0.1", port))
        try:
            data, _ = second.recvfrom(65535)
        except socket.timeout:
            pass
        else:
            raise SystemExit(f"udp_max_flows=1 未阻止第二个映射：{data!r}")

        # 等服务端 udp_idle_timeout=2 回收旧映射后，新源端口应能建立映射。
        import time

        time.sleep(3)
        second.sendto(b"second\n", ("127.0.0.1", port))
        for _ in range(5):
            try:
                data, _ = second.recvfrom(65535)
            except socket.timeout:
                second.sendto(b"second\n", ("127.0.0.1", port))
                continue
            if data == b"second\n":
                print("udp flow limit/idle ok")
                return
            raise SystemExit(f"udp limited second flow mismatch: {data!r}")
        raise SystemExit("udp idle 回收后新映射仍未建立")
    finally:
        first.close()
        second.close()


def expect_udp_drop(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1)
    try:
        sock.sendto(b"no-proxy-header", ("127.0.0.1", port))
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            print("udp ingress PP rejects bare datagram")
            return
        raise SystemExit(f"UDP ingress PP accepted bare datagram: {data!r}")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--udp-port", type=int, required=True)
    parser.add_argument("--udp-proxy-port", type=int, required=True)
    parser.add_argument("--pp-tcp-port", type=int, required=True)
    parser.add_argument("--pp-tcp-direct-port", type=int, required=True)
    parser.add_argument("--pp-udp-direct-port", type=int, required=True)
    parser.add_argument("--pp-udp-port", type=int, required=True)
    parser.add_argument("--udp-limited-port", type=int, required=True)
    parser.add_argument("--pp-tcp-v1-port", type=int, required=True)
    parser.add_argument("--echo-bytes", type=int, default=4 * 1024 * 1024)
    args = parser.parse_args()
    check_echo(args.echo_port, args.echo_bytes)
    check_proxy_v2(args.proxy_port)
    check_udp_echo(args.udp_port, 1)
    check_udp_echo(args.udp_port, 1000)
    check_udp_echo(args.udp_port, 60_000)
    check_udp_proxy_v2(args.udp_proxy_port)
    check_echo(args.pp_tcp_direct_port, 1000)
    check_tcp_ingress_proxy(args.pp_tcp_port)
    check_tcp_ingress_proxy_v1(args.pp_tcp_v1_port)
    check_udp_echo(args.pp_udp_direct_port, 1000)
    check_udp_ingress_proxy(args.pp_udp_port)
    expect_udp_drop(args.pp_udp_port)
    check_udp_flow_limit(args.udp_limited_port)


if __name__ == "__main__":
    main()
