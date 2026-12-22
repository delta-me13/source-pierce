#!/usr/bin/env python3
"""Compio QUIC E2E 检查：TCP echo 多尺寸 + 出口 PROXY protocol v2。

复用 tests/e2e_check.py 的 check_echo / check_proxy_v2。Compio QUIC 第一版不支持
UDP 隧道，因此不调用 tests/e2e_quic_check.py 的 UDP 检查；共享端口场景继续用
tests/e2e_quic_shared_check.py。
"""

import argparse

from e2e_check import check_echo, check_proxy_v2


def parse_sizes(text: str) -> list[int]:
    sizes: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        size = int(part)
        if size <= 0:
            raise argparse.ArgumentTypeError(f"echo size must be positive: {part}")
        sizes.append(size)
    if not sizes:
        raise argparse.ArgumentTypeError("at least one echo size is required")
    return sizes


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compio QUIC E2E checks: TCP echo sizes and egress PROXY v2"
    )
    parser.add_argument(
        "--echo-port",
        type=int,
        action="append",
        default=[],
        help="echo tunnel port (repeatable; each port runs every size from --bytes)",
    )
    parser.add_argument(
        "--bytes",
        default="65536",
        help="comma separated echo sizes in bytes, default 65536",
    )
    parser.add_argument(
        "--proxy-port",
        type=int,
        action="append",
        default=[],
        help="egress PROXY protocol v2 tunnel port (repeatable)",
    )
    args = parser.parse_args()
    if not args.echo_port and not args.proxy_port:
        parser.error("provide at least one --echo-port or --proxy-port")
    sizes = parse_sizes(args.bytes)
    for port in args.echo_port:
        for size in sizes:
            check_echo(port, size)
    for port in args.proxy_port:
        check_proxy_v2(port)


if __name__ == "__main__":
    main()
