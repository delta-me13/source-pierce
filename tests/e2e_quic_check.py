#!/usr/bin/env python3
"""UDP 传输（QUIC/KCP）的 E2E 检查：TCP echo、出口 PP v2 与 UDP（含 60 KB 分片）。"""

import argparse

from e2e_check import check_echo, check_proxy_v2, check_udp_echo


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--udp-port", type=int, required=True)
    parser.add_argument("--echo-bytes", type=int, default=4 * 1024 * 1024)
    args = parser.parse_args()

    check_echo(args.echo_port, args.echo_bytes)
    check_proxy_v2(args.proxy_port)
    check_udp_echo(args.udp_port, 1)
    check_udp_echo(args.udp_port, 1000)
    check_udp_echo(args.udp_port, 60_000)


if __name__ == "__main__":
    main()
