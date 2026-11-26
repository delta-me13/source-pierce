#!/usr/bin/env python3
"""QUIC 共享端口检查：两个 identity 的隧道都能独立 echo。"""

import argparse

from e2e_check import check_echo


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--first-port", type=int, required=True)
    parser.add_argument("--second-port", type=int, required=True)
    args = parser.parse_args()
    check_echo(args.first_port, 64 * 1024)
    check_echo(args.second_port, 64 * 1024)


if __name__ == "__main__":
    main()
