#!/usr/bin/env python3
"""E2E 本地目标：TCP echo、PROXY v2 观察器与 UDP echo/PP v2 目标。"""

import argparse
import socket
import struct
import threading

PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"


def serve(port: int, handler) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=handler, args=(client,), daemon=True).start()


def echo(client: socket.socket) -> None:
    with client:
        while True:
            data = client.recv(65536)
            if not data:
                return
            client.sendall(data)


def proxy_v2(client: socket.socket) -> None:
    with client:
        header = b""
        while len(header) < 16:
            chunk = client.recv(16 - len(header))
            if not chunk:
                return
            header += chunk
        if header[:12] != PROXY_V2_SIGNATURE:
            client.sendall(b"bad signature\n")
            return
        family = header[13]
        address_len = struct.unpack("!H", header[14:16])[0]
        address = b""
        while len(address) < address_len:
            chunk = client.recv(address_len - len(address))
            if not chunk:
                return
            address += chunk
        if family == 0x11:
            source = socket.inet_ntoa(address[0:4])
            destination = socket.inet_ntoa(address[4:8])
            source_port, destination_port = struct.unpack("!HH", address[8:12])
        else:
            source = socket.inet_ntop(socket.AF_INET6, address[0:16])
            destination = socket.inet_ntop(socket.AF_INET6, address[16:32])
            source_port, destination_port = struct.unpack("!HH", address[32:36])
        client.sendall(
            f"{source}:{source_port} -> {destination}:{destination_port}\n".encode()
        )
        # PP 头之后继续 echo，便于检查双向数据。
        while True:
            data = client.recv(65536)
            if not data:
                return
            client.sendall(data)


def bind_udp(port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    return sock


def serve_udp(sock: socket.socket, handler) -> None:
    while True:
        data, peer = sock.recvfrom(65535)
        reply = handler(data)
        if reply is not None:
            sock.sendto(reply, peer)


def udp_echo(data: bytes) -> bytes:
    return data


def udp_proxy_v2(data: bytes) -> bytes | None:
    """校验每个数据报都带 PP v2 DGRAM 头；缺失或畸形时不回复。"""
    if len(data) < 28 or data[:12] != PROXY_V2_SIGNATURE:
        return None
    version_command = data[12]
    family = data[13]
    address_len = struct.unpack("!H", data[14:16])[0]
    if version_command != 0x21 or family not in (0x12, 0x22):
        return None
    header_len = 16 + address_len
    if len(data) < header_len:
        return None
    return data[header_len:]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--udp-echo-port", type=int, required=True)
    parser.add_argument("--udp-proxy-port", type=int, required=True)
    args = parser.parse_args()
    udp_echo_sock = bind_udp(args.udp_echo_port)
    udp_proxy_sock = bind_udp(args.udp_proxy_port)
    print("udp ready", flush=True)
    threading.Thread(
        target=serve, args=(args.echo_port, echo), daemon=True
    ).start()
    threading.Thread(
        target=serve, args=(args.proxy_port, proxy_v2), daemon=True
    ).start()
    threading.Thread(
        target=serve_udp, args=(udp_echo_sock, udp_echo), daemon=True
    ).start()
    threading.Thread(
        target=serve_udp, args=(udp_proxy_sock, udp_proxy_v2), daemon=True
    ).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
