#!/usr/bin/env python3
"""E2E 本地目标：TCP echo 与 PROXY protocol v2 观察器。"""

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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    args = parser.parse_args()
    threading.Thread(
        target=serve, args=(args.echo_port, echo), daemon=True
    ).start()
    threading.Thread(
        target=serve, args=(args.proxy_port, proxy_v2), daemon=True
    ).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
