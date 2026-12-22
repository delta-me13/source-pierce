#!/usr/bin/env bash
# Compio ↔ Tokio 跨后端互通 E2E（ADR-0017 第 7 条：两个进程、两个二进制）。
# 覆盖两个方向：Tokio 服务端 + Compio 客户端、Compio 服务端 + Tokio 客户端；
# 每个方向：TCP 控制握手/注册 + 2 条数据连接 Attach + TCP echo（64 KiB/1 MiB/4 MiB）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TOKIO_TARGET_DIR="${TOKIO_TARGET_DIR:-$ROOT/target}"
COMPIO_TARGET_DIR="${COMPIO_TARGET_DIR:-$ROOT/target-compio}"
case "$TOKIO_TARGET_DIR" in /* | [A-Za-z]:[\\/]*) ;; *) TOKIO_TARGET_DIR="$ROOT/$TOKIO_TARGET_DIR" ;; esac
case "$COMPIO_TARGET_DIR" in /* | [A-Za-z]:[\\/]*) ;; *) COMPIO_TARGET_DIR="$ROOT/$COMPIO_TARGET_DIR" ;; esac
TMP="$ROOT/target/compio-interop-tmp-$$"
# 与 e2e_compio.sh（27500/27601 段）及 e2e.sh（27100/27200 段）错开，
# 便于脚本同时运行时端口不冲突。
INTEROP_CONTROL_PORT="${INTEROP_CONTROL_PORT:-28000}"
INTEROP_TUNNEL_PORT="${INTEROP_TUNNEL_PORT:-28001}"
INTEROP_TARGET_PORT="${INTEROP_TARGET_PORT:-28011}"

native_path() {
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*)
            case "$1" in
                /[a-zA-Z]/*)
                    local drive
                    drive="$(printf '%s' "${1:1:1}" | tr '[:lower:]' '[:upper:]')"
                    printf '%s:/%s' "$drive" "${1:3}"
                    ;;
                *) printf '%s' "$1" ;;
            esac
            ;;
        *) printf '%s' "$1" ;;
    esac
}
TMP_NATIVE="$(native_path "$TMP")"

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) EXE=".exe" ;;
    *) EXE="" ;;
esac
PYTHON="${PYTHON:-python}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then PYTHON=python3; fi

TARGET_PID=""
SERVER_PID=""
CLIENT_PID=""

stop_pid() {
    local pid="$1"
    [ -n "$pid" ] || return 0
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) taskkill /F /PID "$pid" >/dev/null 2>&1 || taskkill //F //PID "$pid" >/dev/null 2>&1 || true ;;
        *) kill "$pid" 2>/dev/null || true ;;
    esac
}

cleanup() {
    stop_pid "$CLIENT_PID"; stop_pid "$SERVER_PID"; stop_pid "$TARGET_PID"
    if [ -z "${KEEP:-}" ]; then rm -rf "$TMP"; else echo "保留现场：$TMP" >&2; fi
}
trap cleanup EXIT

wait_port() {
    "$PYTHON" - "$1" <<'PY'
import socket, sys, time
port = int(sys.argv[1]); deadline = time.time() + 30
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5): raise SystemExit(0)
    except OSError: time.sleep(0.2)
raise SystemExit(f"port {port} did not open")
PY
}

wait_log() {
    local file="$1" text="$2" count="${3:-1}" attempts="${4:-160}"
    for _ in $(seq 1 "$attempts"); do
        if [ "$(grep -c "$text" "$file" 2>/dev/null || true)" -ge "$count" ]; then return 0; fi
        sleep 0.25
    done
    echo "日志 $file 未出现 $count 次：$text" >&2
    tail -60 "$file" >&2 || true
    return 1
}

if [ ! -x "$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE" ] || [ ! -x "$TOKIO_TARGET_DIR/$PROFILE/srcp-client$EXE" ]; then
    echo "缺少 Tokio 二进制，请先运行：cargo build -p srcp-server -p srcp-client" >&2; exit 1
fi
if [ ! -x "$COMPIO_TARGET_DIR/$PROFILE/srcp-server$EXE" ] || [ ! -x "$COMPIO_TARGET_DIR/$PROFILE/srcp-client$EXE" ]; then
    echo "缺少 Compio 二进制，请先运行：CARGO_TARGET_DIR=$COMPIO_TARGET_DIR cargo build -p srcp-server -p srcp-client --no-default-features --features compio-backend" >&2; exit 1
fi

mkdir -p "$TMP/keys"
"$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE" keygen --out "$TMP_NATIVE/keys/server-k1.key" >/dev/null
TOKEN="$("$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
if [ -z "$TOKEN" ]; then echo "生成 token 失败" >&2; exit 1; fi

cat >"$TMP/echo_target.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
listener = socket.socket(); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port)); listener.listen(128)
def handle(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally: conn.close()
while True:
    conn, _ = listener.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY

cat >"$TMP/echo_check.py" <<'PY'
import os, socket, sys
port = int(sys.argv[1]); size = int(sys.argv[2])
payload = os.urandom(size)
with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
    sock.sendall(payload); sock.shutdown(socket.SHUT_WR)
    chunks = []; received = 0
    while received < size:
        chunk = sock.recv(65536)
        if not chunk: break
        received += len(chunk); chunks.append(chunk)
if b"".join(chunks) != payload:
    raise SystemExit(f"sent {size} bytes, got {received}")
print(f"echo ok: {size} bytes", flush=True)
PY

cat >"$TMP_NATIVE/server.toml" <<EOF
[server]
public_listen = "127.0.0.1"
stream_window_bytes = 262144
connection_window_bytes = 262144
max_client_buffer_bytes = 33554432

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_tcp = "127.0.0.1:$INTEROP_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]
enabled = true

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $INTEROP_TUNNEL_PORT

[server.pool]
max_data_connections_per_client = 4
EOF

cat >"$TMP_NATIVE/client.toml" <<EOF
[client]
server = "127.0.0.1:$INTEROP_CONTROL_PORT"
transport = "tcp"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN"
data_connections = 2
max_frame = 16384
stream_window_bytes = 262144
connection_window_bytes = 262144
max_buffer_bytes = 33554432
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$INTEROP_TARGET_PORT"
proxy_protocol = "off"
EOF

"$PYTHON" "$TMP_NATIVE/echo_target.py" "$INTEROP_TARGET_PORT" >"$TMP/target.log" 2>&1 &
TARGET_PID=$!
wait_port "$INTEROP_TARGET_PORT"

# 一个方向：server_backend 的服务端 + client_backend 的客户端。
run_direction() {
    local server_backend="$1" client_backend="$2" label="$1-server+$2-client"
    local server_bin="$3" client_bin="$4"
    local server_log="$TMP/$label-server.log" client_log="$TMP/$label-client.log"
    echo "== 跨后端互通：$label =="
    stop_pid "$CLIENT_PID"; stop_pid "$SERVER_PID"
    CLIENT_PID=""; SERVER_PID=""
    sleep 0.3
    "$server_bin" --config "$TMP_NATIVE/server.toml" >"$server_log" 2>&1 &
    SERVER_PID=$!
    wait_port "$INTEROP_CONTROL_PORT"
    wait_port "$INTEROP_TUNNEL_PORT"
    "$client_bin" --config "$TMP_NATIVE/client.toml" >"$client_log" 2>&1 &
    CLIENT_PID=$!
    wait_log "$client_log" "注册完成" 1
    # 客户端两条数据连接都已建立（每条打印「数据连接 conn=N 已建立」）。
    wait_log "$client_log" "数据连接 conn=" 2
    # 服务端日志按后端不同用词不同，统一确认两条数据连接已完成 Attach。
    wait_log "$server_log" "数据连接" 2
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$INTEROP_TUNNEL_PORT" 65536
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$INTEROP_TUNNEL_PORT" 1048576
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$INTEROP_TUNNEL_PORT" 4194304
    echo "互通方向 $label ok（$server_backend 服务端 / $client_backend 客户端）"
}

run_direction "tokio" "compio" "$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE" "$COMPIO_TARGET_DIR/$PROFILE/srcp-client$EXE"
run_direction "compio" "tokio" "$COMPIO_TARGET_DIR/$PROFILE/srcp-server$EXE" "$TOKIO_TARGET_DIR/$PROFILE/srcp-client$EXE"

echo "COMPIO INTEROP E2E ok"
