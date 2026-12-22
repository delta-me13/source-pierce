#!/usr/bin/env bash
# Compio ↔ Tokio 跨后端 QUIC 互通 E2E（ADR-0017：两个进程、两个二进制）。
# 覆盖两个方向：Tokio 服务端 + Compio 客户端、Compio 服务端 + Tokio 客户端；
# 每个方向：QUIC 控制握手/注册 + 2 条 QUIC 数据连接 Attach + TCP echo
# （64 KiB / 1 MiB / 4 MiB，含 zstd 与 ALPN/SNI 日志断言）。
# 注意：Tokio 与 Compio 各自只编译一条 QUIC 栈（quinn vs compio-quic），
# 互通依赖双方实现同一 TLS/ALPN/线协议，不共享内存或库。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TOKIO_TARGET_DIR="${TOKIO_TARGET_DIR:-$ROOT/target}"
COMPIO_TARGET_DIR="${COMPIO_TARGET_DIR:-$ROOT/target-compio}"
case "$TOKIO_TARGET_DIR" in /* | [A-Za-z]:[\/]*) ;; *) TOKIO_TARGET_DIR="$ROOT/$TOKIO_TARGET_DIR" ;; esac
case "$COMPIO_TARGET_DIR" in /* | [A-Za-z]:[\/]*) ;; *) COMPIO_TARGET_DIR="$ROOT/$COMPIO_TARGET_DIR" ;; esac
TMP="$ROOT/target/compio-quic-interop-tmp-$$"
# 与 e2e_compio_quic.sh（283xx）、e2e_compio.sh（275xx）、e2e.sh（271xx/272xx）错开。
INTEROP_CONTROL_PORT="${INTEROP_CONTROL_PORT:-28400}"
INTEROP_TUNNEL_PORT="${INTEROP_TUNNEL_PORT:-28401}"
INTEROP_TARGET_PORT="${INTEROP_TARGET_PORT:-28410}"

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
TESTS_NATIVE="$(native_path "$ROOT/tests")"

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
        MINGW* | MSYS* | CYGWIN*) taskkill /F /PID "$pid" >/dev/null 2>&1 || true ;;
        *) kill "$pid" 2>/dev/null || true ;;
    esac
}

cleanup() {
    local rc=$?
    trap - EXIT
    stop_pid "$CLIENT_PID"; stop_pid "$SERVER_PID"; stop_pid "$TARGET_PID"
    if [ "$rc" -ne 0 ]; then
        echo "Compio QUIC 互操作 E2E 失败（exit=$rc），日志尾部：" >&2
        for f in "$TMP"/*.log; do
            [ -f "$f" ] || continue
            echo "----- $f -----" >&2
            tail -30 "$f" >&2 || true
        done
    fi
    if [ -z "${KEEP:-}" ]; then rm -rf "$TMP" || true; else echo "保留现场：$TMP" >&2; fi
    exit "$rc"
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
        if [ "$(grep -c -- "$text" "$file" 2>/dev/null || true)" -ge "$count" ]; then return 0; fi
        sleep 0.25
    done
    echo "日志 $file 未出现 $count 次：$text" >&2
    tail -60 "$file" >&2 || true
    return 1
}

TOKIO_SERVER="$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE"
TOKIO_CLIENT="$TOKIO_TARGET_DIR/$PROFILE/srcp-client$EXE"
COMPIO_SERVER="$COMPIO_TARGET_DIR/$PROFILE/srcp-server$EXE"
COMPIO_CLIENT="$COMPIO_TARGET_DIR/$PROFILE/srcp-client$EXE"
for bin in "$TOKIO_SERVER" "$TOKIO_CLIENT" "$COMPIO_SERVER" "$COMPIO_CLIENT"; do
    if [ ! -x "$bin" ]; then
        echo "缺少二进制：$bin（Tokio: cargo build -p srcp-server -p srcp-client；Compio: CARGO_TARGET_DIR=target-compio cargo build -p srcp-server -p srcp-client --no-default-features --features compio-backend）" >&2
        exit 1
    fi
done

mkdir -p "$TMP/keys"
"$TOKIO_SERVER" keygen --out "$TMP_NATIVE/keys/server-k1.key" >/dev/null
TOKEN="$("$TOKIO_SERVER" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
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

cat >"$TMP_NATIVE/server.toml" <<EOF
[server]
public_listen = "127.0.0.1"
stream_window_bytes = 262144
connection_window_bytes = 262144
max_client_buffer_bytes = 33554432

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_quic = "127.0.0.1:$INTEROP_CONTROL_PORT"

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
transport = "quic"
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

# 一个方向：server_bin 的服务端 + client_bin 的客户端；共享同一份 QUIC 配置。
run_direction() {
    local label="$1" server_bin="$2" client_bin="$3"
    local server_log="$TMP/$label-server.log" client_log="$TMP/$label-client.log"
    echo "== 跨后端 QUIC 互通：$label =="
    stop_pid "$CLIENT_PID"; stop_pid "$SERVER_PID"
    CLIENT_PID=""; SERVER_PID=""
    sleep 0.4
    "$server_bin" --config "$TMP_NATIVE/server.toml" >"$server_log" 2>&1 &
    SERVER_PID=$!
    wait_log "$server_log" "QUIC 控制监听" 1 120
    wait_port "$INTEROP_TUNNEL_PORT"
    "$client_bin" --config "$TMP_NATIVE/client.toml" >"$client_log" 2>&1 &
    CLIENT_PID=$!
    wait_log "$client_log" "注册完成" 1 160
    wait_log "$client_log" "数据连接 conn=" 2 160
    wait_log "$client_log" "已建立" 2 160
    wait_log "$client_log" "QUIC 已连接" 3 160
    wait_log "$client_log" "zstd=true" 1 160
    wait_log "$server_log" "QUIC 连接 .* 已认证：" 3 160
    wait_log "$server_log" "数据连接已绑定" 2 160
    wait_log "$server_log" "ALPN=srcp/1" 3 160
    wait_log "$server_log" "SNI=.*srcp" 3 160
    "$PYTHON" "$TESTS_NATIVE/e2e_compio_quic_check.py"         --echo-port "$INTEROP_TUNNEL_PORT"         --bytes 65536,1048576,4194304
    echo "互通方向 $label ok"
}

run_direction "tokio-server+compio-client" "$TOKIO_SERVER" "$COMPIO_CLIENT"
run_direction "compio-server+tokio-client" "$COMPIO_SERVER" "$TOKIO_CLIENT"

echo "COMPIO QUIC INTEROP E2E ok"
