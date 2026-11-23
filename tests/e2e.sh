#!/usr/bin/env bash
# P1 端到端检查：固定连接池、双向大流量、PROXY v2、控制连接重连。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TMP="$ROOT/target/e2e-tmp-$$"
CONTROL_PORT="${CONTROL_PORT:-27100}"
ECHO_TUNNEL_PORT="${ECHO_TUNNEL_PORT:-27101}"
PROXY_TUNNEL_PORT="${PROXY_TUNNEL_PORT:-27102}"
ECHO_TARGET_PORT="${ECHO_TARGET_PORT:-27201}"
PROXY_TARGET_PORT="${PROXY_TARGET_PORT:-27202}"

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
SERVER_BIN="$ROOT/target/$PROFILE/srcp-server$EXE"
CLIENT_BIN="$ROOT/target/$PROFILE/srcp-client$EXE"
PYTHON="${PYTHON:-python}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    PYTHON=python3
fi

SERVER_PID=""
CLIENT_PID=""
TARGET_PID=""

cleanup() {
    for pid in "$CLIENT_PID" "$SERVER_PID" "$TARGET_PID"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

wait_port() {
    "$PYTHON" - "$1" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 30
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            raise SystemExit(0)
    except OSError:
        time.sleep(0.2)
raise SystemExit(f"port {port} did not open")
PY
}

wait_log() {
    local file="$1" text="$2" count="${3:-1}"
    for _ in $(seq 1 120); do
        if [ "$(grep -c "$text" "$file" 2>/dev/null || true)" -ge "$count" ]; then
            return 0
        fi
        sleep 0.5
    done
    echo "日志 $file 未出现 $count 次：$text" >&2
    tail -50 "$file" >&2 || true
    return 1
}

if [ ! -x "$SERVER_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
    echo "缺少二进制，请先运行 cargo build --workspace" >&2
    exit 1
fi

mkdir -p "$TMP/keys"
"$SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k1.key" >/dev/null
TOKEN="$("$SERVER_BIN" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
if [ -z "$TOKEN" ]; then
    echo "生成 token 失败" >&2
    exit 1
fi

cat >"$TMP/server.toml" <<EOF
[server]
public_listen = "127.0.0.1"
stream_window_bytes = 65536
connection_window_bytes = 262144
max_client_buffer_bytes = 1048576

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_tcp = "127.0.0.1:$CONTROL_PORT"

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
remote_port = $ECHO_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp"
proto = "tcp"
remote_port = $PROXY_TUNNEL_PORT

[server.pool]
max_data_connections_per_client = 4
EOF

cat >"$TMP/client.toml" <<EOF
[client]
server = "127.0.0.1:$CONTROL_PORT"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN"
data_connections = 2
max_frame = 16384
stream_window_bytes = 65536
connection_window_bytes = 262144
max_buffer_bytes = 1048576
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
proxy_protocol = "off"

[[client.tunnel]]
user = "alice"
name = "pp"
target = "127.0.0.1:$PROXY_TARGET_PORT"
proxy_protocol = "v2"
EOF

cd "$ROOT"
"$PYTHON" tests/e2e_targets.py \
    --echo-port "$ECHO_TARGET_PORT" \
    --proxy-port "$PROXY_TARGET_PORT" \
    >"$TMP/targets.log" 2>&1 &
TARGET_PID=$!
wait_port "$ECHO_TARGET_PORT"
wait_port "$PROXY_TARGET_PORT"

"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_port "$PROXY_TUNNEL_PORT"

"$CLIENT_BIN" --config "$TMP_NATIVE/client.toml" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
wait_log "$TMP/client.log" "注册完成"

echo "== 首次检查：4 MiB echo + PROXY v2 =="
"$PYTHON" tests/e2e_check.py \
    --echo-port "$ECHO_TUNNEL_PORT" \
    --proxy-port "$PROXY_TUNNEL_PORT"

echo "== 重启服务端，等待客户端指数退避重连并重新注册 =="
kill "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
sleep 2
"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server2.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_port "$PROXY_TUNNEL_PORT"
wait_log "$TMP/client.log" "注册完成" 2

echo "== 重连后检查 =="
"$PYTHON" tests/e2e_check.py \
    --echo-port "$ECHO_TUNNEL_PORT" \
    --proxy-port "$PROXY_TUNNEL_PORT"

echo "E2E ok"
