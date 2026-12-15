#!/usr/bin/env bash
# P4 端到端检查：TCP/KCP/QUIC 传输、TCP/UDP 转发、出口/入口 PP、UDP 限额、控制连接重连。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TMP="$ROOT/target/e2e-tmp-$$"
CONTROL_PORT="${CONTROL_PORT:-27100}"
ECHO_TUNNEL_PORT="${ECHO_TUNNEL_PORT:-27101}"
PROXY_TUNNEL_PORT="${PROXY_TUNNEL_PORT:-27102}"
UDP_TUNNEL_PORT="${UDP_TUNNEL_PORT:-27103}"
UDP_PP_TUNNEL_PORT="${UDP_PP_TUNNEL_PORT:-27104}"
PP_TCP_TUNNEL_PORT="${PP_TCP_TUNNEL_PORT:-27105}"
PP_TCP_PORT="${PP_TCP_PORT:-27106}"
PP_UDP_TUNNEL_PORT="${PP_UDP_TUNNEL_PORT:-27107}"
PP_UDP_PORT="${PP_UDP_PORT:-27108}"
UDP_LIMITED_TUNNEL_PORT="${UDP_LIMITED_TUNNEL_PORT:-27109}"
PP_TCP_V1_TUNNEL_PORT="${PP_TCP_V1_TUNNEL_PORT:-27110}"
PP_TCP_V1_PORT="${PP_TCP_V1_PORT:-27111}"
ECHO_TARGET_PORT="${ECHO_TARGET_PORT:-27201}"
PROXY_TARGET_PORT="${PROXY_TARGET_PORT:-27202}"
UDP_ECHO_TARGET_PORT="${UDP_ECHO_TARGET_PORT:-27203}"
UDP_PP_TARGET_PORT="${UDP_PP_TARGET_PORT:-27204}"
QUIC_CONTROL_PORT="${QUIC_CONTROL_PORT:-27120}"
QUIC_ECHO_TUNNEL_PORT="${QUIC_ECHO_TUNNEL_PORT:-27121}"
QUIC_UDP_TUNNEL_PORT="${QUIC_UDP_TUNNEL_PORT:-27122}"
QUIC_PP_TUNNEL_PORT="${QUIC_PP_TUNNEL_PORT:-27123}"
QUIC_SHARED_PORT="${QUIC_SHARED_PORT:-27130}"
QUIC_SHARED_A_PORT="${QUIC_SHARED_A_PORT:-27131}"
QUIC_SHARED_B_PORT="${QUIC_SHARED_B_PORT:-27132}"
KCP_CONTROL_PORT="${KCP_CONTROL_PORT:-27140}"
KCP_ECHO_TUNNEL_PORT="${KCP_ECHO_TUNNEL_PORT:-27141}"
KCP_UDP_TUNNEL_PORT="${KCP_UDP_TUNNEL_PORT:-27142}"
KCP_PP_TUNNEL_PORT="${KCP_PP_TUNNEL_PORT:-27143}"
KCP_SHARED_PORT="${KCP_SHARED_PORT:-27150}"
KCP_SHARED_A_PORT="${KCP_SHARED_A_PORT:-27151}"
KCP_SHARED_B_PORT="${KCP_SHARED_B_PORT:-27152}"
KCP_NO_COOKIE_CONTROL_PORT="${KCP_NO_COOKIE_CONTROL_PORT:-27160}"
KCP_NO_COOKIE_ECHO_TUNNEL_PORT="${KCP_NO_COOKIE_ECHO_TUNNEL_PORT:-27161}"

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
QUIC_SERVER_PID=""
QUIC_CLIENT_PID=""
QUIC_SHARED_SERVER_PID=""
QUIC_SHARED_CLIENT_A_PID=""
QUIC_SHARED_CLIENT_B_PID=""
KCP_SERVER_PID=""
KCP_CLIENT_PID=""
KCP_SHARED_SERVER_PID=""
KCP_SHARED_CLIENT_A_PID=""
KCP_SHARED_CLIENT_B_PID=""
KCP_NO_COOKIE_SERVER_PID=""
KCP_NO_COOKIE_CLIENT_PID=""
TARGET_PID=""

cleanup() {
    for pid in "$KCP_NO_COOKIE_SERVER_PID" "$KCP_NO_COOKIE_CLIENT_PID" "$KCP_SHARED_CLIENT_B_PID" "$KCP_SHARED_CLIENT_A_PID" "$KCP_SHARED_SERVER_PID" "$KCP_CLIENT_PID" "$KCP_SERVER_PID" "$QUIC_SHARED_CLIENT_B_PID" "$QUIC_SHARED_CLIENT_A_PID" "$QUIC_SHARED_SERVER_PID" "$QUIC_CLIENT_PID" "$QUIC_SERVER_PID" "$CLIENT_PID" "$SERVER_PID" "$TARGET_PID"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    if [ -z "${KEEP:-}" ]; then
        rm -rf "$TMP"
    else
        echo "保留现场：$TMP" >&2
    fi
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
    local file="$1" text="$2" count="${3:-1}" attempts="${4:-120}"
    for _ in $(seq 1 "$attempts"); do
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
trusted_proxies = ["127.0.0.1/32"]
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

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp"
proto = "udp"
remote_port = $UDP_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp-pp"
proto = "udp"
remote_port = $UDP_PP_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp-in"
proto = "tcp"
remote_port = $PP_TCP_TUNNEL_PORT
proxy_protocol = "v2"
proxy_protocol_port = $PP_TCP_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp-in"
proto = "udp"
remote_port = $PP_UDP_TUNNEL_PORT
proxy_protocol = "v2"
proxy_protocol_port = $PP_UDP_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp-limited"
proto = "udp"
remote_port = $UDP_LIMITED_TUNNEL_PORT
udp_max_flows = 1
udp_idle_timeout = 2

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp-in-v1"
proto = "tcp"
remote_port = $PP_TCP_V1_TUNNEL_PORT
proxy_protocol = "v1"
proxy_protocol_port = $PP_TCP_V1_PORT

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

[[client.tunnel]]
user = "alice"
name = "udp"
target = "udp://127.0.0.1:$UDP_ECHO_TARGET_PORT"
proxy_protocol = "off"

[[client.tunnel]]
user = "alice"
name = "udp-pp"
target = "udp://127.0.0.1:$UDP_PP_TARGET_PORT"
proxy_protocol = "v2"

[[client.tunnel]]
user = "alice"
name = "pp-in"
target = "127.0.0.1:$ECHO_TARGET_PORT"
proxy_protocol = "off"

[[client.tunnel]]
user = "alice"
name = "udp-in"
target = "udp://127.0.0.1:$UDP_ECHO_TARGET_PORT"
proxy_protocol = "off"

[[client.tunnel]]
user = "alice"
name = "udp-limited"
target = "udp://127.0.0.1:$UDP_ECHO_TARGET_PORT"
proxy_protocol = "off"
udp_idle_timeout = 2

[[client.tunnel]]
user = "alice"
name = "pp-in-v1"
target = "127.0.0.1:$ECHO_TARGET_PORT"
proxy_protocol = "off"
EOF

cd "$ROOT"
"$PYTHON" tests/e2e_targets.py \
    --echo-port "$ECHO_TARGET_PORT" \
    --proxy-port "$PROXY_TARGET_PORT" \
    --udp-echo-port "$UDP_ECHO_TARGET_PORT" \
    --udp-proxy-port "$UDP_PP_TARGET_PORT" \
    >"$TMP/targets.log" 2>&1 &
TARGET_PID=$!
wait_port "$ECHO_TARGET_PORT"
wait_port "$PROXY_TARGET_PORT"
wait_log "$TMP/targets.log" "udp ready"

"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_port "$PROXY_TUNNEL_PORT"
wait_port "$PP_TCP_TUNNEL_PORT"
wait_port "$PP_TCP_PORT"
wait_port "$PP_TCP_V1_TUNNEL_PORT"
wait_port "$PP_TCP_V1_PORT"

"$CLIENT_BIN" --config "$TMP_NATIVE/client.toml" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
wait_log "$TMP/client.log" "注册完成"
wait_log "$TMP/client.log" "数据连接 conn=" 2

echo "== 首次检查：4 MiB echo + PROXY v2 =="
"$PYTHON" tests/e2e_check.py \
    --echo-port "$ECHO_TUNNEL_PORT" \
    --proxy-port "$PROXY_TUNNEL_PORT" \
    --udp-port "$UDP_TUNNEL_PORT" \
    --udp-proxy-port "$UDP_PP_TUNNEL_PORT" \
    --pp-tcp-port "$PP_TCP_PORT" \
    --pp-tcp-direct-port "$PP_TCP_TUNNEL_PORT" \
    --pp-udp-direct-port "$PP_UDP_TUNNEL_PORT" \
    --pp-udp-port "$PP_UDP_PORT" \
    --udp-limited-port "$UDP_LIMITED_TUNNEL_PORT" \
    --pp-tcp-v1-port "$PP_TCP_V1_PORT"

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
wait_port "$PP_TCP_TUNNEL_PORT"
wait_port "$PP_TCP_PORT"
wait_port "$PP_TCP_V1_TUNNEL_PORT"
wait_port "$PP_TCP_V1_PORT"
wait_log "$TMP/client.log" "注册完成" 2
wait_log "$TMP/client.log" "数据连接 conn=" 4

echo "== 重连后检查 =="
"$PYTHON" tests/e2e_check.py \
    --echo-port "$ECHO_TUNNEL_PORT" \
    --proxy-port "$PROXY_TUNNEL_PORT" \
    --udp-port "$UDP_TUNNEL_PORT" \
    --udp-proxy-port "$UDP_PP_TUNNEL_PORT" \
    --pp-tcp-port "$PP_TCP_PORT" \
    --pp-tcp-direct-port "$PP_TCP_TUNNEL_PORT" \
    --pp-udp-direct-port "$PP_UDP_TUNNEL_PORT" \
    --pp-udp-port "$PP_UDP_PORT" \
    --udp-limited-port "$UDP_LIMITED_TUNNEL_PORT" \
    --pp-tcp-v1-port "$PP_TCP_V1_PORT"


echo "== KCP 传输：控制连接 + 2 条数据连接 + TCP/UDP + 出口 PP v2 =="
cat >"$TMP/server-kcp.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_kcp = "127.0.0.1:$KCP_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $KCP_ECHO_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp"
proto = "tcp"
remote_port = $KCP_PP_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp"
proto = "udp"
remote_port = $KCP_UDP_TUNNEL_PORT
EOF

cat >"$TMP/client-kcp.toml" <<EOF
[client]
server = "127.0.0.1:$KCP_CONTROL_PORT"
transport = "kcp"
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

[[client.tunnel]]
user = "alice"
name = "pp"
target = "127.0.0.1:$PROXY_TARGET_PORT"
proxy_protocol = "v2"

[[client.tunnel]]
user = "alice"
name = "udp"
target = "udp://127.0.0.1:$UDP_ECHO_TARGET_PORT"
EOF

"$SERVER_BIN" --config "$TMP_NATIVE/server-kcp.toml" >"$TMP/server-kcp.log" 2>&1 &
KCP_SERVER_PID=$!
wait_log "$TMP/server-kcp.log" "KCP 控制监听"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-kcp.toml" >"$TMP/client-kcp.log" 2>&1 &
KCP_CLIENT_PID=$!
wait_log "$TMP/client-kcp.log" "注册完成"
wait_log "$TMP/client-kcp.log" "数据连接 conn=" 2
sleep 1
"$PYTHON" tests/e2e_quic_check.py \
    --echo-port "$KCP_ECHO_TUNNEL_PORT" \
    --proxy-port "$KCP_PP_TUNNEL_PORT" \
    --udp-port "$KCP_UDP_TUNNEL_PORT"
grep -q "KCP 连接" "$TMP/server-kcp.log"

echo "== KCP 重启重连（KCP 无 FIN；控制 Ping 触发重传/空闲超时后重连）=="
kill "$KCP_SERVER_PID"
wait "$KCP_SERVER_PID" 2>/dev/null || true
KCP_SERVER_PID=""
sleep 2
"$SERVER_BIN" --config "$TMP_NATIVE/server-kcp.toml" >"$TMP/server-kcp2.log" 2>&1 &
KCP_SERVER_PID=$!
wait_log "$TMP/server-kcp2.log" "KCP 控制监听"
wait_log "$TMP/client-kcp.log" "注册完成" 2 240
wait_log "$TMP/client-kcp.log" "数据连接 conn=" 4 240
"$PYTHON" tests/e2e_quic_check.py \
    --echo-port "$KCP_ECHO_TUNNEL_PORT" \
    --proxy-port "$KCP_PP_TUNNEL_PORT" \
    --udp-port "$KCP_UDP_TUNNEL_PORT"

echo "== KCP cookie=false：止血版行为端到端（首包即建会话，无挑战往返）=="
cat >"$TMP/server-kcp-nocookie.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[server.kcp]
cookie = false

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_kcp = "127.0.0.1:$KCP_NO_COOKIE_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $KCP_NO_COOKIE_ECHO_TUNNEL_PORT
EOF

cat >"$TMP/client-kcp-nocookie.toml" <<EOF
[client]
server = "127.0.0.1:$KCP_NO_COOKIE_CONTROL_PORT"
transport = "kcp"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN"
data_connections = 1
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
EOF

"$SERVER_BIN" --config "$TMP_NATIVE/server-kcp-nocookie.toml" >"$TMP/server-kcp-nocookie.log" 2>&1 &
KCP_NO_COOKIE_SERVER_PID=$!
wait_log "$TMP/server-kcp-nocookie.log" "KCP 控制监听"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-kcp-nocookie.toml" >"$TMP/client-kcp-nocookie.log" 2>&1 &
KCP_NO_COOKIE_CLIENT_PID=$!
wait_log "$TMP/client-kcp-nocookie.log" "注册完成"
wait_log "$TMP/client-kcp-nocookie.log" "数据连接 conn=" 1
"$PYTHON" - "$KCP_NO_COOKIE_ECHO_TUNNEL_PORT" <<'PYEOF'
import socket
import sys

port = int(sys.argv[1])
with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
    sock.sendall(b"nocookie-echo")
    data = sock.recv(1024)
assert data == b"nocookie-echo", f"echo 不匹配：{data!r}"
print("kcp cookie=false echo ok")
PYEOF
kill "$KCP_NO_COOKIE_SERVER_PID" "$KCP_NO_COOKIE_CLIENT_PID" 2>/dev/null || true
wait "$KCP_NO_COOKIE_SERVER_PID" 2>/dev/null || true
wait "$KCP_NO_COOKIE_CLIENT_PID" 2>/dev/null || true
KCP_NO_COOKIE_SERVER_PID=""
KCP_NO_COOKIE_CLIENT_PID=""

echo "== QUIC 传输：控制连接 + 2 条数据连接 + TCP/UDP + 出口 PP v2 =="
cat >"$TMP/server-quic.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_quic = "127.0.0.1:$QUIC_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $QUIC_ECHO_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp"
proto = "tcp"
remote_port = $QUIC_PP_TUNNEL_PORT

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "udp"
proto = "udp"
remote_port = $QUIC_UDP_TUNNEL_PORT
EOF

cat >"$TMP/client-quic.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_CONTROL_PORT"
transport = "quic"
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

[[client.tunnel]]
user = "alice"
name = "pp"
target = "127.0.0.1:$PROXY_TARGET_PORT"
proxy_protocol = "v2"

[[client.tunnel]]
user = "alice"
name = "udp"
target = "udp://127.0.0.1:$UDP_ECHO_TARGET_PORT"
EOF

"$SERVER_BIN" --config "$TMP_NATIVE/server-quic.toml" >"$TMP/server-quic.log" 2>&1 &
QUIC_SERVER_PID=$!
wait_log "$TMP/server-quic.log" "QUIC 控制监听"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-quic.toml" >"$TMP/client-quic.log" 2>&1 &
QUIC_CLIENT_PID=$!
wait_log "$TMP/client-quic.log" "注册完成"
wait_log "$TMP/client-quic.log" "数据连接 conn=" 2
sleep 1
"$PYTHON" tests/e2e_quic_check.py \
    --echo-port "$QUIC_ECHO_TUNNEL_PORT" \
    --proxy-port "$QUIC_PP_TUNNEL_PORT" \
    --udp-port "$QUIC_UDP_TUNNEL_PORT"

echo "== QUIC 重启重连 =="
kill "$QUIC_SERVER_PID"
wait "$QUIC_SERVER_PID" 2>/dev/null || true
QUIC_SERVER_PID=""
sleep 2
"$SERVER_BIN" --config "$TMP_NATIVE/server-quic.toml" >"$TMP/server-quic2.log" 2>&1 &
QUIC_SERVER_PID=$!
wait_log "$TMP/server-quic2.log" "QUIC 控制监听"
# QUIC 在服务端被 kill 后要等 60 s 空闲超时才会把控制连接判死，比 TCP 慢。
wait_log "$TMP/client-quic.log" "注册完成" 2 260
wait_log "$TMP/client-quic.log" "数据连接 conn=" 4 260
"$PYTHON" tests/e2e_quic_check.py \
    --echo-port "$QUIC_ECHO_TUNNEL_PORT" \
    --proxy-port "$QUIC_PP_TUNNEL_PORT" \
    --udp-port "$QUIC_UDP_TUNNEL_PORT"

grep -q "ALPN=srcp/1" "$TMP/server-quic.log"
grep -q "SNI=" "$TMP/server-quic.log"

echo "== QUIC 共享端口：多 identity 按 SNI 选择证书 =="
"$SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k2.key" >/dev/null
TOKEN2="$("$SERVER_BIN" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
cat >"$TMP/server-shared.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_quic = "127.0.0.1:$QUIC_SHARED_PORT"

[[server.identity]]
id = "k2"
key = "$TMP_NATIVE/keys/server-k2.key"
listen_quic = "127.0.0.1:$QUIC_SHARED_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.token]]
secret = "$TOKEN2"
identity = "k2"
client_id = "office-b"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $QUIC_SHARED_A_PORT

[[server.tunnel]]
client_id = "office-b"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $QUIC_SHARED_B_PORT
EOF

cat >"$TMP/client-shared-a.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_SHARED_PORT"
transport = "quic"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN"
data_connections = 1

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
EOF

cat >"$TMP/client-shared-b.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_SHARED_PORT"
transport = "quic"
server_public_key = "$TMP_NATIVE/keys/server-k2.pub"
token = "$TOKEN2"
data_connections = 1

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
EOF

"$SERVER_BIN" --config "$TMP_NATIVE/server-shared.toml" >"$TMP/server-shared.log" 2>&1 &
QUIC_SHARED_SERVER_PID=$!
wait_log "$TMP/server-shared.log" "QUIC 控制监听"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-shared-a.toml" >"$TMP/client-shared-a.log" 2>&1 &
QUIC_SHARED_CLIENT_A_PID=$!
"$CLIENT_BIN" --config "$TMP_NATIVE/client-shared-b.toml" >"$TMP/client-shared-b.log" 2>&1 &
QUIC_SHARED_CLIENT_B_PID=$!
wait_log "$TMP/client-shared-a.log" "注册完成"
wait_log "$TMP/client-shared-b.log" "注册完成"
"$PYTHON" tests/e2e_quic_shared_check.py \
    --first-port "$QUIC_SHARED_A_PORT" \
    --second-port "$QUIC_SHARED_B_PORT"
grep -q "identity=k1" "$TMP/server-shared.log"
grep -q "identity=k2" "$TMP/server-shared.log"


echo "== KCP 共享端口：多 identity 按 Hello.key_id 选择身份 =="
cat >"$TMP/server-kcp-shared.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_kcp = "127.0.0.1:$KCP_SHARED_PORT"

[[server.identity]]
id = "k2"
key = "$TMP_NATIVE/keys/server-k2.key"
listen_kcp = "127.0.0.1:$KCP_SHARED_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.token]]
secret = "$TOKEN2"
identity = "k2"
client_id = "office-b"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $KCP_SHARED_A_PORT

[[server.tunnel]]
client_id = "office-b"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $KCP_SHARED_B_PORT
EOF

cat >"$TMP/client-kcp-shared-a.toml" <<EOF
[client]
server = "127.0.0.1:$KCP_SHARED_PORT"
transport = "kcp"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN"
data_connections = 1

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
EOF

cat >"$TMP/client-kcp-shared-b.toml" <<EOF
[client]
server = "127.0.0.1:$KCP_SHARED_PORT"
transport = "kcp"
server_public_key = "$TMP_NATIVE/keys/server-k2.pub"
token = "$TOKEN2"
data_connections = 1

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$ECHO_TARGET_PORT"
EOF

"$SERVER_BIN" --config "$TMP_NATIVE/server-kcp-shared.toml" >"$TMP/server-kcp-shared.log" 2>&1 &
KCP_SHARED_SERVER_PID=$!
wait_log "$TMP/server-kcp-shared.log" "KCP 控制监听"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-kcp-shared-a.toml" >"$TMP/client-kcp-shared-a.log" 2>&1 &
KCP_SHARED_CLIENT_A_PID=$!
"$CLIENT_BIN" --config "$TMP_NATIVE/client-kcp-shared-b.toml" >"$TMP/client-kcp-shared-b.log" 2>&1 &
KCP_SHARED_CLIENT_B_PID=$!
wait_log "$TMP/client-kcp-shared-a.log" "注册完成"
wait_log "$TMP/client-kcp-shared-b.log" "注册完成"
"$PYTHON" tests/e2e_quic_shared_check.py \
    --first-port "$KCP_SHARED_A_PORT" \
    --second-port "$KCP_SHARED_B_PORT"
grep -q "identity=k1" "$TMP/server-kcp-shared.log"
grep -q "identity=k2" "$TMP/server-kcp-shared.log"


echo "== KCP 与 QUIC 同 UDP 地址必须拒绝 =="
cat >"$TMP/server-kcp-conflict.toml" <<EOF
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_kcp = "127.0.0.1:$KCP_CONTROL_PORT"
listen_quic = "127.0.0.1:$KCP_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $KCP_ECHO_TUNNEL_PORT
EOF
if "$SERVER_BIN" --config "$TMP_NATIVE/server-kcp-conflict.toml" >"$TMP/server-kcp-conflict.log" 2>&1; then
    echo "KCP/QUIC 同地址未被拒绝" >&2
    exit 1
fi
grep -q "冲突" "$TMP/server-kcp-conflict.log"

echo "E2E ok"
