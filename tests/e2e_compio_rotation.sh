#!/usr/bin/env bash
# TCP 多公钥轮换回退 E2E（Compio 与 Tokio 后端均覆盖，含跨后端组合）。
# 场景：客户端配置 server_public_key = [k1, k2]（先分发新公钥）；
#  A. 服务端只启用 k2（已切走 k1）：客户端首把 k1 握手失败后回退到 k2 成功；
#  B. 服务端切回只启用 k1：客户端重连时首把 k1 直接成功，不再触发回退。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TOKIO_TARGET_DIR="${TOKIO_TARGET_DIR:-$ROOT/target}"
COMPIO_TARGET_DIR="${COMPIO_TARGET_DIR:-$ROOT/target-compio}"
case "$TOKIO_TARGET_DIR" in /* | [A-Za-z]:[\\/]*) ;; *) TOKIO_TARGET_DIR="$ROOT/$TOKIO_TARGET_DIR" ;; esac
case "$COMPIO_TARGET_DIR" in /* | [A-Za-z]:[\\/]*) ;; *) COMPIO_TARGET_DIR="$ROOT/$COMPIO_TARGET_DIR" ;; esac
TMP="$ROOT/target/compio-rotation-tmp-$$"
TARGET_PORT="${ROTATION_TARGET_PORT:-28400}"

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
        MINGW* | MSYS* | CYGWIN*) taskkill /F /PID "$pid" >/dev/null 2>&1 || true ;;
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

mkdir -p "$TMP/keys"
TOKIO_SERVER_BIN="$TOKIO_TARGET_DIR/$PROFILE/srcp-server$EXE"
TOKIO_CLIENT_BIN="$TOKIO_TARGET_DIR/$PROFILE/srcp-client$EXE"
COMPIO_SERVER_BIN="$COMPIO_TARGET_DIR/$PROFILE/srcp-server$EXE"
COMPIO_CLIENT_BIN="$COMPIO_TARGET_DIR/$PROFILE/srcp-client$EXE"
for bin in "$TOKIO_SERVER_BIN" "$TOKIO_CLIENT_BIN" "$COMPIO_SERVER_BIN" "$COMPIO_CLIENT_BIN"; do
    if [ ! -x "$bin" ]; then echo "缺少二进制 $bin（需先构建 Tokio 与 Compio 两套）" >&2; exit 1; fi
done
"$TOKIO_SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k1.key" >/dev/null
"$TOKIO_SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k2.key" >/dev/null
TOKEN="$("$TOKIO_SERVER_BIN" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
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

"$PYTHON" "$TMP_NATIVE/echo_target.py" "$TARGET_PORT" >"$TMP/target.log" 2>&1 &
TARGET_PID=$!
wait_port "$TARGET_PORT"

# 写一份服务端配置：只启用指定身份（k1 或 k2）。
write_server_config() {
    local identity="$1" path="$2" control_port="$3" tunnel_port="$4"
    cat >"$path" <<EOF
[server]
public_listen = "127.0.0.1"
stream_window_bytes = 262144
connection_window_bytes = 262144
max_client_buffer_bytes = 33554432

[[server.identity]]
id = "$identity"
key = "$TMP_NATIVE/keys/server-$identity.key"
listen_tcp = "127.0.0.1:$control_port"

[[server.token]]
secret = "$TOKEN"
identity = "$identity"
client_id = "office-a"
users = ["alice"]
enabled = true

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "echo"
proto = "tcp"
remote_port = $tunnel_port

[server.pool]
max_data_connections_per_client = 2
EOF
}

cat >"$TMP/client.toml" <<EOF
[client]
server = "127.0.0.1:0"
transport = "tcp"
server_public_key = ["$TMP_NATIVE/keys/server-k1.pub", "$TMP_NATIVE/keys/server-k2.pub"]
token = "$TOKEN"
data_connections = 1
max_frame = 16384
stream_window_bytes = 262144
connection_window_bytes = 262144
max_buffer_bytes = 33554432
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$TARGET_PORT"
proxy_protocol = "off"
EOF

# 一个组合：服务端二进制 + 客户端二进制 + 控制/隧道端口。
run_combo() {
    local server_bin="$1" client_bin="$2" label="$3" control_port="$4" tunnel_port="$5"
    local dir="$TMP/$label"
    local dir_native
    mkdir -p "$dir"
    dir_native="$(native_path "$dir")"
    sed "s/127.0.0.1:0/127.0.0.1:$control_port/" "$TMP/client.toml" >"$dir/client.toml"
    local client_log="$dir/client.log"
    echo "== 多公钥轮换：$label =="

    # A：服务端只有 k2；客户端 [k1, k2] 应回退到第 2 把公钥。
    write_server_config k2 "$dir/server-k2.toml" "$control_port" "$tunnel_port"
    "$server_bin" --config "$dir_native/server-k2.toml" >"$dir/server-k2.log" 2>&1 &
    SERVER_PID=$!
    wait_port "$control_port"
    wait_port "$tunnel_port"
    "$client_bin" --config "$dir_native/client.toml" >"$client_log" 2>&1 &
    CLIENT_PID=$!
    wait_log "$client_log" "注册完成" 1
    wait_log "$client_log" "服务端公钥回退成功：使用第 2 把公钥" 1
    wait_log "$client_log" "已建立" 1
    wait_log "$dir/server-k2.log" "数据连接已绑定" 1
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$tunnel_port" 65536
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$tunnel_port" 1048576
    # 控制连接 + 1 条数据连接各回退一次（每条连接独立握手）。
    local fallback_count
    fallback_count="$(grep -c "服务端公钥回退成功" "$client_log" || true)"
    if [ "$fallback_count" -ne 2 ]; then
        echo "$label：阶段 A 控制连接与数据连接应各回退一次（共 2 次，实际 $fallback_count 次）" >&2; exit 1
    fi

    # B：服务端切回只有 k1；同一客户端重连应直接用第 1 把公钥，不再回退。
    stop_pid "$SERVER_PID"
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    sleep 0.5
    write_server_config k1 "$dir/server-k1.toml" "$control_port" "$tunnel_port"
    "$server_bin" --config "$dir_native/server-k1.toml" >"$dir/server-k1.log" 2>&1 &
    SERVER_PID=$!
    wait_port "$control_port"
    wait_port "$tunnel_port"
    wait_log "$client_log" "注册完成" 2
    wait_log "$client_log" "已建立" 2
    wait_log "$dir/server-k1.log" "数据连接已绑定" 1
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$tunnel_port" 65536
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$tunnel_port" 1048576
    fallback_count="$(grep -c "服务端公钥回退成功" "$client_log" || true)"
    if [ "$fallback_count" -ne 2 ]; then
        echo "$label：阶段 B 不应再次触发回退（应保持 2 次，实际 $fallback_count 次）" >&2
        tail -40 "$client_log" >&2 || true
        exit 1
    fi
    stop_pid "$CLIENT_PID"; stop_pid "$SERVER_PID"
    wait "$CLIENT_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    CLIENT_PID=""; SERVER_PID=""
    sleep 0.3
    echo "多公钥轮换 $label ok"
}

run_combo "$COMPIO_SERVER_BIN" "$COMPIO_CLIENT_BIN" "compio-compio" 28200 28201
run_combo "$TOKIO_SERVER_BIN" "$TOKIO_CLIENT_BIN" "tokio-tokio" 28220 28221
run_combo "$TOKIO_SERVER_BIN" "$COMPIO_CLIENT_BIN" "tokio-compio" 28240 28241
run_combo "$COMPIO_SERVER_BIN" "$TOKIO_CLIENT_BIN" "compio-tokio" 28260 28261

echo "TCP MULTI-KEY ROTATION E2E ok"
