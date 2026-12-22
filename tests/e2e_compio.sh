#!/usr/bin/env bash
# Compio 后端 E2E：TCP 控制注册 + 数据连接 Attach + TCP echo 全链路。
# 覆盖顺序传输、并发流（连接窗口争用，验证 pending 重试）、4 MiB 大块，
# 以及服务端被杀后控制连接重连、重新注册与数据连接池重建。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target-compio}"
case "$TARGET_DIR" in
    /* | [A-Za-z]:[\\/]*) ;;
    *) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
esac
TMP="$ROOT/target/compio-e2e-tmp-$$"
CONTROL_PORT="${CONTROL_PORT:-27500}"
ECHO_TUNNEL_PORT="${ECHO_TUNNEL_PORT:-27501}"
ECHO_TARGET_PORT="${ECHO_TARGET_PORT:-27601}"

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
SERVER_BIN="$TARGET_DIR/$PROFILE/srcp-server$EXE"
CLIENT_BIN="$TARGET_DIR/$PROFILE/srcp-client$EXE"
PYTHON="${PYTHON:-python}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    PYTHON=python3
fi

SERVER_PID=""
CLIENT_PID=""
TARGET_PID=""
GRACE_SERVER_PID=""

stop_pid() {
    local pid="$1"
    [ -n "$pid" ] || return 0
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) taskkill /F /PID "$pid" >/dev/null 2>&1 || true ;;
        *) kill "$pid" 2>/dev/null || true ;;
    esac
}

cleanup() {
    stop_pid "$CLIENT_PID"
    stop_pid "$GRACE_SERVER_PID"
    stop_pid "$SERVER_PID"
    stop_pid "$TARGET_PID"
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

# 向服务端发送优雅关闭信号，并等待进程自行退出。
# Windows：给进程发送 CTRL_BREAK_EVENT（ctrlc crate 同时处理 CTRL_C/CTRL_BREAK）；
# 需要 CREATE_NEW_PROCESS_GROUP，由下面的 Python 辅助脚本负责启动。
# 其它平台：kill -INT。
stop_gracefully() {
    local pid="$1" timeout_seconds="${2:-20}"
    "$PYTHON" - "$pid" "$timeout_seconds" <<'PY'
import os, signal, sys, time
pid = int(sys.argv[1]); limit = float(sys.argv[2]); deadline = time.time() + limit
if os.name == 'nt':
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = ctypes.c_void_p
    handle = k32.OpenProcess(0x0400 | 0x0001, False, pid)
    if not handle:
        raise SystemExit(f'OpenProcess({pid}) failed')
    try:
        if not k32.GenerateConsoleCtrlEvent(1, pid):
            raise SystemExit(f'GenerateConsoleCtrlEvent({pid}) failed')
    finally:
        k32.CloseHandle(ctypes.c_void_p(handle))
else:
    os.kill(pid, signal.SIGINT)
while time.time() < deadline:
    if os.name == 'nt':
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = ctypes.c_void_p
        handle = k32.OpenProcess(0x1000, False, pid)
        if not handle:
            # 进程对象已释放（无残留句柄）说明它已经退出。
            raise SystemExit(0)
        if handle:
            code = ctypes.c_ulong()
            k32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
            k32.CloseHandle(ctypes.c_void_p(handle))
            if code.value != 259:
                raise SystemExit(0)
        time.sleep(0.1)
    else:
        try:
            os.kill(pid, 0)
        except OSError:
            raise SystemExit(0)
        time.sleep(0.1)
raise SystemExit(f'process {pid} did not exit within {limit}s')
PY
}

if [ ! -x "$SERVER_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
    echo "缺少 Compio 二进制，请先运行：" >&2
    echo "  CARGO_TARGET_DIR=$TARGET_DIR cargo build -p srcp-server -p srcp-client --no-default-features --features compio-backend" >&2
    exit 1
fi

mkdir -p "$TMP/keys"
"$SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k1.key" >/dev/null
TOKEN="$("$SERVER_BIN" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
if [ -z "$TOKEN" ]; then
    echo "生成 token 失败" >&2
    exit 1
fi

cat >"$TMP/echo_target.py" <<'PY'
import socket
import sys
import threading

port = int(sys.argv[1])


def handle(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()


listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen(128)
print("echo ready", flush=True)
while True:
    conn, _ = listener.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY

cat >"$TMP/echo_check.py" <<'PY'
import os
import socket
import sys
import threading

host = "127.0.0.1"
port = int(sys.argv[1])
size = int(sys.argv[2])
concurrency = int(sys.argv[3]) if len(sys.argv) > 3 else 1

failures = []


def run_one(index):
    payload = os.urandom(size)
    try:
        with socket.create_connection((host, port), timeout=30) as sock:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            received = 0
            while received < size:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                received += len(chunk)
                chunks.append(chunk)
        if b"".join(chunks) != payload:
            failures.append(f"stream {index}: sent {size} bytes, got {received}")
    except OSError as error:
        failures.append(f"stream {index}: {error}")


threads = [threading.Thread(target=run_one, args=(i,)) for i in range(concurrency)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
if failures:
    raise SystemExit("; ".join(failures))
print(f"echo ok: {size} bytes x {concurrency}")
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

[server.pool]
max_data_connections_per_client = 4
EOF

cat >"$TMP_NATIVE/client.toml" <<EOF
[client]
server = "127.0.0.1:$CONTROL_PORT"
transport = "tcp"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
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
target = "127.0.0.1:$ECHO_TARGET_PORT"
proxy_protocol = "off"
EOF

"$PYTHON" "$TMP_NATIVE/echo_target.py" "$ECHO_TARGET_PORT" >"$TMP/target.log" 2>&1 &
TARGET_PID=$!
wait_port "$ECHO_TARGET_PORT"

"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"

"$CLIENT_BIN" --config "$TMP_NATIVE/client.toml" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
wait_log "$TMP/client.log" "注册完成"
wait_log "$TMP/client.log" "数据连接 conn="    # 注意：已关闭的行也匹配，只用于等待就绪

echo "== Compio TCP echo：顺序 64 KiB x5、1 MiB x2、4 MiB x1 =="
for _ in $(seq 1 5); do
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 65536 1
done
for _ in $(seq 1 2); do
    "$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 1048576 1
done
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 4194304 1

echo "== Compio TCP echo：并发流（连接窗口 256 KiB 争用，走 pending 重试）=="
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 1048576 2
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 4194304 4
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 1048576 8

echo "== 重启服务端（强杀）：客户端应检测断线、按退避重连并重新注册、重建数据池 =="
stop_pid "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
# 让客户端至少经历一次连接失败，验证的是「退避后重连」而不是恰好无缝重连。
sleep 2
"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server2.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_log "$TMP/client.log" "控制会话结束" 1
wait_log "$TMP/client.log" "注册完成" 2
wait_log "$TMP/client.log" "已建立" 2
wait_log "$TMP/server2.log" "数据连接已绑定" 1

echo "== 重连后 Compio TCP echo =="
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 65536 1
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 1048576 2
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 4194304 2

echo "== 优雅关闭：Ctrl+C 后发送 GoAway{normal}、5 s 有界排空、进程以 0 退出，并重启重连 =="
stop_pid "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
# 在独立进程组中启动，便于向它发送 CTRL_BREAK_EVENT（优雅关闭信号）。
"$PYTHON" - "$(native_path "$SERVER_BIN")" "$TMP_NATIVE/server.toml" "$TMP_NATIVE/server-grace.log" "$TMP_NATIVE/server-grace.pid" <<'PY' &
import signal, subprocess, sys
if sys.platform == 'win32':
    # 启动器与子进程同属新进程组；忽略 CTRL_BREAK，让服务端独占处理优雅关闭。
    signal.signal(signal.SIGBREAK, lambda *_: None)
log = open(sys.argv[3], 'wb')
flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == 'win32' else 0
child = subprocess.Popen([sys.argv[1], '--config', sys.argv[2]], stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
with open(sys.argv[4], 'w', encoding='ascii') as pid_file:
    pid_file.write(str(child.pid))
raise SystemExit(child.wait())
PY
GRACE_SERVER_PID=$!
for _ in $(seq 1 100); do
    [ -s "$TMP/server-grace.pid" ] && break
    sleep 0.1
done
if [ ! -s "$TMP/server-grace.pid" ]; then
    echo "优雅关闭测试：启动器未写出服务端 PID" >&2
    exit 1
fi
GRACE_SERVER_PID="$(cat "$TMP/server-grace.pid")"
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_log "$TMP/client.log" "已建立" 3
wait_log "$TMP/server-grace.log" "Compio 服务端已启动" 1
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 65536 1

stop_gracefully "$GRACE_SERVER_PID" 20
GRACE_SERVER_PID=""
wait_log "$TMP/server-grace.log" "收到 Ctrl+C" 1
wait_log "$TMP/server-grace.log" "服务端已停止" 1
wait_log "$TMP/client.log" "控制会话结束" 2

echo "== 优雅关闭后重启并验证 echo =="
"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server3.log" 2>&1 &
SERVER_PID=$!
wait_port "$CONTROL_PORT"
wait_port "$ECHO_TUNNEL_PORT"
wait_log "$TMP/client.log" "注册完成" 3
wait_log "$TMP/client.log" "已建立" 4
wait_log "$TMP/server3.log" "数据连接已绑定" 1
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 65536 1
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$ECHO_TUNNEL_PORT" 1048576 1

echo "COMPIO E2E ok"
