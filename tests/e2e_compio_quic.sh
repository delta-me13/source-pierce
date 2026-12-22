#!/usr/bin/env bash
# Compio 后端 QUIC E2E（P5 第二步第一版，对齐 Tokio QUIC 已具备的能力）：
#   1) 单 identity：listen_quic 控制连接 + 固定 2 条 QUIC 数据连接池；
#      TCP echo 64 KiB / 1 MiB / 4 MiB、出口 PROXY protocol v2、zstd 协商；
#   2) 错误 SPKI pin：错误公钥（k2.pub）客户端在 TLS 层被拒且不产生已认证连接；
#      原有正确客户端继续 echo，随后新启动的正确客户端仍能注册并 echo（监听器不被坏 TLS 毒化）；
#   3) 多 identity 共享同一 listen_quic 地址：k1/k2 各用自己的公钥 + token，
#      服务端按 SNI 选证书，两条隧道各自 echo 64 KiB；
#   4) 优雅关闭（Ctrl+C / CTRL_BREAK -> 广播 GoAway 并关闭 QUIC 端点）后重启：
#      客户端记录「控制会话结束」，自动重连、重新注册、重建 2 条数据连接，并再次 echo / 出口 PP。
#   5) auto 数据连接池 + 多公钥 pin（QUIC）：server_public_key 数组 [k1.pub, k2.pub]（两把都作
#      SPKI pin，第一把 k1 握手/派生 SNI）、TOKEN + auto-echo 隧道；活跃流触发 1 -> 2 扩容，
#      空闲后 GoAway{scale_down} 缩容回 1，缩容后 2 条并发 1 MiB echo 仍可转发。
#
# 不在范围：Compio 仍不支持 UDP 隧道（UDP echo、入口 PP UDP 与 KCP 不在本批，脚本不做 UDP 断言）；
# 入口 PROXY protocol、出口 PP v1 不在本脚本必测范围。
# 构建由 CI/调用者负责，本脚本不运行 cargo build，只从 CARGO_TARGET_DIR / PROFILE 取二进制。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-debug}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target-compio}"
case "$TARGET_DIR" in
    /* | [A-Za-z]:[\\/]*) ;;
    *) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
esac
TMP="$ROOT/target/compio-quic-e2e-tmp-$$"
# 端口段 28300-28320：Compio TCP E2E 用 27500-27604，Tokio E2E 用 271xx/272xx/282xx。
# 28300 控制（QUIC/UDP）、28301 echo 隧道、28302 出口 PP v2 隧道、28303 共享 QUIC 控制、
# 28304/28305 共享端口下 k1/k2 的 echo 隧道、28306 错误 pin 之后新正确客户端的专用隧道；
# 28307 auto 池的 auto-echo 隧道（office-a，复用 TOKEN/echo 目标）；
# 28310 echo 目标、28311 出口 PP v2 观察目标。
QUIC_CONTROL_PORT="${QUIC_CONTROL_PORT:-28300}"
QUIC_ECHO_TUNNEL_PORT="${QUIC_ECHO_TUNNEL_PORT:-28301}"
QUIC_PP_TUNNEL_PORT="${QUIC_PP_TUNNEL_PORT:-28302}"
QUIC_SHARED_PORT="${QUIC_SHARED_PORT:-28303}"
QUIC_SHARED_A_PORT="${QUIC_SHARED_A_PORT:-28304}"
QUIC_SHARED_B_PORT="${QUIC_SHARED_B_PORT:-28305}"
QUIC_FRESH_TUNNEL_PORT="${QUIC_FRESH_TUNNEL_PORT:-28306}"
QUIC_AUTO_TUNNEL_PORT="${QUIC_AUTO_TUNNEL_PORT:-28307}"
QUIC_ECHO_TARGET_PORT="${QUIC_ECHO_TARGET_PORT:-28310}"
QUIC_PP_TARGET_PORT="${QUIC_PP_TARGET_PORT:-28311}"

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
SERVER_BIN="$TARGET_DIR/$PROFILE/srcp-server$EXE"
CLIENT_BIN="$TARGET_DIR/$PROFILE/srcp-client$EXE"
PYTHON="${PYTHON:-python}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    PYTHON=python3
fi

SERVER_PID=""
SERVER_LAUNCHER_PID=""
CLIENT_PID=""
BADPIN_CLIENT_PID=""
RECOVER_CLIENT_PID=""
AUTO_CLIENT_PID=""
AUTO_HOLD_PID=""
SHARED_SERVER_PID=""
SHARED_CLIENT_A_PID=""
SHARED_CLIENT_B_PID=""
TARGET_PID=""
PP_TARGET_PID=""

stop_pid() {
    local pid="$1"
    [ -n "$pid" ] || return 0
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) taskkill /F /PID "$pid" >/dev/null 2>&1 || true ;;
        *) kill "$pid" 2>/dev/null || true ;;
    esac
}

# 匹配行数；文件不存在或 grep 无匹配时输出 0（set -e 下不失败）。
log_count() {
    local file="$1" pattern="$2"
    if [ -f "$file" ]; then
        grep -c -- "$pattern" "$file" 2>/dev/null || true
    else
        printf '0\n'
    fi
}

assert_log() {
    local file="$1" pattern="$2" label="${3:-$pattern}"
    if [ ! -f "$file" ] || ! grep -q -- "$pattern" "$file" 2>/dev/null; then
        echo "断言失败：$label（$file 未匹配：$pattern）" >&2
        tail -50 "$file" >&2 || true
        exit 1
    fi
}

assert_no_log() {
    local file="$1" pattern="$2" label="${3:-$pattern}"
    if [ -f "$file" ] && grep -q -- "$pattern" "$file" 2>/dev/null; then
        echo "断言失败：$label（$file 不应匹配：$pattern）" >&2
        tail -50 "$file" >&2 || true
        exit 1
    fi
}

assert_count_eq() {
    local file="$1" pattern="$2" expected="$3" label="$4" actual
    actual="$(log_count "$file" "$pattern")"
    if [ "$actual" != "$expected" ]; then
        echo "断言失败：$label：期望 $expected 条匹配 /$pattern/，实际 $actual" >&2
        tail -50 "$file" >&2 || true
        exit 1
    fi
}

cleanup() {
    local rc=$?
    trap - EXIT
    stop_pid "$AUTO_HOLD_PID"
    stop_pid "$AUTO_CLIENT_PID"
    stop_pid "$BADPIN_CLIENT_PID"
    stop_pid "$RECOVER_CLIENT_PID"
    stop_pid "$SHARED_CLIENT_B_PID"
    stop_pid "$SHARED_CLIENT_A_PID"
    stop_pid "$CLIENT_PID"
    stop_pid "$SERVER_PID"
    stop_pid "$SERVER_LAUNCHER_PID"
    stop_pid "$SHARED_SERVER_PID"
    stop_pid "$PP_TARGET_PID"
    stop_pid "$TARGET_PID"
    if [ "$rc" -ne 0 ]; then
        echo "Compio QUIC E2E 失败（exit=$rc），输出日志尾部：" >&2
        for name in server.log server2.log client.log client-badpin.log client-recover.log client-auto.log hold.log server-shared.log client-shared-a.log client-shared-b.log pp-target.log target.log; do
            [ -f "$TMP/$name" ] || continue
            echo "----- $TMP/$name （tail -25）-----" >&2
            tail -25 "$TMP/$name" >&2 || true
        done
    fi
    if [ -z "${KEEP:-}" ]; then
        # Windows 下 taskkill 返回后进程句柄可能尚未完全释放，rm 偶尔会部分失败；短重试清理。
        for _ in $(seq 1 20); do
            rm -rf "$TMP" 2>/dev/null || true
            [ ! -e "$TMP" ] && break
            sleep 0.2
        done
        if [ -e "$TMP" ]; then
            echo "警告：临时目录未能完全清理：$TMP（可手动删除）" >&2
        fi
    else
        echo "保留现场：$TMP" >&2
    fi
    exit "$rc"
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
        if [ "$(log_count "$file" "$text")" -ge "$count" ]; then
            return 0
        fi
        sleep 0.5
    done
    echo "日志 $file 未出现 $count 次：$text" >&2
    tail -50 "$file" >&2 || true
    return 1
}

# 向服务端发送优雅关闭信号，并等待进程自行退出（与 tests/e2e_compio.sh 同款实现）。
# Windows：给进程发送 CTRL_BREAK_EVENT（ctrlc crate 同时处理 CTRL_C/CTRL_BREAK）；
# 需要 CREATE_NEW_PROCESS_GROUP，由下面的 Python 启动器负责。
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

# 在独立进程组中启动服务端（Windows 下才能把 CTRL_BREAK 发给它），并记录真实子进程 PID。
# 参数：配置文件名、日志文件名、PID 文件名（均相对 $TMP）。
start_grace_server() {
    local config="$1" log="$2" pidfile="$3"
    rm -f "$TMP/$pidfile"
    "$PYTHON" - "$(native_path "$SERVER_BIN")" "$TMP_NATIVE/$config" "$TMP_NATIVE/$log" "$TMP_NATIVE/$pidfile" <<'PY' &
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
    SERVER_LAUNCHER_PID=$!
    for _ in $(seq 1 100); do
        [ -s "$TMP/$pidfile" ] && break
        sleep 0.1
    done
    if [ ! -s "$TMP/$pidfile" ]; then
        echo "启动服务端失败：启动器未写出服务端 PID" >&2
        exit 1
    fi
    SERVER_PID="$(cat "$TMP/$pidfile")"
}

if [ ! -x "$SERVER_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
    echo "缺少 Compio 二进制，请先运行：" >&2
    echo "  CARGO_TARGET_DIR=$TARGET_DIR cargo build -p srcp-server -p srcp-client --no-default-features --features compio-backend" >&2
    exit 1
fi

mkdir -p "$TMP/keys"

# k1：主服务端 identity，也是共享端口的第一个 identity；k2：共享端口的第二个 identity。
# k2.pub 同时充当「错误 pin」客户端要 pin 的错误公钥（主服务端只提供 k1 证书）。
KEYGEN_K1="$("$SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k1.key")"
K1_KEY_ID="$(printf '%s\n' "$KEYGEN_K1" | sed -n 's/^key_id.*\([0-9a-f]\{32\}\).*/\1/p')"
if [ -z "$K1_KEY_ID" ]; then
    echo "无法从 keygen 输出解析 k1 key_id：$KEYGEN_K1" >&2
    exit 1
fi
KEYGEN_K2="$("$SERVER_BIN" keygen --out "$TMP_NATIVE/keys/server-k2.key")"
K2_KEY_ID="$(printf '%s\n' "$KEYGEN_K2" | sed -n 's/^key_id.*\([0-9a-f]\{32\}\).*/\1/p')"
if [ -z "$K2_KEY_ID" ]; then
    echo "无法从 keygen 输出解析 k2 key_id：$KEYGEN_K2" >&2
    exit 1
fi

new_token() {
    local label="$1" value
    value="$("$SERVER_BIN" token | sed -n 's/^secret = "\(.*\)"$/\1/p')"
    if [ -z "$value" ]; then
        echo "生成 $label 失败" >&2
        exit 1
    fi
    printf '%s' "$value"
}
TOKEN="$(new_token "k1/office-a 的 token")"
TOKEN_FRESH="$(new_token "k1/office-c 的 token")"
TOKEN_AUTO="$(new_token "k1/office-auto 的 token")"
TOKEN2="$(new_token "k2/office-b 的 token")"

# 目标 1：TCP echo。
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

# 目标 2：出口 PROXY protocol v2 观察目标。校验 v2 签名/族/端口：与 tests/e2e_compio.sh 的直连
# 出口 PP 语义一致，目的地址是访客原本访问的公网隧道端口（QUIC_PP_TUNNEL_PORT），源地址是
# 客户端连目标时用的本地回环地址。先回一行 "源:端口 -> 目的:端口"，再 echo 业务数据；
# 任何不符直接断开（错误行不含 "->"，check_proxy_v2 会报 PROXY v2 header missing）。
cat >"$TMP/pp_target.py" <<'PY'
import socket
import struct
import sys
import threading

SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
port = int(sys.argv[1])
expected_dst_port = int(sys.argv[2])


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle(conn):
    with conn:
        first = read_exact(conn, 16)
        if first is None:
            return
        if first[:12] != SIGNATURE or first[12] != 0x21:
            conn.sendall(b"bad-signature\n")
            return
        family = first[13]
        alen = struct.unpack("!H", first[14:16])[0]
        addr = read_exact(conn, alen)
        if addr is None:
            return
        if family == 0x11 and len(addr) == 12:
            src = socket.inet_ntoa(addr[0:4])
            dst = socket.inet_ntoa(addr[4:8])
            sp, dp = struct.unpack("!HH", addr[8:12])
        elif family == 0x21 and len(addr) == 36:
            src = socket.inet_ntop(socket.AF_INET6, addr[0:16])
            dst = socket.inet_ntop(socket.AF_INET6, addr[16:32])
            sp, dp = struct.unpack("!HH", addr[32:36])
        else:
            conn.sendall(b"bad-family\n")
            return
        # 直连 TCP 目标的出口 PP v2：源与本机回环一致，目的地址保留访客访问的隧道端口。
        if src != "127.0.0.1" or dst != "127.0.0.1" or dp != expected_dst_port:
            conn.sendall(
                f"unexpected-pp-address src={src}:{sp} dst={dst}:{dp} want=127.0.0.1:{expected_dst_port}\n".encode()
            )
            return
        conn.sendall(f"{src}:{sp} -> {dst}:{dp}\n".encode())
        while True:
            data = conn.recv(65536)
            if not data:
                return
            conn.sendall(data)


listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen(128)
print("pp v2 target ready", flush=True)
while True:
    conn, _ = listener.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY

# 并发/大块 echo 检查（与 tests/e2e_compio.sh 同款）：port size [concurrency]。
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

# 保持一条活跃流若干秒（与 tests/e2e_compio.sh 同款）：先完成首轮回显，再握住宿主连接 sleep。
cat >"$TMP/hold_stream.py" <<'PY'
import socket
import sys
import time

port = int(sys.argv[1])
seconds = float(sys.argv[2])
payload = b"hold-" + bytes(range(30))
with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(len(payload) - len(got))
        if not chunk:
            raise SystemExit("hold: echo closed early")
        got += chunk
    if got != payload:
        raise SystemExit("hold: echo mismatch")
    print("hold ready", flush=True)
    time.sleep(seconds)
print("hold done", flush=True)
PY

# ---------------------------------------------------------------------------
# 配置 1：单 identity 主服务端。office-a 是长期正确客户端（echo + pp），
# office-c 是错误 pin 之后新启动的正确客户端（独立 token/client_id，专用 echo-fresh 隧道，
# 避免与 office-a 的会话/隧道路由混在一起）。
# ---------------------------------------------------------------------------
cat >"$TMP/server.toml" <<EOF
[server]
public_listen = "127.0.0.1"
stream_window_bytes = 262144
connection_window_bytes = 262144
max_client_buffer_bytes = 33554432

[[server.identity]]
id = "k1"
key = "$TMP_NATIVE/keys/server-k1.key"
listen_quic = "127.0.0.1:$QUIC_CONTROL_PORT"

[[server.token]]
secret = "$TOKEN"
identity = "k1"
client_id = "office-a"
users = ["alice"]
enabled = true

[[server.token]]
secret = "$TOKEN_FRESH"
identity = "k1"
client_id = "office-c"
users = ["alice"]
enabled = true

[[server.token]]
secret = "$TOKEN_AUTO"
identity = "k1"
client_id = "office-auto"
users = ["alice"]
enabled = true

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
client_id = "office-c"
user = "alice"
name = "echo-fresh"
proto = "tcp"
remote_port = $QUIC_FRESH_TUNNEL_PORT

# auto 数据连接池验证专用隧道：独立 token/client_id=office-auto 与 echo 目标，[5] 的 auto 客户端注册；
# 使用独立会话避免与 office-a（client A）在线会话共享 client_id 带来的路由耦合。
[[server.tunnel]]
client_id = "office-auto"
user = "alice"
name = "auto-echo"
proto = "tcp"
remote_port = $QUIC_AUTO_TUNNEL_PORT

[server.pool]
max_data_connections_per_client = 4
EOF

cat >"$TMP/client.toml" <<EOF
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
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
proxy_protocol = "off"

[[client.tunnel]]
user = "alice"
name = "pp"
target = "127.0.0.1:$QUIC_PP_TARGET_PORT"
proxy_protocol = "v2"
EOF

# 错误 pin 客户端：pin 另一把公钥 k2.pub，其余配置与正确客户端一致（token 仍为 office-a）。
cat >"$TMP/client-badpin.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_CONTROL_PORT"
transport = "quic"
server_public_key = "$TMP_NATIVE/keys/server-k2.pub"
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
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
proxy_protocol = "off"
EOF

# 错误 pin 之后新启动的正确客户端：正确 pin k1.pub，独立 token（office-c）与 echo-fresh 隧道。
cat >"$TMP/client-recover.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_CONTROL_PORT"
transport = "quic"
server_public_key = "$TMP_NATIVE/keys/server-k1.pub"
token = "$TOKEN_FRESH"
data_connections = 2
max_frame = 16384
stream_window_bytes = 65536
connection_window_bytes = 262144
max_buffer_bytes = 1048576
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo-fresh"
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
proxy_protocol = "off"
EOF

# auto 池 + 多公钥 pin 客户端（QUIC）：server_public_key 数组，两把公钥都作为证书 SPKI pin，
# 握手与 SNI 只用第一把 k1.pub（其余仅作 pin，不做多公钥回退）；独立 token（office-auto）。
cat >"$TMP/client-auto.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_CONTROL_PORT"
transport = "quic"
server_public_key = ["$TMP_NATIVE/keys/server-k1.pub", "$TMP_NATIVE/keys/server-k2.pub"]
token = "$TOKEN_AUTO"
data_connections = "auto"
max_frame = 16384
stream_window_bytes = 262144
connection_window_bytes = 262144
max_buffer_bytes = 33554432
zstd = true

[[client.tunnel]]
user = "alice"
name = "auto-echo"
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
proxy_protocol = "off"

# scale_cooldown=1s、scale_down_idle=2s：hold 活跃期间完成一次 1 -> 2 扩容与一次 2 -> 1 缩容
# （缩容挑空闲的扩容连接发 GoAway{scale_down}），hold 结束后池稳定在 1 条，不反复扩缩。
[client.pool]
min = 1
max = 2
scale_up_streams = 1
scale_up_queue_bytes = 0
scale_down_streams = 0
scale_down_idle_secs = 2
scale_cooldown_secs = 1
EOF

# ---------------------------------------------------------------------------
# 配置 2：两个 identity 共享同一 listen_quic 地址（28303），按 SNI 选证书。
# k1 客户端 pin k1.pub + TOKEN，k2 客户端 pin k2.pub + TOKEN2。
# ---------------------------------------------------------------------------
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
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
EOF

cat >"$TMP/client-shared-b.toml" <<EOF
[client]
server = "127.0.0.1:$QUIC_SHARED_PORT"
transport = "quic"
server_public_key = "$TMP_NATIVE/keys/server-k2.pub"
token = "$TOKEN2"
data_connections = 1
zstd = true

[[client.tunnel]]
user = "alice"
name = "echo"
target = "127.0.0.1:$QUIC_ECHO_TARGET_PORT"
EOF

# 目标进程先就绪。
"$PYTHON" "$TMP_NATIVE/echo_target.py" "$QUIC_ECHO_TARGET_PORT" >"$TMP/target.log" 2>&1 &
TARGET_PID=$!
wait_port "$QUIC_ECHO_TARGET_PORT"
"$PYTHON" "$TMP_NATIVE/pp_target.py" "$QUIC_PP_TARGET_PORT" "$QUIC_PP_TUNNEL_PORT" >"$TMP/pp-target.log" 2>&1 &
PP_TARGET_PID=$!
wait_port "$QUIC_PP_TARGET_PORT"

echo "== [1] 单 identity：QUIC 控制 + 2 条数据连接，echo 64 KiB / 1 MiB / 4 MiB + 出口 PP v2 + zstd =="
start_grace_server "server.toml" "server.log" "server.pid"
wait_log "$TMP/server.log" "QUIC 控制监听" 1 80
wait_port "$QUIC_ECHO_TUNNEL_PORT"
wait_port "$QUIC_PP_TUNNEL_PORT"
wait_port "$QUIC_FRESH_TUNNEL_PORT"

"$CLIENT_BIN" --config "$TMP_NATIVE/client.toml" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
wait_log "$TMP/client.log" "注册完成" 1 80
wait_log "$TMP/client.log" "数据连接 conn=" 2 80
wait_log "$TMP/client.log" "已建立" 2 80
assert_log "$TMP/client.log" "QUIC 已连接" "客户端日志应包含 QUIC 已连接"
assert_log "$TMP/client.log" "zstd=true" "QUIC 协商应启用 zstd（已连接 … zstd=true）"
wait_log "$TMP/server.log" "数据连接已绑定" 2 80
wait_log "$TMP/server.log" "QUIC 连接 .* 已认证：" 3 80
assert_count_eq "$TMP/server.log" "已认证：.*identity=k1，" 3 "单 identity：控制 + 2 条数据连接均以 identity=k1 认证"
assert_count_eq "$TMP/server.log" "已认证：.*SNI=$K1_KEY_ID[.]srcp" 3 "单 identity：3 条 QUIC 连接均应携带 k1 派生 SNI"
assert_count_eq "$TMP/server.log" "已认证：.*ALPN=srcp/1" 3 "3 条已认证 QUIC 连接均应记录 ALPN=srcp/1"
assert_log "$TMP/server.log" "ALPN=srcp/1" "服务端日志应包含 ALPN=srcp/1"
assert_log "$TMP/server.log" "SNI=" "服务端日志应包含 SNI="
echo "  统计：客户端 注册完成=$(log_count "$TMP/client.log" "注册完成")，已建立=$(log_count "$TMP/client.log" "已建立")，QUIC 已连接=$(log_count "$TMP/client.log" "QUIC 已连接")；服务端 已认证=$(log_count "$TMP/server.log" "已认证：")"

"$PYTHON" "$TESTS_NATIVE/e2e_compio_quic_check.py" \
    --echo-port "$QUIC_ECHO_TUNNEL_PORT" \
    --bytes 65536,1048576,4194304 \
    --proxy-port "$QUIC_PP_TUNNEL_PORT"

echo "== [2] 错误 SPKI pin：k2.pub pin 对 k1 服务端应失败，不产生已认证连接，且不毒化监听 =="
AUTH_BEFORE="$(log_count "$TMP/server.log" "已认证：")"
A_EST_BEFORE="$(log_count "$TMP/client.log" "已建立")"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-badpin.toml" >"$TMP/client-badpin.log" 2>&1 &
BADPIN_CLIENT_PID=$!
# Compio 客户端控制连接失败后会在退避循环里持续重试：只等它第一次失败（控制会话结束），
# 不等它退出，随后立即 kill，避免重试次数累计触发服务端限速。
wait_log "$TMP/client-badpin.log" "控制会话结束" 1 80
assert_log "$TMP/client-badpin.log" "失败" "错误 pin 客户端应记录失败（控制会话结束：…失败…）"
assert_log "$TMP/client-badpin.log" "握手失败" "错误 pin 客户端应记录 QUIC 握手失败（SPKI pin 不匹配），而不是其它失败"
assert_no_log "$TMP/client-badpin.log" "注册完成" "错误 pin 客户端不应注册成功"
assert_no_log "$TMP/client-badpin.log" "QUIC 已连接" "错误 pin 客户端不应出现 QUIC 已连接"
stop_pid "$BADPIN_CLIENT_PID"
wait "$BADPIN_CLIENT_PID" 2>/dev/null || true
BADPIN_CLIENT_PID=""
# TLS 层即被客户端拒绝：服务端不能新增已认证的 QUIC 连接，正确客户端的数据连接也不受影响。
assert_count_eq "$TMP/server.log" "已认证：" "$AUTH_BEFORE" "错误 pin 后服务端不应新增已认证的 QUIC 连接"
assert_count_eq "$TMP/client.log" "已建立" "$A_EST_BEFORE" "错误 pin 期间原有正确客户端的数据连接应保持"
sleep 0.5
assert_count_eq "$TMP/server.log" "已认证：" "$AUTH_BEFORE" "错误 pin 后服务端仍不应新增已认证的 QUIC 连接"
echo "  错误 pin 被拒：客户端仅记录失败，服务端已认证连接数保持 $AUTH_BEFORE"

echo "== [2b] 坏 TLS 之后：原有正确客户端仍可 echo；新启动的正确客户端可注册并 echo =="
"$PYTHON" "$TESTS_NATIVE/e2e_compio_quic_check.py" \
    --echo-port "$QUIC_ECHO_TUNNEL_PORT" \
    --bytes 65536,1048576

"$CLIENT_BIN" --config "$TMP_NATIVE/client-recover.toml" >"$TMP/client-recover.log" 2>&1 &
RECOVER_CLIENT_PID=$!
wait_log "$TMP/client-recover.log" "注册完成" 1 80
wait_log "$TMP/client-recover.log" "数据连接 conn=" 2 80
wait_log "$TMP/client-recover.log" "已建立" 2 80
assert_log "$TMP/client-recover.log" "QUIC 已连接" "错误 pin 后新正确客户端应出现 QUIC 已连接"
assert_log "$TMP/client-recover.log" "zstd=true" "错误 pin 后新正确客户端应协商 zstd"
wait_log "$TMP/server.log" "QUIC 连接 .* 已认证：" 6 80
wait_log "$TMP/server.log" "数据连接已绑定" 4 80
assert_count_eq "$TMP/server.log" "已认证：" 6 "监听器未被毒化：主服务端共应有 6 条已认证 QUIC 连接（两个会话各 3 条）"
assert_count_eq "$TMP/server.log" "已认证：.*identity=k1，" 6 "新正确客户端也应以 identity=k1 认证"
"$PYTHON" "$TESTS_NATIVE/e2e_compio_quic_check.py" \
    --echo-port "$QUIC_FRESH_TUNNEL_PORT" \
    --bytes 65536,1048576

echo "== [3] 优雅关闭（Ctrl+C/CTRL_BREAK -> GoAway + 关闭 QUIC 端点）后重启：客户端自动重连并重建数据池 =="
A_REG_BEFORE="$(log_count "$TMP/client.log" "注册完成")"
A_EST_BEFORE="$(log_count "$TMP/client.log" "已建立")"
A_END_BEFORE="$(log_count "$TMP/client.log" "控制会话结束")"
C_REG_BEFORE="$(log_count "$TMP/client-recover.log" "注册完成")"
C_EST_BEFORE="$(log_count "$TMP/client-recover.log" "已建立")"
C_END_BEFORE="$(log_count "$TMP/client-recover.log" "控制会话结束")"
assert_count_eq "$TMP/client.log" "注册完成" 1 "优雅关闭前客户端 A 应注册过 1 次"
assert_count_eq "$TMP/client.log" "已建立" 2 "优雅关闭前客户端 A 应有 2 条数据连接"
assert_count_eq "$TMP/client.log" "控制会话结束" 0 "优雅关闭前客户端 A 不应有控制会话结束"
assert_count_eq "$TMP/client-recover.log" "注册完成" 1 "优雅关闭前客户端 C 应注册过 1 次"
assert_count_eq "$TMP/client-recover.log" "已建立" 2 "优雅关闭前客户端 C 应有 2 条数据连接"
assert_count_eq "$TMP/client-recover.log" "控制会话结束" 0 "优雅关闭前客户端 C 不应有控制会话结束"

GRACE_T0="$(date +%s)"
stop_gracefully "$SERVER_PID" 20
SERVER_PID=""
if ! wait "$SERVER_LAUNCHER_PID" 2>/dev/null; then
    echo "优雅关闭后服务端启动器退出码非 0（期望 0）" >&2
    SERVER_LAUNCHER_PID=""
    exit 1
fi
SERVER_LAUNCHER_PID=""
wait_log "$TMP/server.log" "收到 Ctrl+C" 1 40
wait_log "$TMP/server.log" "服务端已停止" 1 40
# 客户端应快速感知控制会话结束（GoAway 或端点关闭），而不是等 60 s 空闲超时。
wait_log "$TMP/client.log" "控制会话结束" "$((A_END_BEFORE + 1))" 60
wait_log "$TMP/client-recover.log" "控制会话结束" "$((C_END_BEFORE + 1))" 60
echo "  优雅关闭：服务端已自行退出（收到 Ctrl+C / 服务端已停止），两个客户端均记录控制会话结束"

"$SERVER_BIN" --config "$TMP_NATIVE/server.toml" >"$TMP/server2.log" 2>&1 &
SERVER_PID=$!
wait_log "$TMP/server2.log" "QUIC 控制监听" 1 80
wait_port "$QUIC_ECHO_TUNNEL_PORT"
wait_port "$QUIC_PP_TUNNEL_PORT"
wait_port "$QUIC_FRESH_TUNNEL_PORT"
wait_log "$TMP/client.log" "注册完成" "$((A_REG_BEFORE + 1))" 100
wait_log "$TMP/client.log" "已建立" "$((A_EST_BEFORE + 2))" 100
wait_log "$TMP/client.log" "数据连接 conn=" "$((A_EST_BEFORE + 2))" 100
wait_log "$TMP/client-recover.log" "注册完成" "$((C_REG_BEFORE + 1))" 100
wait_log "$TMP/client-recover.log" "已建立" "$((C_EST_BEFORE + 2))" 100
wait_log "$TMP/client-recover.log" "数据连接 conn=" "$((C_EST_BEFORE + 2))" 100
wait_log "$TMP/client.log" "zstd=true" 2 100
wait_log "$TMP/server2.log" "QUIC 连接 .* 已认证：" 6 100
wait_log "$TMP/server2.log" "数据连接已绑定" 4 100
assert_count_eq "$TMP/server2.log" "已认证：" 6 "重启后两个正确客户端各重建控制 + 2 条数据连接（共 6 条已认证）"
assert_count_eq "$TMP/server2.log" "已认证：.*identity=k1，" 6 "重启后所有重连连接均以 identity=k1 认证"
assert_count_eq "$TMP/server2.log" "已认证：.*SNI=$K1_KEY_ID[.]srcp" 6 "重启后所有重连连接均携带 k1 派生 SNI"
assert_count_eq "$TMP/server2.log" "已认证：.*ALPN=srcp/1" 6 "重启后所有重连连接均记录 ALPN=srcp/1"
GRACE_ELAPSED="$(( $(date +%s) - GRACE_T0 ))"
echo "  重启重连完成：耗时 ${GRACE_ELAPSED}s（自发送 Ctrl+C 起，含 5 s 有界排空与客户端退避）；客户端 A 注册完成=$(log_count "$TMP/client.log" "注册完成")，已建立=$(log_count "$TMP/client.log" "已建立")，QUIC 已连接=$(log_count "$TMP/client.log" "QUIC 已连接")"

echo "== [3b] 重启重连后再次 echo（两套隧道 64 KiB / 1 MiB）与出口 PP v2 =="
"$PYTHON" "$TESTS_NATIVE/e2e_compio_quic_check.py" \
    --echo-port "$QUIC_ECHO_TUNNEL_PORT" \
    --echo-port "$QUIC_FRESH_TUNNEL_PORT" \
    --bytes 65536,1048576 \
    --proxy-port "$QUIC_PP_TUNNEL_PORT"

echo "== [4] 多 identity 共享 QUIC 端口：k1/k2 各用自己的公钥 + token，按 SNI 选证书，各自 echo 64 KiB =="
"$SERVER_BIN" --config "$TMP_NATIVE/server-shared.toml" >"$TMP/server-shared.log" 2>&1 &
SHARED_SERVER_PID=$!
wait_log "$TMP/server-shared.log" "QUIC 控制监听" 1 80
wait_port "$QUIC_SHARED_A_PORT"
wait_port "$QUIC_SHARED_B_PORT"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-shared-a.toml" >"$TMP/client-shared-a.log" 2>&1 &
SHARED_CLIENT_A_PID=$!
"$CLIENT_BIN" --config "$TMP_NATIVE/client-shared-b.toml" >"$TMP/client-shared-b.log" 2>&1 &
SHARED_CLIENT_B_PID=$!
wait_log "$TMP/client-shared-a.log" "注册完成" 1 80
wait_log "$TMP/client-shared-a.log" "数据连接 conn=" 1 80
wait_log "$TMP/client-shared-a.log" "已建立" 1 80
assert_log "$TMP/client-shared-a.log" "QUIC 已连接" "共享端口 k1 客户端应出现 QUIC 已连接"
wait_log "$TMP/client-shared-b.log" "注册完成" 1 80
wait_log "$TMP/client-shared-b.log" "数据连接 conn=" 1 80
wait_log "$TMP/client-shared-b.log" "已建立" 1 80
assert_log "$TMP/client-shared-b.log" "QUIC 已连接" "共享端口 k2 客户端应出现 QUIC 已连接"
# 只匹配已认证行（不会误匹配 "QUIC 证书 identity=…" 之类的证书日志）。
wait_log "$TMP/server-shared.log" "QUIC 连接 .* 已认证：.*identity=k1，" 2 80
wait_log "$TMP/server-shared.log" "QUIC 连接 .* 已认证：.*identity=k2，" 2 80
assert_count_eq "$TMP/server-shared.log" "已认证：.*identity=k1，" 2 "共享端口：k1 客户端控制 + 1 条数据连接均以 identity=k1 认证"
assert_count_eq "$TMP/server-shared.log" "已认证：.*identity=k2，" 2 "共享端口：k2 客户端控制 + 1 条数据连接均以 identity=k2 认证"
assert_count_eq "$TMP/server-shared.log" "已认证：.*identity=k1，.*SNI=$K1_KEY_ID[.]srcp" 2 "共享端口：k1 连接的 SNI 应为 k1 派生名"
assert_count_eq "$TMP/server-shared.log" "已认证：.*identity=k2，.*SNI=$K2_KEY_ID[.]srcp" 2 "共享端口：k2 连接的 SNI 应为 k2 派生名（按 SNI 选中 k2 证书）"
assert_count_eq "$TMP/server-shared.log" "已认证：.*ALPN=srcp/1" 4 "共享端口 4 条已认证连接均记录 ALPN=srcp/1"
"$PYTHON" "$TESTS_NATIVE/e2e_quic_shared_check.py" \
    --first-port "$QUIC_SHARED_A_PORT" \
    --second-port "$QUIC_SHARED_B_PORT"


echo "== [5] auto 数据连接池 + 多公钥 pin（QUIC）：活跃流触发 1 -> 2 扩容，空闲缩容回 1 后继续转发 =="
# 主服务端配置在 [1] 启动时已绑定 auto-echo 隧道（28307）；此处不再用 wait_port 探测它，避免在
# auto 客户端注册前把探测连接误路由到已有的 office-a 会话。复用 TOKEN（office-a）与 echo 目标 28310。
AUTH_BEFORE_AUTO="$(log_count "$TMP/server2.log" "已认证：")"
BOUND_BEFORE_AUTO="$(log_count "$TMP/server2.log" "数据连接已绑定")"
RELEASED_BEFORE_AUTO="$(log_count "$TMP/server2.log" "数据连接已释放")"
"$CLIENT_BIN" --config "$TMP_NATIVE/client-auto.toml" >"$TMP/client-auto.log" 2>&1 &
AUTO_CLIENT_PID=$!
wait_log "$TMP/client-auto.log" "注册完成" 1 80
wait_log "$TMP/client-auto.log" "数据连接 conn=" 1 80
wait_log "$TMP/client-auto.log" "已建立" 1 80
# 多公钥 pin：两把公钥都作为 SPKI pin；握手与 SNI 用第一把 k1.pub（key_id 取自 keygen）。
wait_log "$TMP/client-auto.log" "QUIC 已连接" 2 80
assert_count_eq "$TMP/client-auto.log" "QUIC 已连接 .*key_id=$K1_KEY_ID，" 2 "auto 客户端应以第一把 k1 公钥握手（控制 + 初始 1 条数据连接的 QUIC 已连接均为 k1）"
assert_log "$TMP/client-auto.log" "QUIC 已连接 .*SNI=$K1_KEY_ID[.]srcp" "auto 客户端多公钥 pin 的 SNI 应由第一把 k1.pub 派生"
assert_count_eq "$TMP/client-auto.log" "已连接 .*zstd=true" 1 "auto 客户端控制连接应协商 zstd"
# 初始注册 + 1 条数据连接：服务端已认证 / 数据连接已绑定各新增 1（控制）+ 1（数据）。
wait_log "$TMP/server2.log" "已认证：.*ALPN=srcp/1" "$((AUTH_BEFORE_AUTO + 2))" 80
wait_log "$TMP/server2.log" "数据连接已绑定" "$((BOUND_BEFORE_AUTO + 1))" 80
assert_count_eq "$TMP/server2.log" "已认证：" "$((AUTH_BEFORE_AUTO + 2))" "auto 客户端初始注册后服务端已认证计数应 +2（控制 + 初始 1 条数据连接）"
assert_count_eq "$TMP/server2.log" "已认证：.*ALPN=srcp/1" "$((AUTH_BEFORE_AUTO + 2))" "auto 客户端新增的已认证连接应带 ALPN=srcp/1"
assert_count_eq "$TMP/server2.log" "已认证：.*identity=k1，" "$((AUTH_BEFORE_AUTO + 2))" "auto 客户端新增连接应以 identity=k1 认证"
assert_count_eq "$TMP/server2.log" "数据连接已绑定" "$((BOUND_BEFORE_AUTO + 1))" "auto 客户端初始应有 1 条数据连接绑定"
echo "  auto 初始就绪：服务端已认证 $AUTH_BEFORE_AUTO -> $((AUTH_BEFORE_AUTO + 2))，数据连接已绑定 $BOUND_BEFORE_AUTO -> $((BOUND_BEFORE_AUTO + 1))；客户端 QUIC 已连接=$(log_count "$TMP/client-auto.log" "QUIC 已连接")，已建立=$(log_count "$TMP/client-auto.log" "已建立")"

# 保持 1 条活跃流 4 s：auto 维护节拍（scale_cooldown=1s）观察到峰值活跃流 >= scale_up_streams=1，扩到 2 条。
"$PYTHON" "$TMP_NATIVE/hold_stream.py" "$QUIC_AUTO_TUNNEL_PORT" 4 >"$TMP/hold.log" 2>&1 &
AUTO_HOLD_PID=$!
wait_log "$TMP/client-auto.log" "连接池扩容到 2 条" 1 80
wait_log "$TMP/client-auto.log" "已建立" 2 80
wait_log "$TMP/client-auto.log" "QUIC 已连接" 3 80
assert_count_eq "$TMP/client-auto.log" "已建立" 2 "auto 扩容后客户端应有 2 条数据连接已建立"
assert_count_eq "$TMP/client-auto.log" "QUIC 已连接 .*key_id=$K1_KEY_ID，" 3 "auto 扩容新增的数据连接也应使用第一把 k1 公钥握手"
wait_log "$TMP/server2.log" "已认证：.*ALPN=srcp/1" "$((AUTH_BEFORE_AUTO + 3))" 80
wait_log "$TMP/server2.log" "数据连接已绑定" "$((BOUND_BEFORE_AUTO + 2))" 80
assert_count_eq "$TMP/server2.log" "已认证：" "$((AUTH_BEFORE_AUTO + 3))" "auto 扩容后服务端已认证计数应再 +1（扩容新增 1 条数据连接）"
assert_count_eq "$TMP/server2.log" "数据连接已绑定" "$((BOUND_BEFORE_AUTO + 2))" "auto 扩容后服务端应有 2 条 auto 数据连接绑定"
echo "  auto 扩容：客户端「连接池扩容到 2 条」，已建立=$(log_count "$TMP/client-auto.log" "已建立")，QUIC 已连接=$(log_count "$TMP/client-auto.log" "QUIC 已连接")；服务端已认证 $AUTH_BEFORE_AUTO -> $((AUTH_BEFORE_AUTO + 3))，数据连接已绑定 $BOUND_BEFORE_AUTO -> $((BOUND_BEFORE_AUTO + 2))"

# 空闲达到 scale_down_idle_secs=2：客户端向空闲的扩容连接发 GoAway{scale_down}，服务端排空后关闭它。
wait_log "$TMP/client-auto.log" "连接池缩容到 1 条" 1 100
wait_log "$TMP/client-auto.log" "已关闭" 1 100
wait "$AUTO_HOLD_PID" 2>/dev/null || true
AUTO_HOLD_PID=""
assert_log "$TMP/hold.log" "hold ready" "hold 流应已完成首轮回显并保持活跃"
assert_log "$TMP/hold.log" "hold done" "hold 流应保持活跃 4 s 后正常结束"
wait_log "$TMP/server2.log" "数据连接已释放" "$((RELEASED_BEFORE_AUTO + 1))" 80
# 缩容后计数下限：初始 +2、扩容 +1 已在上方精确断言；后续若并发 echo 跨维护节拍再次触发扩容，
# 已认证/已绑定/已建立只会继续增加，因此这里不写死缩容后的绝对条数，只要求不低于扩容时水平。
AUTH_AFTER_SHRINK="$(log_count "$TMP/server2.log" "已认证：")"
BOUND_AFTER_SHRINK="$(log_count "$TMP/server2.log" "数据连接已绑定")"
RELEASED_AFTER_SHRINK="$(log_count "$TMP/server2.log" "数据连接已释放")"
if [ "$AUTH_AFTER_SHRINK" -lt "$((AUTH_BEFORE_AUTO + 3))" ]; then
    echo "断言失败：auto 缩容后服务端已认证计数不应低于扩容时水平 $((AUTH_BEFORE_AUTO + 3))，实际 $AUTH_AFTER_SHRINK" >&2
    tail -50 "$TMP/server2.log" >&2 || true
    exit 1
fi
if [ "$BOUND_AFTER_SHRINK" -lt "$((BOUND_BEFORE_AUTO + 2))" ]; then
    echo "断言失败：auto 缩容后数据连接已绑定计数不应低于扩容时水平 $((BOUND_BEFORE_AUTO + 2))，实际 $BOUND_AFTER_SHRINK" >&2
    tail -50 "$TMP/server2.log" >&2 || true
    exit 1
fi
if [ "$RELEASED_AFTER_SHRINK" -lt "$((RELEASED_BEFORE_AUTO + 1))" ]; then
    echo "断言失败：auto 缩容后服务端应至少释放 1 条被缩容的数据连接，实际释放 $RELEASED_AFTER_SHRINK（此前 $RELEASED_BEFORE_AUTO）" >&2
    tail -50 "$TMP/server2.log" >&2 || true
    exit 1
fi
assert_count_eq "$TMP/client-auto.log" "控制会话结束" 0 "auto 扩缩期间控制会话应保持"
# 缩容后剩余数据连接继续转发：2 条并发 1 MiB echo（共享 256 KiB 应用层连接窗口，走窗口回填）。
"$PYTHON" "$TMP_NATIVE/echo_check.py" "$QUIC_AUTO_TUNNEL_PORT" 1048576 2
assert_count_eq "$TMP/client-auto.log" "控制会话结束" 0 "缩容后并发 echo 期间控制会话应保持"
echo "  auto 缩容：客户端「连接池缩容到 1 条」+ 已关闭=$(log_count "$TMP/client-auto.log" "已关闭")，已建立=$(log_count "$TMP/client-auto.log" "已建立")，QUIC 已连接=$(log_count "$TMP/client-auto.log" "QUIC 已连接")；服务端已认证=$AUTH_AFTER_SHRINK，数据连接已绑定=$BOUND_AFTER_SHRINK，已释放=$RELEASED_AFTER_SHRINK（扩容时已认证/已绑定为 $((AUTH_BEFORE_AUTO + 3))/$((BOUND_BEFORE_AUTO + 2))）；缩容后 2x1 MiB echo ok"

echo "COMPIO QUIC E2E ok"
