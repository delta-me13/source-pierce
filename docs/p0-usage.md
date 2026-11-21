# P0 使用说明（Tokio + TCP）

- 状态：P0 可用，2026-11-21
- 范围：服务端身份签名、每客户端 token、临时 X25519、应用层 AEAD、zstd、
  控制连接注册、单数据连接 `Attach`、公网 TCP 端口到内网目标的转发
- 未包含：连接池、UDP、PROXY protocol、QUIC/KCP、Compio、断线重连

## 1. 构建

```bash
cargo build -p srcp-server -p srcp-client
cargo test --workspace
```

默认启用 Tokio 后端。Compio 构建目前只保留骨架，P0 运行时会明确提示暂不支持。

## 2. 生成身份密钥与 token

```bash
./target/debug/srcp-server keygen --out keys/server-k1.key
./target/debug/srcp-server token
```

`keygen` 会同时写出：

- `keys/server-k1.key`：PKCS#8 PEM 私钥，只用于握手签名（P3 起也用于 QUIC 证书）；
- `keys/server-k1.pub`：SPKI PEM 公钥，交给客户端；
- 终端打印 `key_id`（`SHA-256(SPKI)[0..16]` 的十六进制）。

`token` 会打印一个 `base64:...` 形式的 ≥32 字节 secret 及其 `token_id`。
把 secret 配到服务端 token 和客户端；`token_id` 仅用于排查，不需要配置。

## 3. 服务端配置

```toml
[server]
public_listen = "0.0.0.0"          # 公网隧道端口的默认绑定地址

[[server.identity]]
id = "k1"
key = "keys/server-k1.key"
listen_tcp = "0.0.0.0:7000"        # 控制 + 数据连接共用入口

[[server.token]]
secret = "base64:..."              # keygen token 的输出
identity = "k1"
client_id = "office-a"             # 服务端权威的稳定客户端标识
users = ["alice"]
enabled = true

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "ssh"
proto = "tcp"
remote_port = 2222                 # 公网端口，服务端启动时预绑定
```

规则：

- 同一 `(client_id, user, name)` 只能出现一次；`remote_port` 全局唯一；
- `user/name` 为 `[a-z0-9][a-z0-9_-]{0,31}`；
- token 的 `identity` 必须引用存在的 identity 别名；
- 隧道必须同时存在于 `[[server.tunnel]]` 与 token 的 `users[]` 中；
- 多个 identity 可复用同一个 `listen_tcp`，按 `Hello.key_id` 选择身份；
- P0 出现 `listen_kcp` / `listen_quic` 会直接报错，避免“配置了但没生效”。

## 4. 客户端配置

```toml
[client]
server = "203.0.113.10:7000"
server_public_key = "keys/server-k1.pub"
token = "base64:..."
data_connections = 1              # P0 只支持 1
max_frame = 16384                 # 1 KiB–64 KiB，最终取双方较小值
zstd = true

[[client.tunnel]]
user = "alice"
name = "ssh"
target = "127.0.0.1:22"           # 也接受 tcp://127.0.0.1:22
```

客户端不配置 `token_id`、`client_id`、证书或 CA：`token_id` 由 secret 计算，
`client_id` 由服务端 token 决定。

## 5. 启动与验证

```bash
./target/debug/srcp-server --config server.toml
./target/debug/srcp-client --config client.toml

# 另一个终端
ssh -p 2222 alice@203.0.113.10
```

也可以用 `nc` / PowerShell `Test-NetConnection` 验证端口连通。服务端启动时会
先绑定全部 `[[server.tunnel]]` 端口；客户端注册前，公网连接会被立即丢弃并计数
（P0 日志只打印控制/数据连接，尚未做指标）。

## 6. P0 已实现的协议点

- `Hello/HelloAck/Auth/AuthAck`，ECDSA P-256 签名、token HMAC、HandshakeError；
- TCP 业务帧应用层 AEAD（AES-256-GCM / ChaCha20-Poly1305，按 CPU 选默认）；
- 临时 X25519、HKDF 方向密钥、nonce `epoch||counter`、2^31 帧 / 32 GiB 重密钥；
- `FrameDecoder` 的 10 字节帧头、严格 flags/stream_id/长度校验；
- zstd 协商与有界压缩/解压；未协商 zstd 时出现压缩位即协议错误；
- 控制连接 `Register`（含分批、幂等、每客户端 128 条上限）；
- 单数据连接 `Attach`、`Open`、`OpenAck`、`Data`、`Close`、`Ping/Pong`、`GoAway`；
- 流级 256 KiB 初始窗口、`WindowUpdate`、半关闭 `FIN` 与 `RST`；
- 服务端公网 TCP 预绑定、客户端目标拨号与双向中继。

## 7. P0 明确限制

- 只有 TCP；UDP/QUIC/KCP/PROXY protocol 未实现；
- 只有一条数据连接；连接池与 `auto` 在 P1；客户端配置 `data_connections` 必须为 1；
- 仅实现流级窗口；连接级 8 MiB 窗口、流空闲超时、每客户端 32 MiB 本地准入
  尚未接入，P1/P2 补齐；
- 客户端不做断线重连；控制连接断开后需手动重启；
- 没有指标/管理面；日志为 stderr 文本；
- Compio 构建可编译但不能运行 P0 服务端/客户端，运行时从 P5 开始。

## 8. 安全注意

- token secret 至少 32 字节，必须高熵；`token_id` 是公开指纹，可由 secret 离线枚举，
  低熵 secret 会暴露；
- 私钥与 token 文件必须限制权限、禁止进入日志；`Debug` 已对 secret 脱敏；
- token 或身份私钥泄露都不能解密历史 TCP/KCP 流量（会话密钥来自临时 X25519），
  但 token 泄露可冒充客户端、私钥泄露可冒充服务端，需轮换/吊销；
- `HandshakeError` 不签名、不加密，仅用于诊断；客户端不得据此做安全判断或自动降级；
- P0 没有入口 PROXY 解析，不要把它直接暴露在不受信任的反向代理后面并相信
  `X-Forwarded-For`。
