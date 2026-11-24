# P1 使用说明（Tokio + TCP）

- 状态：P1 可用，2026-11-23
- 范围：服务端身份签名、每客户端 token、临时 X25519、应用层 AEAD、zstd、
  控制连接注册、`N/auto` 数据连接池、三层握手容量、TCP 出口 PROXY protocol、
  接收窗口与本地准入执行、控制/数据连接重连退避、握手/Attach 失败限速、流空闲超时
- 未包含：UDP 转发、入口 PROXY 解析、QUIC/KCP、Compio 运行时、控制面高可用、
  指标/管理面

> 文件名沿用 `p0-usage.md` 以免旧链接失效；内容已按 P1 更新。

## 1. 构建

```bash
cargo build -p srcp-server -p srcp-client
cargo test --workspace
bash tests/e2e.sh          # 需要 Python 3；覆盖 4 MiB 双向 echo、PROXY v2、控制重连
```

默认启用 Tokio 后端。Compio 构建目前只保留骨架，P1 运行时会明确提示暂不支持。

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
stream_window_bytes = 262144       # 64 KiB–4 MiB
connection_window_bytes = 8388608  # 256 KiB–64 MiB
max_client_buffer_bytes = 33554432 # 1 MiB–1 GiB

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

[server.pool]
max_data_connections_per_client = 16   # 1..=64
```

规则：

- 同一 `(client_id, user, name)` 只能出现一次；`remote_port` 全局唯一；
- `user/name` 为 `[a-z0-9][a-z0-9_-]{0,31}`；
- token 的 `identity` 必须引用存在的 identity 别名；
- 隧道必须同时存在于 `[[server.tunnel]]` 与 token 的 `users[]` 中；
- 多个 identity 可复用同一个 `listen_tcp`，按 `Hello.key_id` 选择身份；
- 三层容量必须满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer`；
  最终生效值逐项取客户端/服务端的较小值；
- P1 出现 `listen_kcp` / `listen_quic` 会直接报错。

## 4. 客户端配置

```toml
[client]
server = "203.0.113.10:7000"
server_public_key = "keys/server-k1.pub"
token = "base64:..."
data_connections = 4              # 1..=64，或 "auto"
max_frame = 16384                 # 1 KiB–64 KiB，最终取双方较小值
stream_window_bytes = 262144
connection_window_bytes = 8388608
max_buffer_bytes = 33554432
zstd = true

[client.pool]                     # 仅 data_connections = "auto" 时参与扩缩
min = 1
max = 8
scale_up_streams = 64
scale_up_queue_bytes = 4194304
scale_down_streams = 16
scale_down_idle_secs = 60
scale_cooldown_secs = 10

[[client.tunnel]]
user = "alice"
name = "ssh"
target = "127.0.0.1:22"           # 也接受 tcp://127.0.0.1:22
proxy_protocol = "off"            # off | v1 | v2
```

- `data_connections` 会被服务端 `max_data_connections_per_client` 收敛；
  超出时客户端告警并使用服务端上限。
- `proxy_protocol` 是**每隧道**配置，默认 `off`。TCP 支持 v1/v2；
  UDP 只允许 `off`/`v2`（UDP 转发本身在 P2，当前 TCP 阶段 v1/v2 均可用）。
- 开启 PP 后，客户端在连接本地目标成功后、首条业务数据前写入一次 header；
  source 是访客地址，destination 是服务端下发的 `dst_addr`。
- `dst_addr` 是 best-effort：直连 + 具体 `bind` 时准确；通配绑定时可能是
  `0.0.0.0`/`::`；NAT/反代后是 NAT 后的地址。精确目的地址依赖 P2 入口 PP。
- 需要 UDP 的具体目的 IP 时，把 `bind` 配成具体地址；没有 `public_addr` 配置项。

## 5. 启动与验证

```bash
./target/debug/srcp-server --config server.toml
./target/debug/srcp-client --config client.toml

# 另一个终端
curl -v http://203.0.113.10:2222/
```

服务端启动时会先绑定全部 `[[server.tunnel]]` 端口；客户端注册前，公网连接会被
立即丢弃。客户端注册后，服务端按“活跃流最少 + 轮询”把新流分配到池中的连接。

## 6. P1 已实现的协议点

- `Hello/HelloAck` 增加 `stream_window`、`connection_window`、`buffer_bytes`，
  逐项取 `min` 并校验 `max_frame ≤ stream ≤ connection ≤ buffer`；
- 控制连接 `Register`（分批、幂等、每客户端 128 条上限）；
- 数据连接池：固定 `N` 或 `auto`，每连接独立握手 + `Attach`；
- `attach_token` 为控制连接生命周期内的并发配额，连接关闭释放槽；
- 服务端按活跃流最少 + 轮询分配流；单连接故障只影响其上的流；
- 流级与连接级 `WindowUpdate`，三层容量握手；
- 接收侧执行流/连接窗口：`Data` 超出窗口即协议错误并断开；
- `buffer_bytes` 本地准入：服务端统计访客侧待写字节，客户端统计目标侧待写字节；
  跨连接共享配额，额度不足时暂停读取，额度随写出归还；
- 缩容 `GoAway{scale_down}`：服务端停止分配新流，排空或 30 s 后关闭；
- TCP 出口 PROXY protocol v1/v2（`proxy-header`，运行时无关）；
- 服务端 `dst_addr` 默认取 accepted `local_addr()`，UDP 时代取 socket local；
- 控制连接断开后按 1 s → 60 s 指数退避（±20% 抖动）重连并重新 `Register`；
- 每条数据连接槽独立按 1 s → 60 s 指数退避（±20% 抖动）重连；稳定运行 10 s
  后重置退避，`GoAway{scale_down}` 与主动关闭不重试；
- 握手/Attach 失败按 IP 限速：10 次失败后临时封禁 30 s；全局 1024、单 IP 16 个
  并发半开握手槽；
- TCP 流 300 s 无双向数据发送 `Close{RST, idle_timeout}`；
- 数据连接与流日志带 `conn_id`/`stream_id`，便于池化后排障。

## 7. P1 明确限制

- 只有 TCP；UDP/QUIC/KCP 未实现，UDP 的 v2 PP 代码已在 `srcp-proxy` 中准备好；
- 入口 PROXY 解析（含 `trusted_proxies`）在 P2；
- `buffer_bytes` 已按接收侧排队字节执行；它不替代流窗口/连接窗口，也不统计
  发送方已入队但尚未被对端消费的在途字节；
- 控制连接重连会重建数据连接池；数据连接槽也会独立退避重连，但 **v1 不恢复已建流**，
  失败的连接上的访客流会断开；
- 没有指标/管理面；日志为 stderr 文本，已带 `conn_id`/`stream_id`；
- Compio 构建可编译但不能运行 P1 服务端/客户端，运行时从 P5 开始。

## 8. 安全注意

- token secret 至少 32 字节，必须高熵；`token_id` 是公开指纹，可由 secret 离线枚举，
  低熵 secret 会暴露；
- 私钥与 token 文件必须限制权限、禁止进入日志；`Debug` 已对 secret 脱敏；
- token 或身份私钥泄露都不能解密历史 TCP/KCP 流量（会话密钥来自临时 X25519），
  但 token 泄露可冒充客户端、私钥泄露可冒充服务端，需轮换/吊销；
- `HandshakeError` 不签名、不加密，仅用于诊断；客户端不得据此做安全判断或自动降级；
- P1 没有入口 PROXY 解析，不要把它直接暴露在不受信任的反向代理后面并相信
  `X-Forwarded-For`。
