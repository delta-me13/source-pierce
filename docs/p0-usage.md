# P2 使用说明（Tokio + TCP）

- 状态：P2 可用，2026-11-24
- 范围：服务端身份签名、每客户端 token、临时 X25519、应用层 AEAD、zstd、
  控制连接注册、`N/auto` 数据连接池、三层握手容量、TCP 出口 PROXY protocol、
  UDP 转发（分片/映射/队列/限额/空闲回收）、UDP 出口 PP v2、
  TCP/UDP 入口 PP（`trusted_proxies` 强制）、接收窗口与本地准入执行、
  控制/数据连接重连退避、握手/Attach 失败限速、流空闲超时
- 未包含：QUIC/KCP、Compio 运行时、控制面高可用、指标/管理面

> 文件名沿用 `p0-usage.md` 以免旧链接失效；内容已按 P2 更新。

## 1. 构建

```bash
cargo build -p srcp-server -p srcp-client
cargo test --workspace
bash tests/e2e.sh          # 需要 Python 3；覆盖 TCP/UDP echo、出口/入口 PP、限额与重连
```

默认启用 Tokio 后端。Compio 构建目前只保留骨架，P2 运行时会明确提示暂不支持。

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

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "dns"
proto = "udp"
remote_port = 5353
udp_idle_timeout = 60              # 秒，1..=3600
udp_max_flows = 4096               # 每隧道并发访客映射
udp_max_datagram = 65507           # 单个业务 payload 上限
udp_queue_depth = 256              # 每流排队数据报数
udp_queue_bytes = 1048576          # 每流排队字节数
udp_rate_limit_pps = 0             # 每流入站包速率；0=不限

[server.pool]
max_data_connections_per_client = 16   # 1..=64
```

规则：

- 同一 `(client_id, user, name)` 只能出现一次；同一协议内 `remote_port` 唯一，
  TCP 与 UDP 可以复用同一个端口号；
- `user/name` 为 `[a-z0-9][a-z0-9_-]{0,31}`；
- token 的 `identity` 必须引用存在的 identity 别名；
- 隧道必须同时存在于 `[[server.tunnel]]` 与 token 的 `users[]` 中；
- 多个 identity 可复用同一个 `listen_tcp`，按 `Hello.key_id` 选择身份；
- 三层容量必须满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer`；
  最终生效值逐项取客户端/服务端的较小值；
- 当前出现 `listen_kcp` / `listen_quic` 会直接报错；QUIC 参数已在 ADR-0016 定稿，P3 实现后启用。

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

[[client.tunnel]]
user = "alice"
name = "dns"
target = "udp://127.0.0.1:53"     # scheme 决定 proto
proxy_protocol = "off"            # UDP 只允许 off | v2
udp_idle_timeout = 60
udp_max_datagram = 65507
```

- `data_connections` 会被服务端 `max_data_connections_per_client` 收敛；
  超出时客户端告警并使用服务端上限。
- `proxy_protocol` 是**每隧道**配置，默认 `off`。TCP 支持 v1/v2；
  UDP 只允许 `off`/`v2`，`v1` + UDP 在配置加载阶段直接失败。
- 开启 PP 后，TCP 在连接本地目标成功后、首条业务数据前写入一次 header；
  UDP 对**每个数据报**写入 PP v2 `Protocol::Datagram` header，header 与 payload
  必须在同一个 datagram 内。source 是访客地址，destination 是服务端下发的 `dst_addr`。
- `dst_addr` 是 best-effort：直连 + 具体 `bind` 时准确；通配绑定时可能是
  `0.0.0.0`/`::`；NAT/反代后是 NAT 后的地址。入口 PP 解析到 destination 时优先使用它。
- UDP 的 `udp_idle_timeout` 应不大于服务端值；任一端先到都会关闭映射。
- 客户端到目标方向按数据连接写队列背压，不额外做应用层丢包；服务端访客方向
  才使用 `udp_queue_depth`/`udp_queue_bytes` 的丢包队列。
- 需要 UDP 的具体目的 IP 时，把 `bind` 配成具体地址；没有 `public_addr` 配置项。

### 入口 PROXY protocol

入口 PP 默认关闭；开启时必须配置非空 `[server] trusted_proxies`，否则启动失败。

```toml
[server]
trusted_proxies = ["10.0.0.0/8", "192.168.0.0/16"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "ssh-pp"
proto = "tcp"
remote_port = 2222                 # 直连端口
proxy_protocol = "v2"              # tcp: v1/v2；udp: 只允许 v2
proxy_protocol_port = 2223         # PP 独立端口；LB/反代应指向这里

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "dns-pp"
proto = "udp"
remote_port = 5353
proxy_protocol = "v2"
proxy_protocol_port = 5354
```

- `proxy_protocol_port` 存在时，`remote_port` 保持直连；不配置时 `remote_port`
  本身只接受 PP（该端口不能再直连）。
- TCP 最多读 536 B / 5 s；解析失败直接断开，不回落裸数据。UDP 按每个数据报独立
  解析，失败丢弃该报，不回退。
- 只有 socket 源地址命中 `trusted_proxies` 的连接才会被解析；否则直接关闭/丢弃。
- 入口 PP 的源地址用于映射与 `Open.src_addr`；UDP 回包仍发往 socket 对端
  （反代/LB），不会绕过反代直接发给声称的源地址。
- 同一端口混合模式（先探测首字节）未实现，避免首字节歧义与降级面。

## 5. 启动与验证

```bash
./target/debug/srcp-server --config server.toml
./target/debug/srcp-client --config client.toml

# 另一个终端
curl -v http://203.0.113.10:2222/
```

服务端启动时会先绑定全部 `[[server.tunnel]]` 端口；客户端注册前，公网连接会被
立即丢弃。客户端注册后，服务端按“活跃流最少 + 轮询”把新流分配到池中的连接。

## 6. P2 已实现的协议点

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
- UDP 转发：`Datagram` 分片/重组、每访客源地址映射、服务端访客→隧道方向的
  每流双上限队列、`buffer_bytes` 本地准入、`udp_idle_timeout` 回收、`udp_max_flows` 限流；
- UDP 出口 PP v2（每报一个 header，header + payload 同包）；
- 入口 PP：TCP v1/v2 独立端口、UDP v2 每报解析，强制 `trusted_proxies`，
  解析失败即断开/丢包；
- 服务端 `dst_addr` 默认取 accepted `local_addr()`，UDP 取 socket local；
  入口 PP 解析到 destination 时优先使用；
- 控制连接断开后按 1 s → 60 s 指数退避（±20% 抖动）重连并重新 `Register`；
- 每条数据连接槽独立按 1 s → 60 s 指数退避（±20% 抖动）重连；稳定运行 10 s
  后重置退避，`GoAway{scale_down}` 与主动关闭不重试；
- 握手/Attach 失败按 IP 限速：10 次失败后临时封禁 30 s；全局 1024、单 IP 16 个
  并发半开握手槽；
- TCP 流 300 s 无双向数据发送 `Close{RST, idle_timeout}`；
- 数据连接与流日志带 `conn_id`/`stream_id`，便于池化后排障。

## 7. P2 明确限制

- QUIC/KCP 未实现；UDP 转发只覆盖被代理目标，不改变隧道传输本身；
- 入口 PP 不支持同端口混合探测，也不支持 KCP/QUIC；
- UDP 不保证可靠：服务端队列满、映射超限、PP 解析失败都会丢整个数据报；
  客户端目标→隧道方向由数据连接写队列背压，突发时表现为内核丢包；
  隧道本身可靠有序，因此未丢包时数据报顺序不会反转；
- 只有服务端访客→隧道方向的队列有字节上限；反向与客户端方向只有固定深度
  通道 + `buffer_bytes` 准入，没有每流字节上限；
- 每流字节/包/丢弃计数已实现，但只输出为 stderr 文本：服务端每 60 s 一条
  隧道级统计，有丢弃的流在关闭时各一条；没有指标面，跨进程聚合需外部采集；
- 分片重组按每会话 8 MiB 预算兜底（`MAX_REASSEMBLY_BYTES`），超出时丢弃
  该数据报残片，并在数据连接关闭时输出丢弃数；
- `buffer_bytes` 已按接收侧排队字节执行；它不替代流窗口/连接窗口，也不统计
  发送方已入队但尚未被对端消费的在途字节；
- 控制连接重连会重建数据连接池；数据连接槽也会独立退避重连，但 **v1 不恢复已建流**，
  失败的连接上的访客流会断开；
- 没有指标/管理面；日志为 stderr 文本，已带 `conn_id`/`stream_id`；
- Compio 构建可编译但不能运行 P2 服务端/客户端，运行时从 P5 开始。

## 8. 安全注意

- token secret 至少 32 字节，必须高熵；`token_id` 是公开指纹，可由 secret 离线枚举，
  低熵 secret 会暴露；
- 私钥与 token 文件必须限制权限、禁止进入日志；`Debug` 已对 secret 脱敏；
- token 或身份私钥泄露都不能解密历史 TCP/KCP 流量（会话密钥来自临时 X25519），
  但 token 泄露可冒充客户端、私钥泄露可冒充服务端，需轮换/吊销；
- `HandshakeError` 不签名、不加密，仅用于诊断；客户端不得据此做安全判断或自动降级；
- 入口 PP 只应在可信反代/LB 之后开启；`trusted_proxies` 为空会启动失败，
  不要把它当作可选装饰；
- PP header 是明文、可伪造的；不要对公网直连端口开启入口 PP。
