# 基线附录：Crate 结构 / Feature 组织 / 配置示例

- 来源：ADR 基线文档（2026-11-19 落盘）
- 性质：**示例与结构说明，不是决策本身**；与后续 ADR 冲突时以后者为准，差异见文末

## 附录 A：Crate 结构

```
srcp/
├── Cargo.toml                 # [workspace]
├── srcp-core/                 # 帧协议、stream_id、加密压缩 codec（传输无关）
├── srcp-transport/            # TunnelStream 抽象 + tcp/kcp/quic × tokio/compio
├── srcp-proxy/                # PROXY v1/v2 解析（入口）与构造（出口）
├── srcp-server/               # bin: srcp-server（装配公网服务端）
└── srcp-client/               # bin: srcp-client（装配内网客户端）
```

## 附录 B：Feature 组织示例

```toml
# srcp-transport/Cargo.toml
[features]
default = ["tcp"]
tcp  = []
kcp  = ["dep:kcp", "dep:ring"]
quic = ["dep:rustls", "dep:x509-cert", "dep:ring"]   # P3/P5：TLS 校验等公共依赖
tokio-backend  = ["dep:tokio", "dep:srcp-core", "dep:quinn"]
compio-backend = ["dep:compio", "dep:srcp-core", "dep:compio-quic", "dep:futures-channel", "dep:futures-util"]

# srcp-server/Cargo.toml（服务端：Tokio 全传输）
[dependencies]
srcp-transport = { path = "...", default-features = false,
                   features = ["tokio-backend", "tcp", "kcp", "quic"] }

# srcp-client/Cargo.toml（客户端：基线设想为 Compio；现行默认 Tokio，Compio 另建）
[dependencies]
srcp-transport = { path = "...", default-features = false,
                   features = ["compio-backend", "tcp"] }
```

## 附录 C：配置示例

> 以下保留基线原貌（含 `psk`）用于对照；现行客户端认证配置为 `server_public_key` + `token`，见 ADR-0019。

```toml
[server]
listen_tcp  = "0.0.0.0:7000"
listen_kcp  = "0.0.0.0:7001"     # UDP
listen_quic = "0.0.0.0:7002"     # UDP
proxy_protocol_in = "off"        # off | v1 | v2（入口解析，反代场景开启）

[client]
psk         = "..."              # 预共享密钥
compress    = true
proxy_protocol_out = "off"       # off | v1 | v2（出口注入，本地服务需支持）

[[client.tunnel]]
name   = "mysql"
target = "tcp://127.0.0.1:3306"
```

## 与后续决策的差异

| 位置 | 基线写法 | 现状 | 依据 |
|---|---|---|---|
| 附录 A | `srcp-transport` 含 `TunnelStream` 抽象 | 改为 sans-IO `Session` + 每后端 driver | ADR-0017 |
| 附录 B | `tokio-backend` 依赖 `proxy-protocol-rs` | 移除；`srcp-proxy` 改用 `proxy-header`，且不绑定运行时 | ADR-0015 |
| 附录 B | 两个 backend feature 可独立启用 | **互斥**；同一二进制只能选一个，运行时不切换；`compio-backend` 现已接入 Compio + TCP/QUIC（P5 完成）。TCP：控制连接、固定 `N`/`auto` 数据池、TCP 转发、入口/出口 PP、多公钥回退、优雅关闭已补齐；QUIC：`srcp-transport` 直接依赖锁定版本 `compio-quic 0.8.2`（与 `quinn` 同解析到 `quinn-proto 0.11.19`，分属不同构建），控制连接 + 固定 `N`/`auto` 数据池（上限 16）、自签证书 + SPKI pin/有效期、ALPN `srcp/1`、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、共享 `Limiter` 失败限速、`GoAway`/优雅关闭/退避。仍缺：Compio UDP 目标转发（UDP 隧道服务端跳过，客户端 `Open.proto=Udp` 回 `BadProto`）与 KCP（P6；`listen_kcp`/`transport="kcp"` 启动时 fail-closed）。评审修复、已知风险（预认证失败按 CIDR 聚合封禁桶、QUIC 优雅关闭为端点立即关闭 + 5 s 窗口等）与验证见 ADR-0016 P5 实施记录和 ADR-0010 的 2026-12-22 条目 | ADR-0017、ADR-0010、ADR-0016 |
| 附录 B | `quic` 直接依赖 `quinn` | 拆分为运行时无关公共依赖（`quic = ["dep:rustls", "dep:x509-cert", "dep:ring"]`）与后端各自的 QUIC 库：`tokio-backend` 引入 `quinn`，`compio-backend` 直接引入 `compio-quic = "=0.8.2"`（`default-features = false, features = ["ring"]`）；同一构建只编译一条 QUIC 栈 | ADR-0016、ADR-0017 |
| 附录 B | `compio-backend` 只引入 `compio` 与 `srcp-core` | 实际还引入 `dep:compio-quic`、`dep:futures-channel`、`dep:futures-util`；`compio` 依赖启用 `io-uring` + `polling` feature（Linux 优先 io-uring、失败回退 polling；Windows IOCP） | ADR-0016、ADR-0017、ADR-0010 |
| 附录 C `[server]` | 只有监听地址 | 增加 `[[server.identity]]`、`[[server.token]]` 与 `[[server.tunnel]]`（`client_id` / `user` / `name` / `proto` / `remote_port`） | ADR-0014、ADR-0019 |
| 附录 C `proxy_protocol_in` | `off \| v1 \| v2` | 开启时必须配 `trusted_proxies`，默认用独立端口 `listen_tcp_proxy_protocol` | ADR-0015 |
| 附录 C `[client]` | 只有 `psk` / `compress` / `proxy_protocol_out` | 改为 `server_public_key` + `token`（`token_id` 由 token 计算）；增加 `data_connections`（N 或 `auto`）与 `[client.pool]`；每条隧道增加 `user` | ADR-0014、ADR-0016、ADR-0019 |
| 附录 C `target` | 未限制协议 | `tcp://` 与 `udp://` 均支持；UDP 隧道需服务端 `proto = "udp"` | ADR-0018 |
| 附录 加密列 | “TCP 必须；KCP 可复用内置 AES；QUIC 可依赖 TLS” | TCP/KCP 用临时 X25519 派生会话密钥并强制应用层 AEAD；QUIC 仅依赖 TLS、不叠 AEAD；KCP 内置 AES-CFB 不能替代 | ADR-0011、ADR-0016 |
| 附录 认证/命名空间 | 全局 PSK + `client_id` | 服务端身份密钥签名 + 每客户端 token；命名空间为 `(client_id, user, name)`，与密钥解耦 | ADR-0019、ADR-0014 |
| 附录 UDP 列 | “UDP 只能使用 PROXY v2” | UDP 入口与出口都不注入 PP；`proxy_protocol_in/out` 仅作用于 TCP | ADR-0018 |

> 配置字段的最终命名以 `docs/reference/config.md`（待写）为准，本附录只保留基线原貌与差异索引。
