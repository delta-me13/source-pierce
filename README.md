# 透源 SourcePierce（`srcp`）

内网穿透工具：公网入口 + 内网客户端，支持 TCP / UDP 隧道、连接池与 PROXY protocol。

> **状态：P4 可用（Tokio + TCP/KCP/QUIC）；P5 完成（Compio 后端 TCP + QUIC）；P6（Compio KCP）待实现。** 身份签名、token 认证、临时 X25519、
> 应用层 AEAD、zstd、控制连接注册、`N/auto` 数据连接池、三层握手容量、
> TCP 出口 PROXY protocol v1/v2、UDP 转发（分片/映射/队列/限额）、
> UDP 出口 PP v2、TCP/UDP 入口 PP（`trusted_proxies` 强制）、接收窗口/本地准入、
> 控制/数据连接退避与失败限速已打通。QUIC 支持自签证书 + SPKI pin、ALPN
> `srcp/1`、一连接一双向流与池上限 16；KCP 使用 `kcp 0.5.3` sans-IO + 自建
> UDP mux，客户端控制/数据连接共用一个 socket、按 conv 复用，池上限 16；新会话
> 默认先过无状态 cookie 可达性预认证（[ADR-0021](docs/adr/0021-kcp-stateless-cookie.md)，
> `[server.kcp] cookie=false` 可关闭）。
> Compio 后端（P5）实现 **TCP + QUIC**。TCP 侧：控制连接握手/注册/心跳、固定 `N` 或
> `auto` 数据连接池、TCP 隧道双向转发（握手、帧编解码与流控原语复用 `srcp-core`），
> 与 Tokio 共用的握手/`Attach` 失败限速、入口/出口 PROXY protocol v1/v2、
> TCP 多公钥轮换回退、服务端 Ctrl+C 优雅关闭与 `GoAway{scale_down}` 排空。
> QUIC 侧（`compio-quic 0.8.2` 锁定版本）：控制连接与固定 `N`/`auto` 数据连接池、
> 自签证书 + SPKI pin/有效期与 ALPN `srcp/1`、每条 QUIC 连接一条双向流、
> 多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、失败计入同一 `Limiter`、
> 池上限 16；多公钥第一把用于握手身份、其余仅作证书 pin（TCP 多公钥回退不适用于 QUIC）。
> 仍缺：Compio UDP 目标转发（Compio UDP 整体未接入；服务端跳过 UDP 隧道，
> 客户端对 `udp://` 目标的 `Open` 回 `BadProto`）、Compio KCP（P6；`listen_kcp` /
> `transport = "kcp"` 启动时 fail-closed），以及 QUIC 版本与 session resumption 命中日志
> （`compio-quic`/`quinn-proto` 不暴露）。使用说明见 [P4 使用说明](docs/p0-usage.md)，路线见
> [ADR-0010](docs/adr/0010-roadmap.md)，KCP 决策见
> [ADR-0020](docs/adr/0020-kcp-tokio-mux.md)，QUIC 决策与 P5 实施记录见
> [ADR-0016](docs/adr/0016-quic-security.md)。

## 结构

| Crate | 职责 | 运行时 |
|---|---|---|
| `srcp-core` | 握手、帧编解码、AEAD、流控（sans-IO，不做 I/O） | 无 |
| `srcp-transport` | 后端选择、TCP/KCP/QUIC 连接与 driver | Tokio **或** Compio（KCP 仅 Tokio） |
| `srcp-proxy` | PROXY protocol v1/v2 解析与构造 | 无 |
| `srcp-server` | 公网入口、隧道注册、连接池 | 择一 |
| `srcp-client` | 内网侧连接池与转发 | 择一 |

`srcp-core` 不依赖异步运行时，协议逻辑可在普通单元测试中驱动；
I/O 由 `srcp-transport` 的 driver 负责搬运。

## 快速开始

```bash
cargo build -p srcp-server -p srcp-client

# 生成服务端身份密钥与客户端 token（token 只打印一次）
./target/debug/srcp-server keygen --out keys/server-k1.key
./target/debug/srcp-server token

# 按 docs/p0-usage.md 填写 server.toml / client.toml
./target/debug/srcp-server --config server.toml
./target/debug/srcp-client --config client.toml
```

完整的配置字段、端口绑定规则与验证方式见 [P4 使用说明](docs/p0-usage.md)。

默认使用 Tokio 后端：

```bash
cargo build --workspace
cargo test --workspace
```

Compio 构建（与 Tokio **互斥**，需要按二进制切换）：

```bash
CARGO_TARGET_DIR=target-compio cargo build -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend
```

Compio 二进制支持 TCP 与 QUIC：

- TCP：控制连接握手/注册/心跳、固定 `N` 或 `auto` 数据连接池（与 Tokio 同策略扩缩）、TCP 隧道双向转发、握手/`Attach` 失败限速、入口/出口 PROXY protocol v1/v2（含 `trusted_proxies` 与独立 `proxy_protocol_port`）、TCP 多公钥轮换回退、Ctrl+C 优雅关闭/`GoAway{scale_down}` 排空。
- QUIC（`srcp-transport` 直接依赖锁定版本 `compio-quic 0.8.2`，`features = ["ring"]`）：控制连接与固定 `N`/`auto` 数据连接池、自签证书 + SPKI pin/有效期、ALPN `srcp/1`、每条 QUIC 连接一条双向流（控制一条、每条数据连接各一条）、`max_idle_timeout` 60 s、keep-alive 关、0-RTT 关、共享 `QuicConnector` 复用 TLS session resumption、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、池上限 16；多公钥第一把用于握手身份，其余仅作证书 pin；TLS/ALPN/pin/首流失败计入同一 `Limiter`。
- 仍未接入：UDP 目标转发（Compio UDP 整体未接入）与 KCP（P6）。客户端 `transport` 支持 `tcp`/`quic`，`kcp` 启动时拒绝；服务端至少需要一个 `listen_tcp` 或 `listen_quic`，`listen_kcp` 启动时拒绝，`proto = "udp"` 的隧道跳过并提示。

Linux 上 Compio 优先使用 io-uring，不可用时回退 polling；Windows 使用 IOCP。
强杀服务端时客户端仍要等 QUIC 60 s 空闲超时才判死；Ctrl+C 优雅关闭时端点立即关闭、客户端约 1–2 s 感知并重连（`GoAway{normal}` 仅 best-effort，在途流不保证排空）；QUIC 版本与 session resumption 命中状态不输出日志（`compio-quic`/`quinn-proto` 不暴露）。已知风险：QUIC 传输层 TLS/ALPN/pin/首流失败按来源 IP 计入按 /24、/64 聚合的封禁桶（UDP 源可伪造，可能被离路径利用误封同网段；沿用 Tokio P3 行为，见 [ADR-0016](docs/adr/0016-quic-security.md)）；`compio-quic 0.8.2` 从未建立过连接的 `Endpoint` 在最后句柄 Drop 后不主动回收 UDP socket（长驻进程每 Runtime 只建一次，无影响）。详见[使用说明](docs/p0-usage.md)的「Compio 后端」一节。
独立冒烟：`bash tests/e2e_compio.sh`（顺序/并发/4 MiB/半关闭、服务端强杀后重连重建、
Ctrl+C 优雅关闭后重启恢复、入口/出口 PP v1/v2 与无头拒绝、`auto` 扩缩）；跨后端互通：`bash tests/e2e_compio_interop.sh`
（需同时具备两套二进制，覆盖 Tokio 服务端↔Compio 客户端与 Compio 服务端↔Tokio 客户端）；
多公钥轮换回退：`bash tests/e2e_compio_rotation.sh`（需同时具备两套二进制，覆盖 Compio/Tokio 与两个跨后端组合）。
Compio QUIC 冒烟：`bash tests/e2e_compio_quic.sh`（只需 Compio 二进制；覆盖单 identity 控制 + 2 数据连接与 64 KiB/1 MiB/4 MiB echo、出口 PP v2、zstd、错误 pin 被拒（客户端日志含「握手失败」）且不影响正确客户端、双 identity 共享 QUIC 端口按 SNI 选证书、优雅关闭重启后自动重连、`auto` 池（独立 token/`client_id=office-auto`）1→2 扩容与空闲缩容回 1 后继续并发转发，以及多公钥 pin（`[k1, k2]` 两把均作 pin、第一把 k1 用于握手并派生 SNI））。
跨后端 QUIC 互通：`bash tests/e2e_compio_quic_interop.sh`（需同时具备两套二进制，覆盖 Tokio 服务端↔Compio 客户端与 Compio 服务端↔Tokio 客户端两个方向：QUIC 控制 + 2 数据连接 + 64 KiB/1 MiB/4 MiB echo、zstd、ALPN/SNI 日志断言；等待客户端“已建立”=2、“QUIC 已连接”=3、服务端“数据连接已绑定”=2 后再 echo）。两者均已纳入 CI `compio` job。

### 后端是编译期的

- 同一构建只能启用 `tokio-backend` 或 `compio-backend` 之一；两者同时启用或都
  不启用都会触发 `compile_error!`。
- 配置里没有 `backend` 字段；换后端 = 换二进制。发布物按后端区分命名
  （如 `srcp-server-tokio` / `srcp-server-compio`）。
- `TunnelStream` 是当前后端的具体类型，不是 `dyn`；上层不使用 `Box<dyn ...>`。

细节见 [ADR-0017](docs/adr/0017-sans-io-core.md)。

## 加密边界

| 传输 | 认证 | 加密 |
|---|---|---|
| TCP | 服务端身份签名 + 客户端 token HMAC | 临时 X25519 派生密钥 + 应用层 AEAD |
| KCP | 服务端身份签名 + 客户端 token HMAC | 临时 X25519 派生密钥 + 应用层 AEAD（不启用 KCP 内置加密/FEC） |
| QUIC | TLS 证书 pin + 服务端 `sig_s` + 客户端 token HMAC | TLS 1.3 / QUIC 包保护，不叠加应用层 AEAD |

TCP/KCP 的会话密钥来自每连接临时 X25519，token 与固定身份私钥都不参与 KDF，因此 token 或私钥日后泄露不能解密历史流量。服务端支持多身份密钥与多 token；隧道命名空间为 `(client_id, user, name)`，与密钥解耦。

见 [ADR-0011](docs/adr/0011-handshake-and-frame-crypto.md)、
[ADR-0016](docs/adr/0016-quic-security.md)、
[ADR-0019](docs/adr/0019-identity-token-namespace.md)。

## 文档

- [P4 使用说明](docs/p0-usage.md) — 密钥、token、配置、启动与限制
- [ADR 索引](docs/adr/README.md) — 已冻结的架构决策与状态
- [线格式 v1](docs/protocol/wire-v1.md) — 帧头、握手、流控与 UDP
- [架构评审 2026-11-19](docs/architecture/review-2026-11-19.md) — 缺口清单
- [基线附录](docs/architecture/baseline-appendix.md) — 原始 crate/feature/配置示例与差异

## 质量门

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bash tests/e2e.sh                # TCP/UDP echo、出口/入口 PP、限额与重连
CARGO_TARGET_DIR=target-compio cargo clippy -p srcp-transport -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend --all-targets -- -D warnings
CARGO_TARGET_DIR=target-compio cargo test -p srcp-transport -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend
CARGO_TARGET_DIR=target-compio cargo build -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend
bash tests/e2e_compio.sh         # Compio TCP echo（顺序 + 并发 + 4 MiB + 半关闭 + 重启重连 + 优雅关闭）
bash tests/e2e_compio_interop.sh # Tokio↔Compio 两个方向跨后端互通（需先构建两套二进制）
bash tests/e2e_compio_rotation.sh # TCP 多公钥轮换回退：Compio/Tokio 及两个跨后端组合（需两套二进制）
bash tests/e2e_compio_quic.sh     # Compio QUIC：控制+数据连接、echo、出口 PP v2、zstd、pin 拒绝、SNI 共享端口、优雅关闭重连、auto 扩缩、多公钥 pin
bash tests/e2e_compio_quic_interop.sh # 跨后端 QUIC 互通：Tokio↔Compio 两个方向（需先构建两套二进制）
```
