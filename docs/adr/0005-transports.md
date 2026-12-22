# ADR-0005：传输协议支持策略

- 状态：已接受
- 落盘日期：2026-11-19
- 关联：ADR-0004、ADR-0016、ADR-0018

## 决策

TCP、KCP、QUIC 作为三种可选传输，每种传输在双运行时下的实现路径如下：

| 协议 | Tokio 后端 | Compio 后端 | 备注 |
|---|---|---|---|
| **TCP** | `tokio::net::TcpListener` + `proxy-protocol-rs` | `compio::net::TcpListener`（P5 完成：控制/数据连接、入口/出口 PP v1/v2、`auto` 扩缩、TCP 多公钥回退、优雅关闭均已对齐） | 两端均成熟 |
| **KCP** | `kcp 0.5.3` sans-IO + 自建 UDP mux（见 ADR-0020；不用内置 AES/FEC） | 未接入（P6 计划：同一 sans-IO 状态机 + `compio::net::UdpSocket` 自定义驱动；`listen_kcp`/`transport="kcp"` 启动时 fail-closed） | Compio 侧为主要工程成本 |
| **QUIC** | `quinn 0.11.12`（基于 `quinn-proto 0.11.19`） | `compio-quic 0.8.2`（直接依赖并锁定；基于 `quinn-proto 0.11.19`。P5 已接入：控制连接 + 数据池、SNI、TCP 目标转发、出口 PP、限速） | 双运行时均支持；分属不同构建、各自只编译一条 QUIC 栈，协议行为一致 |

## 理由

- QUIC 是双运行时下支持最完整的传输，`quinn-proto` 被两边复用，协议行为一致。
- KCP 核心算法是 sans-IO 的，天然适合在 Compio 侧用自定义 UDP 驱动接入；但这项工作量大，放在最后。
- TCP 两端均成熟，作为 P0 阶段的验证载体。

## 后果

- KCP 在 Tokio 侧先行验证隧道行为，Compio 侧 KCP 作为 P6 任务。
- 端口规划：TCP、KCP(UDP)、QUIC(UDP) 各占独立端口；安全组同时放行 TCP 与对应 UDP。
- KCP 在公网 NAT 下需心跳/保活（UDP 空闲超时敏感）。

> 依赖核实（2026-11-19）：`rust_tokio_kcp` 0.2.5 确实内置 AES-CFB 与 Reed-Solomon FEC，但其 AES 为**无认证**的 CFB 模式，不可替代应用层 AEAD（见 ADR-0008、ADR-0011）。
>
> 2026-11-28 P4 修订：该 crate 在 Windows 上无法解包，且 session 表按 peer 地址索引、无法按 conv 复用；P4 改用 `kcp 0.5.3` sans-IO + 自建 mux，详见 ADR-0020。KCP 的 AES/FEC 不启用；弱网只依赖 KCP ARQ。
>
> 2026-11-20：TCP 入口的 PP 实现由 `proxy-protocol-rs` 改为 `proxy-header`（运行时无关，ADR-0015）；上表相应单元格按此理解。
>
> 同一构建只选一个后端列（ADR-0017）；表里的 Tokio 与 Compio 两列不能在同一个二进制中同时存在。
>
> 2026-12-15 P5 第一步：Compio 后端已打通 TCP 控制注册与数据连接池（固定 `N`，TCP 转发）。2026-12-22 补齐共享握手/`Attach` 失败限速、未实现 PP/`auto`/多公钥配置的 fail-closed 启动门禁、服务端 Ctrl+C 优雅关闭与 `GoAway{scale_down}` 排空。UDP 转发、入口/出口 PP、`auto` 扩缩、QUIC/KCP 仍在 P5 后续/P6（`compio-quic` 与 Compio KCP 尚未接入）。
>
> 2026-12-22 评审修复：`GoAway{scale_down}` 排空改为不阻塞帧循环（Tokio/Compio 服务端）；Compio 接收窗口信用绑定入队租约、对端 RST 立即取消 writer、writer 失败通知中继、`Open` 到达即登记流并缓冲 `OpenAck` 前 `Data`；共享限速对 IPv4-mapped 地址归一化；控制连接退避按稳定 10 s 重置。Compio 与 Tokio 的 TCP 互通已由 `tests/e2e_compio_interop.sh` 双向验证。
>
> 2026-12-22 CI 修复：Linux 上 `compio-driver` 在未启用 `io-uring`/`polling` feature 时会编译为 stub 驱动，首次 I/O 即 panic；workspace 为 `compio` 启用 `io-uring` + `polling`，Linux 优先 io-uring、不可用时回退 polling，Windows 仍使用 IOCP。
>
> 2026-12-22 Compio TCP 能力补齐：入口/出口 PROXY protocol v1/v2（`trusted_proxies`、独立 PP 端口）、`auto` 数据连接池扩缩与 TCP 多公钥轮换回退已与 Tokio 对齐；`tests/e2e_compio.sh` 增补 PP 与 auto 场景，新增 `tests/e2e_compio_rotation.sh`。Compio 侧仍仅 TCP，UDP 转发与 QUIC/KCP 留待后续。（同日后续批次已完成 Compio QUIC 接入，见下条。）
>
> 2026-12-22 P5 完成（Compio + QUIC）：`srcp-transport` 直接依赖并锁定 `compio-quic 0.8.2`（`default-features = false, features = ["ring"]`）；`Cargo.lock` 中它与 `quinn 0.11.12` 同解析到 `quinn-proto 0.11.19`，但分属不同构建、各只编译一条 QUIC 栈。Compio 侧已接入：控制连接、固定 `N`/`auto` 数据连接池（池上限 16）、自签证书 + SPKI pin/有效期与 ALPN `srcp/1`、每条 QUIC 连接一条双向流、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、共享 `QuicConnector` 复用 TLS session resumption、TLS/ALPN/pin/首流失败计入同一 `Limiter`、`GoAway`/优雅关闭/退避；新增 `tests/e2e_compio_quic.sh`。`compio-quic 0.8.2`/`quinn-proto 0.11.19` 不暴露 QUIC 版本与 session resumption 命中状态，日志不输出。QUIC 优雅关闭（Tokio 同源）：Ctrl+C 后监听器释放即 `endpoint.close(0, ...)` 关闭端点全部连接，随后 5 s 只是有界窗口，`GoAway{normal}` 为 best-effort、在途流不保证排空；客户端约 1–2 s 内感知并重连（E2E 总约 8–9 s 含窗口与退避），强杀服务端则仍要等 `max_idle_timeout` 60 s。两批评审修复（P1 握手尾帧保护、P2 连接清理、多 pin 命中单测、E2E 加固）与已知风险（预认证失败计入按 /24、/64 聚合封禁桶、`compio-quic` 从未建连 Endpoint 的 socket 回收限制、accept 队列无界）详见 ADR-0016「P5 Compio QUIC 实施记录」第 11–12 条。**UDP 目标转发在 Compio 仍未接入**（Compio UDP 整体未接入；服务端跳过 `proto = "udp"` 的隧道，客户端对 `Open.proto = Udp` 回 `BadProto`），不能用 QUIC 承载 UDP 目标；**Compio KCP 仍未接入**（P6；`listen_kcp` 与 `transport = "kcp"` 启动门禁 fail-closed）。跨后端 QUIC 互操作已由 `tests/e2e_compio_quic_interop.sh` 双向验证（Tokio 服务端 + Compio 客户端、Compio 服务端 + Tokio 客户端：QUIC 控制 + 2 条数据连接 + 64 KiB/1 MiB/4 MiB echo，断言 zstd 与 ALPN/SNI 日志）；`tests/e2e_compio_quic.sh` 覆盖 Compio 单后端的控制/数据连接、echo、出口 PP v2、zstd、错误 pin、SNI 共享端口、优雅关闭重连、`auto` 池扩缩与多公钥 pin；`tests/e2e_compio_quic.sh` 与 `tests/e2e_compio_quic_interop.sh` 两个 QUIC E2E 均已纳入 CI `compio` job。

## 备选方案

仅在单一运行时上支持全部传输。因无法满足双运行时要求而否决。
