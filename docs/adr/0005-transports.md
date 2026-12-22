# ADR-0005：传输协议支持策略

- 状态：已接受
- 落盘日期：2026-11-19
- 关联：ADR-0004、ADR-0016、ADR-0018

## 决策

TCP、KCP、QUIC 作为三种可选传输，每种传输在双运行时下的实现路径如下：

| 协议 | Tokio 后端 | Compio 后端 | 备注 |
|---|---|---|---|
| **TCP** | `tokio::net::TcpListener` + `proxy-protocol-rs` | `compio::net::TcpListener`（第一步仅 TCP；入口/出口 PP v1/v2 已补齐） | 两端均成熟 |
| **KCP** | `kcp 0.5.3` sans-IO + 自建 UDP mux（见 ADR-0020；不用内置 AES/FEC） | 无现成 crate，基于同一 sans-IO 状态机 + `compio::net::UdpSocket` 自定义驱动 | Compio 侧为主要工程成本 |
| **QUIC** | `quinn`（基于 `quinn-proto`） | `compio-quic`（基于 `quinn-proto`） | 双运行时支持最完整，共享协议核心 |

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
> 2026-12-22 Compio TCP 能力补齐：入口/出口 PROXY protocol v1/v2（`trusted_proxies`、独立 PP 端口）、`auto` 数据连接池扩缩与 TCP 多公钥轮换回退已与 Tokio 对齐；`tests/e2e_compio.sh` 增补 PP 与 auto 场景，新增 `tests/e2e_compio_rotation.sh`。Compio 侧仍仅 TCP，UDP 转发与 QUIC/KCP 留待后续。

## 备选方案

仅在单一运行时上支持全部传输。因无法满足双运行时要求而否决。
