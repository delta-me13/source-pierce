# ADR-0020：Tokio KCP 采用 sans-IO `kcp` + 自建 UDP 复用

- 状态：已接受
- 日期：2026-11-28
- 关联：ADR-0005、0010、0011、0017、0019

## 背景

P4 需要在 Tokio 后端交付 KCP，并保持与 TCP/QUIC 相同的控制连接、数据连接池、TCP/UDP 隧道、出口 PROXY protocol 与应用层 AEAD。

ADR-0005 原计划使用 `rust_tokio_kcp 0.2.5`（内置 AES、FEC）。P4 开工前实际评估发现：

- `rust_tokio_kcp 0.2.5` 的 crate 包内含一个名为 `\b` 的非法条目，Windows 上 `cargo` 解包直接失败（`os error 123`）；本地开发与 E2E 都在 Windows。
- 该版本 crates.io 标注的仓库地址在评估时不可达，下载量约 500，无法核对后续维护与 issue。
- 其 listener 的 session 表按 peer 地址索引，无法在同一 UDP 4 元组上按 conv 复用；`session_expire` 已标记废弃；源码含临时调试痕迹。

同时评估了 `tokio_kcp 0.9.8`：Windows 可编译、本地 echo 通过，但它没有 FEC/AES，listener 仍然一个 peer 一个 session，且同样缺少预认证/容量控制。要满足本项目的“一个客户端多 conv 复用 + 预认证 + 可审计”要求，两个现成 crate 都需要较大 patch 或 vendor。

因此改为直接使用 sans-IO 的 `kcp = "=0.5.3"`，由 `srcp-transport` 自己实现 Tokio 驱动、conv 路由和会话生命周期。这也为 P6 的 Compio KCP（同一套 sans-IO 状态机）保留复用空间。

## 决策

### 依赖与版本

1. 锁定 `kcp = "=0.5.3"`，不启用其任何加密/FEC 特性；`srcp-transport` 新增 `kcp` feature，仅允许与 `tokio-backend` 同时启用。
2. 不引入 `rust_tokio_kcp`、`tokio_kcp` 作为运行时依赖。KCP 自带 AES 一律不启用，安全层仍由 ADR-0011 的应用层 AEAD 提供。
3. `KcpOptions` 默认值：

   | 参数 | 默认 | 说明 |
   |---|---|---|
   | `mtu` | 1400 | 含 KCP 头；IPv6/PPPoE 可下调到 1200 |
   | `nodelay` | true | `interval=10 ms`、`resend=2`、`nc=false` |
   | `send_window` / `receive_window` | 256 / 256 | KCP 内会把 receive 提升到 ≥128 |
   | `session_timeout` | 180 s | 对端完全无包时释放会话 |
   | `close_timeout` | 5 s | 主动关闭后等待未确认数据的上限 |

   服务端 `[server.kcp]`、客户端 `[client.kcp]` 可覆盖；两端 MTU/窗口应保持一致或兼容。

### 连接与复用模型

4. 每个 KCP endpoint 只绑一个 UDP socket：
   - 服务端 `KcpListener` 一个 socket，按 `(peer SocketAddr, conv)` 路由；
   - 客户端 `KcpConnector` 一个 socket，控制连接和所有数据连接各用一个 conv，共用同一 4 元组。
5. 一条 `KcpStream` = 一个 `conv` = 一条 srcp 连接；`Attach`、`attach_token`、数据连接池语义与 TCP/QUIC 完全一致。
6. 服务端只在收到**首个 `PUSH(sn=0)`** 时为未知 `(peer, conv)` 建会话；旧连接的中段包（`sn>0`）不会在服务端重启后反复重建会话。
7. 服务端容量：
   - 全局 session 上限 4096；
   - 单 IP session 上限 64；
   - accept 队列 256；
   - 控制/数据连接池上限与 QUIC 一样截断到 16。

### 预认证与 DoS

8. 新会话创建前调用 `admit(IpAddr)`；已封禁 IP 的包直接丢弃，不建 session、不进入 accept。
9. 单条非法/超时握手只影响自己的会话；5 s 握手超时、按 IP/全局 session 上限与失败日志限速共同兜底。
10. KCP 自带 CRC 仅做链路校验，不作为认证；伪造包最终仍被应用层 AEAD/握手签名拒绝。

### 端口、关闭与可观测性

11. KCP 与 QUIC 同为 UDP，不能在同一地址上同时监听；配置加载阶段校验冲突。KCP 与 TCP 可以复用数字端口。
12. 多个 identity 声明同一 `listen_kcp` 时合并为一个监听器，按 `Hello.key_id` 选身份；不需要 SNI。
13. KCP 没有 FIN。主动关闭先 flush 未确认数据，最多等 `close_timeout`；对端只能通过应用层 90 s 空闲超时、180 s `session_timeout` 或发送侧 12 次重传后的 dead-link 判死。QUIC/TCP 不受影响；E2E 的 KCP 重启用例覆盖这一路径。
14. 日志输出 `conv`、`peer`、`local`、`identity`、`key_id`；`kcp 0.5.3` 不暴露 RTT/重传计数，暂不输出这些指标。
15. 客户端所有 KCP 连接共用一个 UDP socket，NAT 只看到一条映射；这消除了“每条数据连接一个 socket”的端口膨胀。

### 非目标

- 不在 P4 实现 FEC、KCP 内置加密、0-RTT 或 KCP 版本协商。
- 不在 P4 接入 Compio；Compio KCP 属 P6，复用同一 sans-IO 设计但独立驱动。

## 理由

- 现成 crate 在 Windows 打包、会话复用或预认证上至少有一项不满足要求；自建 mux 约 1.5k 行，换来可控的路由、容量与关闭语义。
- `kcp 0.5.3` 是纯状态机，依赖少，便于锁版本和后续在 Compio 侧复用；Tokio 驱动只负责 UDP 收发、定时 update/flush 与流接口。
- 单 socket 多 conv 与“一个客户端多条数据连接”的池模型天然匹配，也避免 NAT 端口耗尽。

## 后果

- KCP 不再依赖低维护的 Tokio KCP crate；Windows 构建和 E2E 可直接运行。
- 需要自行维护 mux/会话代码，并承担 KCP 无 FIN、无 FEC、无内置加密的运维说明成本。
- 对端异常消失时资源释放比 TCP/QUIC 慢（最长约 90–180 s），这是 KCP 协议本身的限制，不是实现遗漏。
- KCP 头（conv/sn/长度等）在 UDP 上可见；应用数据仍由 AEAD 保护。

> 2026-12-14 更正：第 10 条“KCP 自带 CRC 仅做链路校验”不成立——`kcp 0.5.3` 未实现任何 CRC/校验和，标准 KCP 协议本身也无完整性机制；伪造与损坏包只被应用层 AEAD 与握手签名拒绝。wire-v1 与 srcp-transport 模块注释已同步更正。
