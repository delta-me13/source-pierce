# ADR-0010：实施路线

- 状态：已接受（2026-11-20 按“连接池 + UDP 必选”修订阶段内容）
- 日期：2026-11-19（2026-11-20 修订）
- 关联：全部

## 决策

按以下顺序推进，每阶段可独立验证：

| 阶段 | 内容 | 运行时侧重点 |
|---|---|---|
| **P0** | Tokio + TCP + 帧协议 + 服务端身份签名 + 每客户端 token + 临时 X25519 + 应用层 AEAD + zstd + `src_addr` 透传 + 单数据连接 | 全链路验证 |
| **P1** | 数据连接池（固定 `N` / `auto`）+ 三层容量协商（流/连接/本地准入）+ 出口 PROXY header 注入（TCP v1/v2、UDP v2） | 连接池与容量在两端；PP 运行时无关 |
| **P2** | UDP 转发（`Datagram` 帧、映射表、超时/丢弃策略）+ 入口 PROXY 解析（`trusted_proxies` 强制） | UDP 在服务端/客户端两侧，PP 支持反代部署 |
| **P3** | Tokio + QUIC（`quinn`） | 成熟生态快速验证 |
| **P4** | Tokio + KCP（`kcp` sans-IO + 自建 UDP mux，ADR-0020） | 弱网场景 |
| **P5** | Compio 后端：TCP + QUIC（`compio-quic`） | 验证 completion-based I/O 收益 |
| **P6** | Compio 后端：KCP（sans-IO + `compio::net::UdpSocket`） | 工作量最大，最后攻克 |

## 当前进度

- **2026-11-20：P0 骨架落地。** Cargo workspace 与五个 crate 建立；`srcp-core` 完成 10 字节帧头编解码（含单测）；`srcp-transport` 完成 Tokio/Compio 编译期互斥与 TCP 同形接口；`srcp-proxy` 固定版本枚举与长度常量。
- **2026-11-21：P0 全链路可用（Tokio + TCP）。** `srcp-core` 补齐握手、HandshakeError、身份签名、token HMAC、临时 X25519、AEAD/重密钥、zstd、流级窗口与帧 payload 编解码；`srcp-transport` 增加 Tokio 帧驱动；`srcp-server` / `srcp-client` 实现配置、密钥/token 工具、控制连接注册、单数据连接 `Attach` 与 TCP 转发。使用说明见 `docs/p0-usage.md`。
- **2026-11-21：P1 设计冻结，待实现。** 连接池 `N/auto`、`attach_token` 并发配额、`GoAway{scale_down}` 排空、三层容量握手字段（`stream_window`/`connection_window`/`buffer_bytes`）、出口 PP（TCP v1/v2、UDP v2）与 `dst_addr` 默认语义已写入 ADR-0011/0012/0013/0014/0015/0018 及 `wire-v1`。
- **2026-11-23：P1 TCP 链路可用。** 固定 `N`/`auto` 池、并发 `Attach` 槽、按活跃流最少 + 轮询分配、连接级 `WindowUpdate`、`GoAway{scale_down}` 排空、每隧道 TCP PP v1/v2 已接入；`srcp-proxy` 同时具备 v1/v2 解析与 UDP v2 构造/解析，UDP 转发与入口 PP 仍按 P2。
- **2026-11-24：P2 可用（Tokio + TCP）。** `Datagram` 分片/重组、UDP 隧道预绑定与访客映射、服务端访客→隧道方向每流队列（包/字节双上限 + 客户端准入）、反向/客户端固定深度通道 + 准入、60 s 空闲回收、`udp_max_flows`、UDP 出口 PP v2 已接入；入口 PP 支持 TCP v1/v2（独立端口）与 UDP v2（每报解析、`trusted_proxies` 强制），并纳入 `tests/e2e.sh`。客户端目标→隧道方向由数据连接写队列背压。2026-11-26 补每流计数（收/发/丢弃分因）与每会话 8 MiB 分片重组预算，以 stderr 日志输出；指标/管理面仍缺；QUIC 已于 P3 补齐，KCP 仍缺。
- **2026-11-26：P3 设计冻结。** ADR-0016 转为已接受：`quinn = "0.11.12"` + `rustls = "0.23"`、identity 私钥自签证书与 SPKI pin、一 QUIC 连接一双向流、`max_idle_timeout` 60 s、传输窗口 ≥ 应用层窗口、QUIC 池上限 16、0-RTT 关闭。实现顺序：控制连接 → 单数据连接 `Attach` → 池化 → TCP/UDP 目标与出口 PP → E2E。
- **2026-11-27：P3 可用（Tokio + QUIC）。** `srcp-transport` 增加 `quic` feature 与统一的 `Listener`/`Stream` 枚举；服务端 `listen_quic`、启动期自签证书、共享端口 SNI 选证书、`cert gen` 命令；客户端 `transport=tcp|quic`、SPKI pin（支持公钥数组与 `insecure` 开发模式）；QUIC 业务帧明文（TLS 保护）、zstd 仍可用；数据连接池与 `auto` 扩缩复用 TCP 语义；TLS/首流失败计入统一限速；QUIC 池上限 16。E2E 增加 QUIC 控制 + 2 数据连接、TCP/UDP、出口 PP、服务端重启重连与双 identity 共享端口。2026-11-27 审计修复：单条坏连接不再阻塞 accept、TLS 握手 5 s 超时与单 IP 16 个并发握手、已封禁 IP 在 TLS 前拒绝、客户端共享 `QuicConnector` 使 session resumption 实际生效、服务端 `Session` 强制 16 条池上限、单 identity 端口支持自定义 SNI。已知差异：quinn 0.11 不暴露 QUIC 版本/session resumption 命中状态，日志不输出；服务端被 kill 后客户端要等 60 s 空闲超时才判死控制连接。KCP 属 P4。
- **2026-11-28：P4 可用（Tokio + KCP）。** `srcp-transport` 增加 `kcp` feature 与共享 UDP mux：服务端/客户端各一个 socket，按 `(peer, conv)` 路由；控制连接与数据连接池共用客户端 socket；新会话只接受首个 `PUSH(sn=0)`，创建前执行预认证与全局/单 IP 容量检查；`KcpStream` 提供 AsyncRead/AsyncWrite，KCP 状态由独立会话任务持有。服务端支持 `listen_kcp`、同地址多 identity 合并、KCP/QUIC UDP 端口冲突校验、KCP 池上限 16；客户端支持 `transport=kcp`、`[client.kcp]`、单 socket 多数据连接。E2E 覆盖 KCP 控制 + 2 数据连接、TCP 4 MiB、UDP 1/1000/60000 B、出口 PP v2、服务端重启（90 s 空闲超时）与双 identity 共享 KCP 端口。已知限制：KCP 无 FIN，异常断连释放慢；无 FEC；`kcp` crate 不暴露 RTT/重传指标；Compio KCP 属 P6。
- **2026-11-23：P1 收口。** 接收侧流/连接窗口校验、`buffer_bytes` 跨连接本地准入、`auto` 的 `scale_up_queue_bytes` 触发、控制连接指数退避重连与重新注册、数据连接按槽指数退避、握手/`Attach` 失败限速、TCP 流 300 s 空闲超时、`conn_id` 日志均已补齐；新增 `tests/e2e.sh` 覆盖 4 MiB 双向 echo、PROXY v2 与控制重连，并纳入 CI。仍缺指标/管理面，留待后续。
- **2026-12-14：P4 审计修复批次。** KCP 会话关闭唤醒阻塞读取者（`KcpStream` 关闭返回 EOF）；拆掉客户端写任务自持环、退出路径显式关闭连接；KCP 独立握手配额、失败记账后移至 MAC 验证之后、错误帧单发（止血版）；新会话把触发创建的首包喂给会话；O(1) 每 IP 容量计数（不再扫描整表）；有界 `data_tx`/`snd_queue`；迟到 `Data`/`Datagram` 容忍——未知流丢弃而非杀死连接（客户端侧镜像单测，12-15 提交）；KCP 无 CRC 文案更正。
- **2026-12-15：KCP 无状态 cookie 实施（ADR-0021），两批审计收口。** ADR-0021 当日提出并转已接受：`srcp-core` 提供 `CookieSealer`（HMAC-SHA256，绑定地址/conv/签发时间/nonce，TTL 30 s、密钥 5 min 轮换、同时持有「当前 + 上一把」覆盖轮换窗口、丢弃时 `zeroize`）；`srcp-transport` 实现 mux 级 `cmd=90` 挑战/回显门控（客户端只回显、无存储、无密钥）；`srcp-server` 注入 `[server.kcp] cookie`（默认开启，`cookie=false` 回到止血版，运维文档注明「关闭即不防会话耗尽」）。KCP cookie 审计修复：服务端不再回显伪造挑战包、admit 前置于挑战签发、会话启动失败清理容量。服务端审计修复：有界优雅关闭与 GoAway 通知、握手失败策略连接级回归测试、握手/Attach 失败按 CIDR 前缀聚合封禁。E2E 在 cookie 开启下全绿。cookie 密钥为进程内随机密钥（重启后全部重新挑战）；持久化密钥文件留作后续。
- **2026-12-15：P5 第一步落地——Compio + TCP 全链路。** `srcp-transport` 的 Compio 后端补齐 `FramedStream`/`FramedRead`/`FramedWrite`（帧读写）、`Notify`（generation 广播 + Drop 注销，语义等价 `tokio::sync::Notify::notify_waiters`）与 `spawn_connection`；`srcp-server` / `srcp-client` 新增 `compio_runtime`，镜像 Tokio 的 TCP 链路：控制连接握手/`Register`/`Ping`、固定 `N` 数据连接池、`Attach`、`Open`/`Attach`/`Data`/`WindowUpdate`/`Close`、TCP 访客/目标双向中继。遵循 ADR-0017 的 sans-IO 分层，协议编解码与流控逻辑全部复用 `srcp-core`（Compio 侧不重复实现）。已规避 Compio 的关键陷阱：提交的 IO op 被 drop 会取消（读/写分别放入专用任务，帧读取按需请求，避免 `select!` 取消竞态丢数据/丢帧）；`Notify` 采用先建 future 再查条件的顺序避免漏唤醒。中继按流控额度请求读取，连接窗口被其它流占用时保留待发数据并在 `window_notify` 后重试；半关闭（FIN）时保留 chunk 通道避免误判读错误。新增 `tests/e2e_compio.sh`（顺序 64 KiB/1 MiB/4 MiB、并发流争用、半关闭）并接入 CI 的 `compio` job（clippy + 单测 + Compio 构建）。**范围仅 TCP**：UDP 转发、入口/出口 PROXY protocol、握手/Attach 失败限速、`auto` 池扩缩、QUIC/KCP、优雅关闭目前留待 P5/P6 后续；`compio_runtime` 文件头注释已列明。已知限制：Compio 客户端/服务端运行时不支持 `transport != tcp`；`auto` 池按 `pool.min` 建固定条数。
- **2026-12-22：P5 第一步补齐安全边界、关闭与行为对齐。** 将服务端握手/`Attach` 失败限速提取为运行时无关的 `srcp-server::limiter`，Tokio 与 Compio 共用（全局 1024、单 IP 16 个并发握手槽；仅 MAC 验证后的 `Auth` 失败记账并单发 `HandshakeError`，预认证失败不记账、不回应；`Attach` 非法/会话不存在/凭证错误/会话已关闭记账并按 CIDR 前缀聚合封禁）。Compio 对未实现的安全/行为相关配置启动前 fail-closed：服务端拒绝 `trusted_proxies` 非空、TCP 隧道入口 PP v1/v2 或 `proxy_protocol_port`；客户端拒绝非 TCP `transport`、出口 PP v1/v2、`data_connections = "auto"` 及多公钥轮换（失败提示改用 Tokio 或关闭对应项）。Compio 服务端以跨平台 `ctrlc` 接入 Ctrl+C 优雅关闭：置停止标志唤醒监听任务、广播 `GoAway{normal}`、5 s 有界排空；两端数据连接收到 `GoAway{scale_down}` 时标记 draining 并在 30 s 内等待现有流排空。客户端本地准入改为会话级共享 `Admission`（取握手协商的 `buffer_bytes`），与控制/数据连接退避均加回 ±20% 抖动；数据连接退出区分 Retired/Closed/Failed，稳定 10 s 重置退避。回归：新增 `srcp-server/src/limiter.rs` 单测、Compio 服务端真实回环 TCP 握手/预认证与 MAC 失败记账/监听关闭/GoAway 广播测试、客户端配置门禁与退避/GoAway 分类测试、`srcp-transport` 帧粘拆包/大帧和 `Notify` 单测；用新构建 Compio 二进制复跑冒烟并验证三类非法配置启动即失败。**仍留待后续**：UDP 转发、入口/出口 PROXY protocol、`auto` 池扩缩、多公钥轮换、QUIC/KCP；Compio 数据连接池暂只支持固定 `N`。
- **2026-12-22：P5 第一步验证补齐与两批独立 code review 修复。** 验证闭环：`tests/e2e_compio.sh` 增加服务端强杀后的控制重连/重新注册/数据池重建与 echo，以及 `CTRL_BREAK`/`SIGINT` 优雅关闭（日志断言 `收到 Ctrl+C`/`服务端已停止`、进程以 0 退出、重启后自动重连并 echo）；新增 `tests/e2e_compio_interop.sh` 用两个进程两个二进制验证 Tokio 服务端+Compio 客户端与 Compio 服务端+Tokio 客户端两个方向的 TCP 互通（控制注册 + 2 条数据连接 + 64 KiB/1 MiB/4 MiB echo），CI `compio` job 增加 Tokio 构建与互通步骤。code review 确认并修复的缺陷：① `limiter` 未归一化 IPv4-mapped IPv6（`::ffff:a.b.c.d` 会全部落入同一个 `::/64` 失败桶并封禁所有 IPv4 客户端，且与纯 IPv4 的每 IP 半开计数分裂）——`failure_prefix` 与 `begin_handshake` 先经 `normalize_ip` 归一化并补测试；② 服务端 `GoAway{scale_down}` 排空在帧循环内阻塞等待，导致在途流的 `Close`/`Data`/`WindowUpdate` 无法处理、必然拖满 30 s 后掐断在途流（Tokio 同源）——改为记录截止时间、循环内独立分支轮询，活跃流清零或 30 s 到即退出，两端各补单测；③ Compio 中继对端 `Close{RST}` 未置 `reset` 导致 `writer.await` 可能永久阻塞且继续写已重置流——改为立即取消 writer、丢弃待写缓冲、不回 RST；writer 写失败通过 `Notify` 立刻通知中继重置该流（两端中继）；④ Compio 接收窗口泄漏：`Data` 在 `acquire_admission` 之前已扣连接窗口，只有写出成功才回填，流重置/写入失败/队列丢弃会永久丢失信用直至拖死整条连接——把窗口信用绑定到 `BudgetLease` 析构（写出成功或丢弃都回填并发 `WindowUpdate`，流已移除时只回连接级），两端各补单测；⑤ Compio 客户端在目标连接完成后才 `insert_stream`，违反 ADR-0013「Open 后先建流状态并缓冲 OpenAck 前的 Data」——改为 `Open` 到达即登记并入队，打开失败先回 `OpenAck{status}` 再回 `Close{RST,status}`；⑥ 控制连接退避按 `registered` 立即重置，注册后立即断开会导致 0.8–1.2 s 固定频率重连风暴，且 Compio 客户端把控制 `GoAway` 当正常退出结束进程——两端统一改为「注册成功后稳定 ≥10 s」才重置（可测纯函数 + 单测），Compio 控制 `GoAway` 改为触发退避重连；⑦ Compio 握手失败策略测试原只测 `server_handshake` 后手工记账，补经真实 `handle_connection` 的 MAC 后记账单发与预认证不记账接线测试。验证：`cargo fmt --all --check`、Tokio 与 Compio 双配置 `clippy -D warnings`、`cargo test --workspace`（164 项）、Compio 配置测试（42 项）全绿；重建两套二进制后 `tests/e2e_compio.sh`（含重启重连与优雅关闭）、`tests/e2e_compio_interop.sh`、`tests/e2e.sh` 全绿。**仍留待后续**：UDP 转发、入口/出口 PROXY protocol、`auto` 池扩缩、多公钥轮换、QUIC/KCP；Tokio 客户端 `Open` 到 `OpenAck` 前的预注册缓冲未纳入本批（Compio 已修）；Compio E2E 未覆盖故障注入/弱网模拟。
- **2026-12-22：推送后 CI 首跑修复——Linux 启用真实 Compio 驱动。** 首次推送后 CI `compio` job 在 `cargo test` 失败：Linux 上 `compio` 以 `default-features = false` 且未启用 `io-uring`/`polling` 时，`compio-driver` 编译为 stub 驱动，任何 I/O（监听、连接、握手）都 panic `not implemented: Stub driver does not support any operations`；Windows 走 IOCP 不受影响，所以本地 42 项全过掩盖了该问题（CI 的 clippy 能过是因为只编译、不执行）。修复：workspace `Cargo.toml` 的 `compio` 依赖启用 `io-uring` + `polling`（fusion：Linux 优先 io-uring，不可用时回退 polling；Windows 仍为 IOCP），`Cargo.lock` 新增 `io-uring 0.7.17`。本地复核：Windows 双后端 fmt / clippy / 单测全绿（Tokio 164 项、Compio 42 项）；以锁定版本 `compio 0.19.2` / `compio-driver 0.12.5` / `polling 3.11.0` 在临时 crate 对 `x86_64-unknown-linux-gnu` 目标 `cargo check` 通过（本机无 Linux C 工具链，整仓 Linux 构建/运行以远端 CI 为准）。

## 理由

Tokio 生态可快速交付核心能力（帧协议、PROXY、加密压缩、真实 IP 链路）；Compio 作为可替换后端，在核心链路稳定后逐步接入，避免早期双线并行阻塞交付。

2026-11-20 的两次范围调整：

- **连接池**放在 P1 而不是 P0：P0 先用单连接把帧协议、AEAD、真实 IP 链路跑通；`Attach` 帧与池化逻辑在协议层预留，P1 再启用，避免 P0 同时调状态机与扩缩容。
- **UDP 转发**从“不做”改为 v1 必选，放在 P2：它依赖 `Open.proto`、`Datagram` 分片与映射表，但不需要等 QUIC/KCP；与入口 PP 同阶段，二者都是“公网边界”能力。

## 后果

- P0–P2 交付最小可用版本；P3–P4 补齐 Tokio 侧全传输；P5–P6 完成 Compio 后端。
- P1 在 `Hello/HelloAck` 增加三个容量字段，与 P0 线上不兼容；v1 尚未发布，不保留 P0 兼容，升级时两端需同时替换。P1 的出口 PP 不改变服务端入口信任边界，入口 UDP v2 仍在 P2。
- P1/P2 的体量明显大于原计划：P1 含池化与出口 PP，P2 含 UDP 与入口 PP。若排期紧，可拆成 P1a（池）、P1b（出口 PP）、P2a（UDP）、P2b（入口 PP），阶段编号不变。
- 应用层 AEAD 从 P0 起对 TCP/KCP 强制生效；P3/P5 的 QUIC 依赖 TLS 1.3，不再叠应用层 AEAD，业务帧 `flags.bit1=0`。
- 后端在**编译期互斥**（ADR-0017）：P5/P6 是独立构建，不是同一二进制内的运行时开关；发布物按后端分两套，跨后端对比用两个进程。
- Compio 侧 KCP（P6）仍是最大不确定性；连接池与 UDP 不改变这条关键路径。

> 依赖与选型提醒（2026-11-20，2026-11-28 修订）：P2 的入口 PP 使用 `proxy-header`（运行时无关），不使用硬依赖 Tokio 的 `proxy-protocol-rs`；P4 原计划的 `rust_tokio_kcp` 在 Windows 无法解包且不能按 conv 复用，已改为 `kcp = "=0.5.3"` sans-IO + 自建 mux（ADR-0020），需锁版本并在适配层隔离。
