# 架构决策记录 · 透源 / SourcePierce

本目录是 SourcePierce（`srcp`）架构决策的唯一来源。**一个 ADR 只记录一个决策**；已接受的决策不直接改写结论，需要变更时新增 ADR 并双向标注取代关系。

## 项目概览

| 项 | 内容 |
|---|---|
| **项目** | 透源 · SourcePierce（缩写 `srcp`） |
| **文档状态** | 0001–0021 均已接受（0016 于 2026-11-26 定稿 P3 参数，2026-11-27 记录 P3 实现；0020 于 2026-11-28 定稿 P4 KCP；0021 于 2026-12-15 接受并实施 KCP 无状态 cookie；0010 于 2026-12-15 记录 P5 第一步 Compio + TCP；2026-12-22 记录 P5 完成 Compio + QUIC，0016 追加 P5 Compio QUIC 实施记录与评审注记） |
| **范围** | 内网穿透小程序：多协议传输、PROXY protocol、真实 IP 透传、加密压缩、双运行时 |
| **语言** | Rust（edition 2024，MSRV 1.100 起） |
| **部署前提** | 公网服务端具有公网 IP；内网客户端处于 NAT 之后，主动外连 |

**关键约束**：三种传输的 I/O 模型差异大（QUIC/KCP 基于 UDP）；实际部署可能包含前置反代/NAT/负载均衡；项目同时要求 Tokio 与 Compio 作为底层驱动。

## 状态约定

| 状态 | 含义 |
|---|---|
| **已接受（Accepted）** | 已生效，实现与评审以此为准 |
| **提议（Proposed）** | 已写出待评审，**尚未生效**，不得据此冻结接口 |
| **已取代（Superseded）** | 被更新的 ADR 取代，保留原文供追溯 |
| **已否决（Rejected）** | 评估后不采用，保留理由避免重复讨论 |

> ADR-0011 ～ ADR-0018 为 2026-11-19 架构评审提出的补充决策。2026-11-20 已确认 ADR-0014（连接池）、ADR-0015（`trusted_proxies`）、ADR-0017（cfg 单态化）、ADR-0018（UDP 必选）并转为「已接受」；其余仍为「提议」，确认后再转。ADR-0019（服务端身份密钥、token、user 命名空间）为 2026-11-20 新增并已接受，替代 ADR-0011 原先的全局 PSK 认证模型。2026-11-21 已确认 ADR-0011/0012/0013 并转为「已接受」；2026-11-26 ADR-0016 定稿 P3 实施参数（quinn 0.11 + rustls 0.23、身份私钥自签证书、传输参数与池上限）并转为「已接受」。2026-11-24 P2 已实现（UDP 转发、入口 PP），并按实现回写 ADR-0013/0015/0018；2026-11-21 晚完成 P1 设计冻结：`attach_token` 改为并发配额、三层容量握手字段、出口 PP（TCP v1/v2、UDP v2）、`dst_addr` best-effort，已回写 0011/0012/0013/0014/0015/0018 与 wire-v1。2026-12-22 记录 P5 完成（Compio 后端 TCP + QUIC；KCP 属 P6），ADR-0016 追加「P5 Compio QUIC 实施记录与评审注记」，ADR-0005 传输支持表同步。

## 决策日志

| 日期 | 决策 | 影响 |
|---|---|---|
| 2026-11-20 | 保留 Tokio，双运行时策略不变 | ADR-0004 注 |
| 2026-11-20 | 数据连接池：数量可配为 ≥1 的整数或 `auto`（自动扩缩容） | ADR-0014、0013、0012 |
| 2026-11-20 | `udp://` 目标为 v1 基本功能，必须支持 | ADR-0018、0012、0013 |
| 2026-11-20 | 入口 PP 必须配置 `trusted_proxies` | ADR-0015 |
| 2026-11-20 | TCP/KCP 走应用层 AEAD；QUIC 仅依赖 TLS，不叠应用层 AEAD | ADR-0011、0016、0012、0008 |
| 2026-11-20 | 后端编译期互斥（cfg 单态化），不支持运行时切换 | ADR-0017、0004、0003 |
| 2026-11-20 | 握手增加 `required_caps`；`WindowUpdate` 允许 `stream_id=0`；32 MiB 改为服务端本地准入；`stream_id` 不回绕 | ADR-0011、0012、0013、0014 |
| 2026-11-20 | QUIC 池映射选 A：每条数据连接 = 一条独立 QUIC 连接 + 一条双向流；B（单连接多流）记为 v2 候选，面向大量连接/频繁扩缩 | ADR-0016、0014 |
| 2026-11-20 | 服务端多身份密钥 + 每客户端 token；`client_id` 由 token 决定；`user` 命名空间为 `(client_id, user, name)`，与密钥解耦 | ADR-0019、0011、0014、0016 |
| 2026-11-20 | TCP/KCP 用临时 X25519 ECDH 提供前向保密；token 仅认证、不参与 KDF；固定身份私钥只签名/证书 | ADR-0011、0019 |
| 2026-11-21 | 握手帧 4 KiB/5 s；rekey 32 GiB；`token_id` 由 token 派生；`Register` ≤128 且全局状态；半关闭简化为单个 `FIN`；UDP 不占连接窗口；QUIC 用 SPKI pin + 有效期、跳过 SAN/hostname；同一 identity 可用三协议；不同 identity 同协议可共用端口（自动分组）；统一错误码与 flags 矩阵；移除 `allow_client` | ADR-0011/0012/0013/0014/0016/0019 |
| 2026-11-21 | 增加 `HandshakeError`（0x11）作为版本无关的握手失败诊断；ADR-0011/0012/0013 转「已接受」 | ADR-0011、0012、0013、wire-v1 |
| 2026-11-21 | P1 设计冻结：`attach_token` 并发配额；三层容量握手字段；出口 PP TCP v1/v2、UDP v2；`dst_addr` best-effort、不引入 `public_addr` | ADR-0011/0012/0013/0014/0015/0018、wire-v1 |
| 2026-11-24 | P2 实现同步：UDP 队列按方向区分、客户端目标→隧道方向用写队列背压；PP v2 CRC32c 不校验、同端口混合模式未实现 | ADR-0013/0015/0018、wire-v1 |
| 2026-11-26 | P2 收尾：每流收/发/丢弃分因计数与隧道级周期统计；每会话 8 MiB 分片重组预算 | ADR-0013/0018、wire-v1、p0-usage |
| 2026-11-26 | P3 设计冻结：quinn 0.11 + rustls 0.23、身份私钥自签证书 + SPKI pin、一连接一双向流、传输参数表、QUIC 池上限 16 | ADR-0016、0010、wire-v1 |
| 2026-11-27 | P3 实现：Tokio + QUIC 控制/数据连接、`listen_quic`、SNI 选证书、SPKI pin（公钥数组/`insecure`）、TCP/UDP 目标与出口 PP、QUIC 池上限 16、TLS 失败限速、QUIC E2E | ADR-0016、0010、0017、wire-v1、p0-usage |
| 2026-11-28 | P4 实现：`kcp 0.5.3` sans-IO + 自建 UDP mux、`listen_kcp`、单 socket 多 conv、预认证/容量、KCP/QUIC 端口冲突校验、KCP 池上限 16、KCP E2E | ADR-0020、0005、0010、0019、wire-v1、p0-usage |
| 2026-12-14 | P4 审计修复批次：KCP 会话关闭唤醒读取者、客户端写任务自持环拆除、KCP 独立握手配额 + 失败记账后移 + 错误帧单发（止血版）、新会话首包喂入、O(1) 每 IP 容量计数、有界 data_tx/snd_queue、迟到 Data/Datagram 容忍（未知流丢弃不杀连接）、KCP 无 CRC 文案更正 | ADR-0020、0010、wire-v1 |
| 2026-12-15 | 提出 ADR-0021（KCP 无状态 cookie 可达性预认证）与协议改动方案草案；同日评审通过转「已接受」并实施：mux 级 `cmd=90` cookie 包、HMAC-SHA256 密封（绑定地址/conv/时间/nonce）、TTL 30 s、密钥 5 min 轮换、`[server.kcp] cookie` 默认开启 | ADR-0021、protocol/kcp-cookie-proposal |
| 2026-12-15 | P5 第一步落地：Compio + TCP 控制连接握手/注册/心跳、固定 `N` 数据连接池、`Attach` 与 TCP 隧道双向转发（复用 `srcp-core` 握手/帧/流控原语；范围仅 TCP，UDP/PP/限速/`auto`/QUIC/KCP/优雅关闭留待后续） | ADR-0010、0017、0005、p0-usage |
| 2026-12-22 | P5 第一步补齐：握手/`Attach` 失败限速提取为运行时无关 `limiter` 并接入 Compio；未实现 PP、`auto`、多公钥等配置启动 fail-closed；Compio 服务端 Ctrl+C 优雅关闭与两端 `GoAway{scale_down}` 排空；客户端共享协商 `buffer_bytes` 准入与带抖动退避；UDP/PP/`auto`/QUIC/KCP 仍未实现 | ADR-0010、0017、0005、p0-usage |
| 2026-12-22 | P5 第一步验证补齐与评审修复：新增 Compio 重启重连/优雅关闭 E2E 与 Tokio↔Compio 跨后端互通 E2E 并接入 CI；修复 limiter IPv4-mapped 归一化、服务端 `GoAway{scale_down}` 排空阻塞帧循环、Compio 中继 RST/writer 失败与接收窗口泄漏、客户端 `Open` 前预注册、控制退避稳定性与控制 `GoAway` 重连；仍缺 UDP/PP/`auto`/多公钥/QUIC/KCP | ADR-0010、0017、0005、p0-usage |
| 2026-12-22 | 推送后 CI 首跑修复：Linux 上 Compio 以 `default-features = false` 且未启用 `io-uring`/`polling` 时 `compio-driver` 为 stub 驱动，任何 I/O 都 panic；workspace `compio` 启用 `io-uring` + `polling`（Linux 优先 io-uring、失败回退 polling；Windows 仍为 IOCP），`Cargo.lock` 新增 `io-uring 0.7.17` | Compio 依赖、构建说明、CI Linux、路线图 |
| 2026-12-22 | Compio TCP 能力缺口补齐：服务端入口 PROXY protocol v1/v2（`trusted_proxies`、独立 `proxy_protocol_port` 或占用主端口，源/目的写入 `Open`）、客户端出口 PP v1/v2（连目标后 `OpenAck` 前写出）、`data_connections = "auto"` 扩缩（会话级 PoolState、活跃流/待发送字节统计、缩容 `GoAway{scale_down}`）、TCP 多公钥按序回退（Tokio/Compio 一致，QUIC 其余公钥仍仅作 pin）；修复 `read_exact([u8; N])` Copy 副本与客户端 RST 活跃流计数漏减；新增 rotation E2E 与 PP/auto 场景；仍缺 UDP/QUIC/KCP | ADR-0010、0017、0005、p0-usage、tests/e2e_compio*.sh |
| 2026-12-22 | P5 完成（Compio + QUIC）：`srcp-transport` 直接依赖并锁定 `compio-quic 0.8.2`（`quinn-proto 0.11.19` 与 Tokio 的 `quinn 0.11.12` 同线、分属不同构建）；Compio 侧实现控制连接 + 固定 `N`/`auto` 数据连接池（上限 16）、自签证书 + SPKI pin/有效期、ALPN `srcp/1`、每条 QUIC 连接一条双向流、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、共享 `QuicConnector` 复用 TLS session resumption、TLS/ALPN/pin/首流失败计入同一 `Limiter`、`GoAway`/优雅关闭/退避；服务端门禁允许 TCP/QUIC 并拒绝 `listen_kcp`，客户端门禁拒绝 `transport="kcp"`；新增 `tests/e2e_compio_quic.sh`（单 identity、错误 pin、k1/k2 共享 SNI 端口、优雅关闭重连、`auto` 池扩缩、多公钥 pin）与 `tests/e2e_compio_quic_interop.sh`（Tokio↔Compio 双向互通），两个 QUIC E2E 均已接入 CI `compio` job；本地实跑通过，Linux/远端 CI 以首跑为准。两批评审修复：P1 `QuicShared::drop` 立即关闭会丢握手尾帧 → `FramedStream::shutdown` 先冲刷（Tokio `runtime.rs` 与 Compio `compio_runtime.rs` 发出 `HandshakeError` 后显式 shutdown）并补 `quic_post_mac_failure_delivers_handshake_error_frame`；P2 `QuicShared::drop` 仅在无 `close_reason` 时 `close(0)` 防连接被守卫拖到 60 s（两端各补 `dropping_accepted_stream_closes_connection_promptly`）；补 `any_configured_pin_is_accepted`；E2E 加固。验证：fmt、Tokio/Compio clippy、Tokio 167 项、Compio 69 项单测通过；`e2e_compio.sh`/`e2e_compio_interop.sh`/`e2e_compio_rotation.sh`/`e2e.sh`/两个 QUIC E2E 本地通过。已知风险/遗留：QUIC 传输层预认证失败经 `on_failure` 计入按 /24、/64 聚合的封禁桶（UDP 源可伪造，可能被离路径利用触发同网段 30 s 封禁；沿用 Tokio P3 行为未改）；QUIC 优雅关闭为端点立即 `close` + 5 s 窗口，`GoAway{normal}` best-effort、在途流不保证排空（控制面快速重连成立）；`compio-quic 0.8.2` 从未建连的 `Endpoint` 最后句柄 Drop 后不主动回收 UDP socket（长驻进程不受影响）；Compio accept 队列无界。仍缺 Compio UDP 目标转发、KCP（P6）、QUIC 版本/resumption 命中日志 | ADR-0016、0010、0005、0017、p0-usage、tests/e2e_compio_quic*.sh |

## 索引

| 编号 | 决策 | 状态 | 关联 |
|---|---|---|---|
| [0001](0001-naming.md) | 项目命名与定位：透源 / SourcePierce（`srcp`） | 已接受 | — |
| [0002](0002-workspace.md) | Cargo workspace 五 crate 组织 | 已接受 | 0017 |
| [0003](0003-layering.md) | 四层架构与运行时抽象层 | 已接受（形态见 0017：编译期具体类型） | 0017 |
| [0004](0004-dual-runtime.md) | 双运行时策略：Tokio 先行，Compio 接入 | 已接受（2026-11-20 编译期互斥） | 0005、0017 |
| [0005](0005-transports.md) | TCP / KCP / QUIC 三传输支持策略 | 已接受 | 0016、0018 |
| [0006](0006-proxy-protocol.md) | PROXY protocol 作为两处可选适配层 | 已接受（依赖选型与 UDP 范围见 0015、0018） | 0015、0018 |
| [0007](0007-real-ip.md) | 真实 IP 四步透传链路 | 已接受（补 `dst_addr`/`proto`；P1 修订 `dst_addr` 为 best-effort） | 0014、0015 |
| [0008](0008-crypto-compression.md) | 加密与压缩在应用帧层统一处理 | 已接受（加密边界见 0011/0016） | 0011、0016 |
| [0009](0009-framing.md) | 应用层帧协议与多路复用 | 已接受（线格式见 0012、流控见 0013） | 0012、0013 |
| [0010](0010-roadmap.md) | 实施路线 P0–P6 | 已接受（2026-11-20 调整阶段内容；2026-12-22 记录 P5 完成：Compio + TCP/QUIC，KCP 属 P6） | 全部 |
| [0011](0011-handshake-and-frame-crypto.md) | 会话握手、密钥派生与帧加密 | 已接受（token + 身份密钥 + X25519 FS、握手 4 KiB、rekey 32 GiB、HandshakeError） | 0008、0012、0016、0019 |
| [0012](0012-wire-format.md) | 帧线格式、长度上限与版本策略 | 已接受（握手 4 KiB、压缩上限、flags 矩阵、HandshakeError） | 0009、0011、0014、0018、0019 |
| [0013](0013-stream-lifecycle-flow-control.md) | 流生命周期、流控与背压 | 已接受（单 FIN、UDP 不占窗口、OpenAck 前 Data、统一错误码） | 0009、0012、0014、0018、0019 |
| [0014](0014-tunnel-registration.md) | 隧道注册、数据连接池与控制面 | 已接受（连接池 N/auto；0019 补充 user/token；P1 并发配额/三层容量） | 0007、0012、0013、0019 |
| [0015](0015-proxy-protocol-trust.md) | 入口 PROXY protocol 信任模型与出口注入 | 已接受（`trusted_proxies` 强制；P1 出口 PP/UDP v2） | 0006、0007、0018 |
| [0016](0016-quic-security.md) | QUIC 凭据、加密边界与流映射 | 已接受（QUIC 仅 TLS、池 A、pin+有效期；2026-11-26 定稿参数；2026-11-27 P3 实现记录；2026-12-22 追加 P5 Compio QUIC 实施记录与评审注记） | 0005、0011、0019 |
| [0017](0017-sans-io-core.md) | 编译期选择后端与具体化 `TunnelStream`（修正 0003） | 已接受（cfg 单态化，运行时不切换） | 0003、0004 |
| [0018](0018-udp-scope.md) | UDP 转发（v1 必选） | 已接受（P1 UDP v2 出口 PP） | 0005、0006、0012、0013、0015 |
| [0019](0019-identity-token-namespace.md) | 服务端身份密钥、客户端 token 与 `user` 命名空间 | 已接受（2026-11-21 补 token_id 派生/入口模式/移除 allow_client） | 0011、0014、0016 |
| [0020](0020-kcp-tokio-mux.md) | Tokio KCP：`kcp 0.5.3` sans-IO + 自建 UDP 复用 | 已接受 | 0005、0010、0011、0017、0019 |
| [0021](0021-kcp-stateless-cookie.md) | KCP 新会话以无状态 cookie 做可达性预认证 | 已接受（2026-12-15 实施） | 0005、0011、0016、0019、0020 |

评审报告见 [docs/architecture/review-2026-11-19.md](../architecture/review-2026-11-19.md)；基线文档的 Crate 结构 / Feature 组织 / 配置示例见 [基线附录](../architecture/baseline-appendix.md)；帧与握手的字节布局见 [Wire Protocol v1 草案](../protocol/wire-v1.md)。

## 模板

新建 ADR 时复制以下骨架，编号顺延、不复用：

```markdown
# ADR-00XX：标题（动词开头的决策句）

- 状态：提议
- 日期：YYYY-MM-DD
- 关联：ADR-00YY

## 背景
为什么现在必须决定；不决定的代价。

## 决策
一条决策一句话，可执行、可验证。避免罗列所有备选。

## 理由
为什么是它，而不是别的。

## 后果
正面与负面后果；需要同步修改的 ADR、配置、代码边界。

## 备选方案
被否决的方案与否决理由（只写真正评估过的）。
```
