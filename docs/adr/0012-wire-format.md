# ADR-0012：帧线格式、长度上限与版本策略

- 状态：已接受（2026-11-21：握手帧 4 KiB/5 s、压缩上限、flags 矩阵、`Open` 增加 `user`、`HandshakeError` 0x11；2026-11-21 补充 P1 容量字段与 `dst_addr` 语义）
- 日期：2026-11-19（2026-11-21 修订）
- 关联：ADR-0009、ADR-0011、ADR-0013、ADR-0014、ADR-0018、ADR-0019

## 背景

ADR-009 给的是 Rust 结构体，不是线上字节布局：没有字节序、没有长度上限、没有 `payload_len` 的合法性约束、每帧还带 1 字节版本。不同实现（Tokio/Compio、未来其他语言）只要有一处理解不同就会静默错帧，且无上限的长度字段可被用来触发超大内存分配。

## 决策

1. **固定 10 字节帧头，大端序**：

   | 偏移 | 字段 | 类型 | 说明 |
   |---|---|---|---|
   | 0 | `type` | u8 | 见第 3 条 |
   | 1 | `flags` | u8 | bit0=压缩，bit1=应用层 AEAD（握手帧与 QUIC 业务帧为 0，TCP/KCP 业务帧为 1），bit3=数据报首片，bit4=数据报末片，bit2/5..7 保留为 0 |
   | 2 | `stream_id` | u32be | 0 = 会话级 / 连接级（后者仅用于 `WindowUpdate`）；1..=2^31-1 = 数据流；bit31 必须为 0；每条数据连接内单调递增、永不复用 |
   | 6 | `payload_len` | u32be | 头之后的字节数；握手帧与 QUIC 帧为明文长度，TCP/KCP 加密帧 = 12 B nonce + 密文 + 16 B tag |

2. **不携带每帧版本号**。版本在握手协商（ADR-0011）；不兼容变更走主版本，并用不同 ALPN / 监听端口隔离。
3. **帧类型**：`0x01 Hello`、`0x02 HelloAck`、`0x03 Auth`、`0x04 AuthAck`、`0x05 Open`、`0x06 OpenAck`、`0x07 Data`、`0x08 WindowUpdate`、`0x09 Close`、`0x0A Ping`、`0x0B Pong`、`0x0C GoAway`、`0x0D Register`、`0x0E RegisterAck`、`0x0F Datagram`、`0x10 Attach`、`0x11 HandshakeError`。
4. **长度上限**：四个握手帧（`Hello/HelloAck/Auth/AuthAck`）payload 统一 ≤4 KiB、握手超时 5 s；超限或超时直接关闭，不分配更大缓冲。`AuthAck` 之后才协商 `max_frame`（默认 16 KiB、允许 1 KiB–64 KiB），业务帧按 `flags.bit1` 校验：QUIC 帧 `payload_len ≤ max_frame`；TCP/KCP 加密帧 `payload_len ≤ max_frame + 28`（12 B nonce + 16 B tag）；超限即协议错误并断开，不分配。
5. **帧边界与 AEAD（仅 TCP/KCP）**：TCP/KCP 加密帧线上为 `header || nonce(12B) || ciphertext || tag`，`header` 作为 AAD（ADR-0011），nonce 由 AEAD 隐式认证。**QUIC 帧不套应用层 AEAD**：`header || payload` 直接进入 QUIC 流，由 QUIC 包保护（密钥来自 TLS 1.3 握手）提供机密性与完整性（ADR-0016）。压缩只作用于明文 payload，`flags.bit0` 标明；先压缩后加密（仅 TCP/KCP）。**握手帧禁止压缩**（`bit0` 必须为 0）；业务帧解压后长度必须 ≤`max_frame`，zstd window ≤`max_frame`；未协商 zstd 时出现 `bit0` 即协议错误。
6. **未知字段处理**：保留 flag 位非 0、`flags.bit1` 与传输不匹配、未知 `type`、`stream_id` 越界，一律视为协议错误；握手阶段回 `HandshakeError{status=malformed}`，`AuthAck` 之后回 `GoAway{protocol_error}`，随后断开。不做“忽略未知帧”的宽松解析，避免协议分叉。匹配规则：握手帧 0；TCP/KCP 业务帧 1；QUIC 业务帧 0。`flags.bit3/4` 只允许出现在 `Datagram` 上，其他帧置位即协议错误；`Datagram` 单帧两位置位表示未分片。能力协商见 ADR-0011：只有 `negotiated` 中的能力可用；`caps/required_caps` 不放宽本条的未知类型规则，v1 帧类型集合冻结。
7. **帧的归属**：
   - **会话级帧**（`Hello`/`HelloAck`/`Auth`/`AuthAck`/`HandshakeError`/`Ping`/`Pong`/`GoAway`/`Register`/`RegisterAck`/`Attach`）必须 `stream_id=0`；
   - **流级帧**（`Open`/`OpenAck`/`Data`/`Datagram`/`Close`）必须 `stream_id≠0` 且属于已 Open 的流；
   - **`WindowUpdate`** 是唯一例外：`stream_id=0` 表示连接级窗口，`stream_id≠0` 表示流级窗口；
   - `stream_id` 的 bit31 必须为 0；达到 2^31-1 后关闭该数据连接，由池补建，**禁止回绕或复用**。
8. **Open 载荷**：紧凑二进制 + 长度前缀（`u8`/`u16` 长度 + UTF-8 字节；地址用 family 字节 + 4/16 字节 + u16 端口），不使用 JSON/TOML。字段为 `user`、`tunnel`、`proto`（0=tcp，1=udp）、`src_addr`、`dst_addr`。**载荷不含 `target`**：目标地址属于客户端本地配置（ADR-0014）。`user` 与 `client_id` 一起构成隧道命名空间 `(client_id, user, name)`（ADR-0019）。`dst_addr` 是 **best-effort 的公网入口地址**，不是本地 `target`：TCP 取 accepted `local_addr()`（取不到时用监听地址），UDP 取 socket `local_addr()`；通配绑定时 IP 可以是 `0.0.0.0`/`::`，端口仍应等于 `remote_port`。出口 PP 原样使用该值；审计不依赖它（ADR-0015）。
9. **Datagram 分片**：一个 UDP 数据报用 1..n 个 `Datagram` 帧承载，`flags.bit3/bit4` 标记首/末片；单帧载荷仍受 `max_frame` 限制，单报总长 ≤65507 字节。同一数据报的分片不得与其他数据报交错；接收方按 `stream_id` 重组。`Datagram` 只允许出现在 `proto=udp` 的流上。
10. **Attach 载荷**：`session_id`(8 B) + `attach_token`(16 B)，在数据连接完成握手后、任何 `Open` 之前发送；服务端校验后把该连接绑定到会话（ADR-0014）。`attach_token` 是**并发配额**而不是总次数配额：有效期与控制连接一致，不设独立 TTL；每条成功 `Attach` 占用一个槽，数据连接关闭释放，活跃槽数不得超过 `RegisterAck.max_data_connections`。没有 `Attach` 的连接收到 `Open` 即协议错误；控制连接收到 `Attach`/`Open`/`Data`/`Datagram` 同样协议错误；数据连接收到 `Register` 也是协议错误。控制连接的第一帧只能是 `Register`，数据连接的第一帧只能是 `Attach`。
11. 协议细节（各帧载荷逐字段定义、错误码、状态机）落到独立文档 `docs/protocol/wire-v1.md`，ADR 只冻结**帧头与约束**，避免 ADR 变成规范草稿。`HandshakeError` 的载荷布局属于版本无关的握手诊断，必须在 v1 冻结；其 `status` 使用统一枚举。

## 理由

- 10 字节固定头在多路复用下开销可忽略，解析无需分支；大端与网络字节序一致，抓包直观。TCP/KCP 显式 12 B nonce 换来“epoch 切换不需要额外同步协议”的简单性，16 KiB 帧下开销可忽略；QUIC 不套 AEAD，连 nonce/tag 都省掉。
- 16 KiB 是在 TCP 吞吐与 KCP/QUIC 的 1200 字节 MTU 分片成本之间的折中：更大帧会让弱网下的重传代价变高，更小帧会让 TCP/KCP 每帧 AEAD 固定开销占比过高。
- 分片而不是把 `max_frame` 提到 64 KiB：UDP 大报是少数，KCP/QUIC 上的大帧重传代价却是常态；用小帧 + 首末标记更稳。
- 先认证长度再分配，是把“长度字段”从攻击面变成普通字段的必要条件。
- 拒绝宽松解析：协议两端都由项目控制，没有互操作包袱，严格比兼容更有价值；跨版本扩展靠握手 `caps`（ADR-0011）而不是“猜”。

## 后果

- 所有实现必须共用 `srcp-core` 的 codec；其他语言实现需按 `wire-v1.md` 对齐。
- `max_frame` 协商使未来调大上限无需改版本，但两端必须取较小值。
- UDP 分片重组需要每流一个小状态机（当前数据报、已收长度、首片标志）；必须测试交错分片、缺失末片、超长报。
- 帧头不加密、可被观察（类型、流号、长度），这属于可接受的元数据泄露；如需隐藏流量特征，属于 v2 的传输伪装议题。
- `flags.bit1` 不是“可关的开关”，而是传输策略的断言：TCP/KCP 业务帧恒为 1，QUIC 业务帧恒为 0；接收方按传输校验，错配即协议错误，避免实现分叉。
- QUIC 帧少了 12 B nonce + 16 B tag 的每帧开销，但也失去了应用层独立的帧头认证；完整性完全依赖 TLS，TLS 终止点变化时必须重新评估（ADR-0016）。
- P1 在 `Hello/HelloAck` 末尾增加三个 `u32` 容量字段（ADR-0011），因此与 P0 线上不兼容；v1 尚未发布，本次不保留 P0 兼容，部署时两端需同时升级。

## 备选方案

- **每帧带 version（ADR-009 原样）**：每帧多 1 字节、且无法阻止同连接内版本混用；否决。
- **变长 varint 头**：省几个字节，但解析复杂、易出歧义，且隧道场景头开销本就不是瓶颈；否决。
- **把长度写进 AEAD 明文而非 AAD**：需要先解密才能知道长度，无法在解密前限制分配；否决。
- **一个 Datagram 帧承载整个 UDP 报、把 `max_frame` 提到 64 KiB**：会让 KCP/QUIC 的重传粒度变成 64 KiB；否决。
