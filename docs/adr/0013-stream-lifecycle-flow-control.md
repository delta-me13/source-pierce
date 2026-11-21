# ADR-0013：流生命周期、流控与背压

- 状态：已接受（2026-11-21：单 FIN、UDP 不占连接窗口、OpenAck 前允许 Data、统一错误码；32 MiB 本地准入与 stream_id 不回绕沿用 2026-11-20 决策）
- 日期：2026-11-19（2026-11-21 修订）
- 关联：ADR-0009、ADR-0012、ADR-0014、ADR-0018、ADR-0019

## 背景

ADR-009 只有 `Open/Data/Close` 三个帧，缺三样东西：

- **流控**：一条连接复用到多条流时，读得快的那条会挤占其余流的缓冲，整体退化为无界内存增长。
- **半关闭**：`Close` 无法表达“我不再发但还能收”，TCP 代理会提前掐断响应。
- **错误语义**：目标不可达、超时、鉴权失败都只能一刀切断开整条连接，一条坏流拖垮全部隧道。

2026-11-20 又增加了两个变量：数据面可以是**多条连接**（ADR-0014），流可以是 **UDP 类型**（ADR-0018）。这两种情况对“背压”的要求相反——TCP 流必须不丢数据，UDP 流必须可丢弃而不能拖住连接。

## 决策

1. **状态机**：`Opening → Open → HalfClosedLocal/Remote → Closed`；`HalfClosedLocal` 表示本端已发 `FIN`，`HalfClosedRemote` 表示收到对端 `FIN`，双方 FIN 都到齐进入 `Closed`。非法迁移即协议错误（例如对已关闭流发 `Data`）。
2. **Open/OpenAck**：服务端为每个访客连接/映射在选定的数据连接上分配 `stream_id`（v1 仅服务端发起），发 `Open{user, tunnel, proto, src_addr, dst_addr}`；`proto=0` 为 TCP、`1` 为 UDP。客户端建立本地 TCP 连接或 UDP socket 后回 `OpenAck{ok|error_code}`。`Open` 之后、`OpenAck` 之前，服务端可以发送最多 64 KiB `Data`；客户端必须按 `Open` 先建流状态并缓冲。`OpenAck` 失败回 `Close{RST, error_code}`，之后到达的 `Data` 丢弃；`OpenAck` 超时 10 s 由服务端回 `Close{RST, target_timeout}`，迟到的 `OpenAck` 忽略。
3. **标识与半关闭**：`stream_id` 在**每条数据连接内**分配，`(conn_id, stream_id)` 全局唯一；单调递增、**永不复用**，bit31 必须为 0；达到 2^31-1 后关闭该数据连接、由池补建，**不回绕**。`Close{flags, error_code}` 的 `flags` 只有两种：`FIN`（发送方不再发送 `Data`，仍可接收）与 `RST`（立即释放，丢弃双向缓冲）。`FIN` 是单向的：双方各自发出 `FIN` 后才释放 `stream_id`；收到 `RST` 立即释放。不再使用 `FIN_R/FIN_W` 两个方向位，避免“从谁视角”的歧义。
4. **错误码（与 wire 统一枚举一致）**：`0 ok`、`8 unauthorized`、`10 target_unreachable`、`11 target_timeout`、`12 too_many_streams`、`14 protocol_error`、`15 internal`、`16 canceled`、`17 idle_timeout`、`18 message_too_large`。`OpenAck`、`Close` 只使用这些值；`AuthAck`/`RegisterAck` 使用同一枚举的子集（见 wire-v1）。
5. **TCP 流的信用式流控**：每流初始窗口 256 KiB，`WindowUpdate{delta}` 增量补充，`stream_id=0` 表示连接级、非 0 表示流级；连接级初始窗口 8 MiB；**每客户端总缓冲 32 MiB 是服务端本地准入上限，不是线上窗口**（ADR-0014）——服务端跨所有数据连接统计排队字节，超限时暂停读取访客 TCP、丢弃 UDP，不新增帧。窗口上限：流 4 MiB、连接 64 MiB；`WindowUpdate` 使窗口超过上限即协议错误。接收方缓冲达到窗口即**停止从该连接读取**，形成真背压。
6. **UDP 流不适用阻塞式背压**：每流队列默认 256 个数据报 / 1 MiB，按**数据报**而不是按帧计数；队列满时**丢弃整个数据报（含未发送分片）并计数**，绝不因为一条 UDP 流停止读取整条连接（那会连带卡住同连接上的 TCP 流）。**UDP 帧不消耗 ADR-0013 的连接窗口信用**，否则丢弃后信用无法归还，会把连接窗口耗死并连带 TCP 流；UDP 内存只受“每流队列上限”和“每客户端总缓冲上限”约束。UDP 帧不做应用层重传。
7. **并发上限**：每数据连接默认 256 条流（可配 1–4096），超过直接回 `OpenAck{too_many_streams}`，不影响已有流。
8. **空闲与保活**：TCP 流 300 s 无双向数据即关闭；UDP 流 `udp_idle_timeout`（默认 60 s）无数据报即关闭；连接级 `Ping` 间隔 TCP 30 s、UDP（KCP/QUIC）15 s，连续 3 次无 `Pong` 判定断链。
9. **连接断开**：某条数据连接断开只 RST 其上的流，其他数据连接不受影响；控制连接断开则关闭全部数据连接并重新注册（v1 不恢复流）。
10. **帧类型约束**：TCP 流只允许 `Data`；UDP 流只允许 `Datagram`。错配即协议错误，避免同一流上出现两种语义。
11. **UDP 的 `OpenAck`**：只表示本地 socket 已建立（`connect` 成功），不表示对端可达；ICMP 错误通过后续 `Close{target_unreachable}` 表达。

## 理由

- 信用窗口而不是固定速率：文件传输与交互式会话可以共存，不需要按业务调参。
- 窗口设在应用层而不是依赖 TCP/KCP/QUIC 的窗口：三种传输的缓冲语义不同，只有应用层窗口能给出统一的内存上限与公平性。
- 永不复用 `stream_id`：避免旧 `Data` 迟到被误投递到新流上；`(conn_id, stream_id)` 避免池化后跨连接冲突。
- 半关闭是 TCP 代理的正确性要求，PostgreSQL/MySQL 这类“请求-响应后服务端先关”的协议尤其明显。
- UDP 与 TCP 共用“流”抽象能复用生命周期与路由，但必须允许 UDP 丢包：把 UDP 也做成可靠队列，等于用一条视频流拖死整条隧道。

## 后果

- 每条 TCP 流需要窗口计数与缓冲队列；每连接内存上限 = 8 MiB，客户端级由 32 MiB 总配额兜底。
- 双层窗口（应用层 + 传输层）需避免互相锁死：应用层窗口必须 ≥ 传输层可接纳量，否则会出现“对端等窗口更新、我方等传输层可写”的死锁。
- UDP 流需要独立的队列与丢弃计数，指标要区分“因队列满丢弃”“因超长丢弃”；UDP 不参与连接窗口。
- 池化后 `stream_id` 不再是全局唯一，日志、指标、排障必须带 `conn_id`。
- KCP/QUIC 自带重传，`WindowUpdate` 丢失由传输层保证可靠，无需应用层重发。
- 缩容/断链时的在途流处理必须明确：先 `GoAway` 排空，再 RST 残留（ADR-0014）。

## 备选方案

- **固定每流配额、不分窗口**：实现简单，但慢流会长期占用配额，快流被限速；否决。
- **依赖传输层流控**：TCP 只有连接级窗口，无法区分流；KCP 同理；QUIC 有原生流控但统一 codec 后被绕开；否决。
- **不分半关闭，`Close` 即全关**：会把 HTTP/1.1 的 `Connection: close` 与数据库连接池的收尾截断；否决。
- **UDP 也走阻塞式背压**：实现统一，但一条 UDP 流可以卡住整条数据连接；否决。
- **UDP 队列无上限**：内存不可控，且丢包只会推迟到 OOM；否决。
