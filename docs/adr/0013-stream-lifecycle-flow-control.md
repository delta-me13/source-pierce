# ADR-0013：流生命周期、流控与背压

- 状态：已接受（2026-11-21：单 FIN、UDP 不占连接窗口、OpenAck 前允许 Data、统一错误码；2026-11-21 补充 P1 三层容量与连接级窗口；2026-11-23 P1 TCP 执行部分落地；2026-11-24 按 P2 实现同步 UDP 队列方向）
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
5. **TCP 流的信用式流控（三层）**：
   - **流窗口**：每流初始 `stream_window`（默认 256 KiB，范围 64 KiB–4 MiB，上限 4 MiB），`WindowUpdate{stream_id≠0, delta}` 增量补充。
   - **连接窗口**：每数据连接初始 `connection_window`（默认 8 MiB，范围 256 KiB–64 MiB，上限 64 MiB），`WindowUpdate{stream_id=0, delta}` 增量补充。`Data` 同时消耗所在流的窗口和所属连接的窗口；`Datagram` 两者都不消耗。
   - **本地准入**：每客户端 `buffer_bytes`（默认 32 MiB，范围 1 MiB–1 GiB）是**本地准入上限，不是线上窗口**。服务端跨所有数据连接统计排队字节；客户端同样按自己的 `buffer_bytes` 统计本地待写字节。达到上限时 TCP 停止读取对应源，UDP 丢弃，不新增控制帧。
   - 三个字段在 `Hello/HelloAck` 中协商，生效值 = `min(客户端, 服务端)`；同时要求 `max_frame ≤ stream_window ≤ connection_window ≤ buffer_bytes`（均为生效值），否则握手失败。每个方向独立使用自己作为接收方的流窗口与连接窗口；`buffer_bytes` 两端各自在本地执行，但取值相同。
   - 接收方在字节写出/释放后分别回 `WindowUpdate`：流级和连接级各一次；窗口为 0 时停止读取对应源。窗口超过上限（流 4 MiB、连接 64 MiB）即协议错误。
   - 初始 `connection_window` 不得超过 `buffer_bytes`；运行中连接窗口可增长到 64 MiB，但本地排队字节始终以 `buffer_bytes` 为硬上限，所以窗口大于准入上限时表现为 TCP 背压，而不是内存放大。
6. **UDP 流不适用阻塞式背压**：服务端**访客→隧道方向**每条流按数据报数（`udp_queue_depth`，默认 256）与字节数（`udp_queue_bytes`，默认 1 MiB）双上限排队，并占用该客户端的 `buffer_bytes` 本地准入；服务端反向与客户端隧道→目标方向只有固定深度的流事件通道 + `buffer_bytes` 准入，没有每流字节上限；客户端目标→隧道方向不设应用层队列，由数据连接写队列反压。有队列/通道的方向在满时丢弃整个数据报（含未发送分片），**绝不因单条 UDP 流停止读取整条隧道连接**（那会连带卡住同连接上的 TCP 流）。**UDP 帧不消耗连接窗口信用**，否则丢弃后信用无法归还，会把连接窗口耗死并连带 TCP 流。UDP 帧不做应用层重传；分片重组没有跨流总量上限，详见 ADR-0018。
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

- 每条 TCP 流需要流窗口、连接窗口与缓冲队列；每连接初始窗口由 `connection_window` 决定，客户端级由 `buffer_bytes` 总配额兜底。默认值仍是 8 MiB / 32 MiB，但不再写死。
- 三层窗口（流、连接、本地准入）必须同时推进：只回填流窗口而忘记连接窗口会让连接窗口先耗尽，表现为“单流还能收、整条连接却停了”；实现与测试必须把两者绑定。
- 双层窗口（应用层 + 传输层）需避免互相锁死：应用层窗口必须 ≥ 传输层可接纳量，否则会出现“对端等窗口更新、我方等传输层可写”的死锁。
- 连接窗口的 `stream_id=0` 分支必须真正生效；P0 把它当普通流查找并丢弃，P1 修复后要补“连接窗口耗尽 / 回填 / 超上限”测试。
- UDP 流需要独立的队列与丢弃计数；已按“队列满/限速/准入不足/超长/PP 非法/无会话/流数超限”分类，服务端输出隧道级周期统计与有丢弃的每流统计。分片重组另有每会话 8 MiB 预算。UDP 不参与连接窗口。
- 池化后 `stream_id` 不再是全局唯一，日志、指标、排障必须带 `conn_id`。
- KCP/QUIC 自带重传，`WindowUpdate` 丢失由传输层保证可靠，无需应用层重发。
- 缩容/断链时的在途流处理必须明确：先 `GoAway` 排空，再 RST 残留（ADR-0014）。

## 备选方案

- **固定每流配额、不分窗口**：实现简单，但慢流会长期占用配额，快流被限速；否决。
- **依赖传输层流控**：TCP 只有连接级窗口，无法区分流；KCP 同理；QUIC 有原生流控但统一 codec 后被绕开；否决。
- **不分半关闭，`Close` 即全关**：会把 HTTP/1.1 的 `Connection: close` 与数据库连接池的收尾截断；否决。
- **UDP 也走阻塞式背压**：实现统一，但一条 UDP 流可以卡住整条数据连接；否决。
- **UDP 队列无上限**：内存不可控，且丢包只会推迟到 OOM；否决。
