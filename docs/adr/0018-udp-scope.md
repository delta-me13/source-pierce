# ADR-0018：UDP 转发（v1 必选）

- 状态：已接受（2026-11-20 决策：`udp://` 目标为基本功能；2026-11-21 补充 UDP v2 出口 PP 与 `dst_addr` 默认语义；2026-11-24 按 P2 实现同步队列方向；2026-11-26 补每流计数与分片重组预算）
- 日期：2026-11-19（2026-11-20 由“v1 不支持”改为“v1 必选”）
- 关联：ADR-0005、ADR-0006、ADR-0012、ADR-0013、ADR-0014

## 背景

原决策把 UDP 转发排除在 v1 之外，理由是映射生命周期、NAT 超时、PP v2 Dgram 等成本高。但 UDP 目标（DNS、syslog、游戏、VoIP、QUIC 后端）是内网穿透的基本能力，缺失会让工具在大量场景不可用。因此 v1 必须支持 `udp://` 目标。

注意区分两个层次：

- **UDP 作为隧道传输**：KCP/QUIC，是客户端到服务端那段链路；
- **UDP 作为被代理目标**：本地服务说 UDP，是隧道里运的业务。

本文只讨论后者。

## 决策

1. **配置**：`target = "udp://host:port"`；服务端隧道声明 `proto = "udp"` 与 `remote_port`，服务端为该隧道绑定一个公网 UDP socket。TCP 与 UDP 隧道各自独立端口。
2. **映射粒度**：服务端按 `(client_id, user, tunnel, visitor_addr)` 建立映射，一个访客源地址:端口对应一条隧道流；映射值持有流任务、回包地址、原始目的地址、最后活跃时间与**每流计数**（收/发数据报数与字节数、按原因分类的丢弃数），`(data_conn, stream_id)` 由流任务持有。计数随流关闭输出（有丢弃时），隧道级另有 60 s 周期统计。
3. **建流**：收到新访客数据报时，服务端分配流并发送 `Open{proto=udp, user, tunnel, src_addr, dst_addr}`；客户端据此创建**连接到 target 的 UDP socket**（`connect` 后 `send/recv`），保证响应能按流回传。`dst_addr` 取隧道 UDP socket 的 `local_addr()`；通配绑定时 IP 为 `0.0.0.0`/`::`，端口为 `remote_port`。它是 best-effort，不是本地 `target`，也没有 `public_addr` 配置项（ADR-0015）。
4. **数据帧**：一个 UDP 数据报用一个或多个 `Datagram` 帧承载，`flags` 的 `FIRST/LAST` 标记分片边界；同一数据报的分片不得与其他数据报交错。单报上限 65507 字节，超过 `udp_max_datagram` 直接丢弃。接收方遇到新的 `FIRST` 时，若上一个数据报未收齐，丢弃残片；丢弃原因当前不对外暴露。
5. **可靠性语义**：隧道本身可靠有序，因此**未触发第 6 条丢弃时**，UDP 数据报按序送达；触发丢弃时表现为丢包，但顺序不会反转。代价是重传带来的时延与队头阻塞。实时性要求高的场景应选择 KCP/QUIC 作为隧道传输，而不是期望应用层模拟 UDP 的乱序/丢包。
6. **背压与丢弃按方向区分**：
   - **服务端访客→隧道**：每条流独立队列，`udp_queue_depth`（默认 256 个数据报）与 `udp_queue_bytes`（默认 1 MiB）双上限，并额外占用该客户端的 `buffer_bytes` 本地准入；队列满时丢弃整个数据报（含其未发送分片），不阻塞监听循环。
   - **服务端隧道→访客**：流事件通道深度为 `udp_queue_depth`，并受 `buffer_bytes` 准入；**没有每流字节上限**，通道满时丢弃该数据报。
   - **客户端目标→隧道**：不设应用层队列；`udp_relay` 直接等待数据连接写队列（容量 256 帧）。写队列满时反压 UDP 读取，内核缓冲溢出表现为丢包。
   - **客户端隧道→目标**：流事件通道固定 64 个事件，并受 `buffer_bytes` 准入；**没有每流字节上限**，通道满时丢弃该数据报。
   - **分片重组预算**：每会话（服务端按 `client_id`，客户端按进程）所有 UDP 流的未完成分片共享 `MAX_REASSEMBLY_BYTES = 8 MiB`；残片写入前记账，预算不足时丢弃该数据报残片，并在数据连接关闭时输出丢弃数。正常流量里分片紧邻到达、残片存活极短，8 MiB 只用于兜住“大量流各留一个首片”的放大。
   - UDP 帧**不消耗** ADR-0013 的连接窗口信用；不做应用层重传。内存受上述每流队列、重组预算、`buffer_bytes` 准入与单报 65507 B 约束。
7. **生命周期**：流在 `udp_idle_timeout`（默认 60 s）内无双向数据报则关闭，发送 `Close{idle_timeout}` 并删除映射；客户端 UDP socket 收到 ICMP 不可达等错误时，发送 `Close{target_unreachable}`。
8. **流类型约束**：UDP 流上只允许 `Datagram` 帧，收到 `Data` 即协议错误；TCP 流上收到 `Datagram` 同样协议错误。`OpenAck` 对 UDP 表示本地 socket 已建立，不表示“已连接”。
9. **PROXY protocol**：
   - **出口（P1）**：UDP 隧道可用 `proxy_protocol = "v2"`，默认 `off`；`v1` 与 UDP 组合在配置加载时**告警并失败**，不做运行时降级。每个数据报都必须带 v2 header，且 header + payload 在同一个 datagram 内；`Protocol::Datagram`，IPv4 header 28 B、IPv6 52 B。业务 payload 上限为 `min(udp_max_datagram, 65507 - header_len)`，超限丢弃整个数据报。本地 UDP 服务必须按“每个 datagram 先解析 PP”工作。
   - **入口（P2）**：只支持 v2，且必须配置 `trusted_proxies`；按每个 datagram 独立解析，失败丢弃该数据报（UDP 无连接可断），不回退为裸数据。KCP/QUIC 入口不做 PP。
   - 默认关闭；真实 IP 取 UDP 源地址。若前面有 NAT/LB 且不支持 PP，真实 IP 无法还原，需在文档中说明。
   - 具体配置与地址族规则见 ADR-0015。
10. **容量与防护**：每隧道最大并发流 `udp_max_flows`（默认 4096），超出丢弃新访客数据报；**服务端访客→隧道方向**的每流包速率上限可配（`udp_rate_limit_pps`），反向与客户端方向不限速。`udp_max_datagram` 表示**业务 payload** 上限（默认 65507）；开启 v2 出口 PP 时实际业务上限还要减去 header 长度，二者取小。
11. **配置项**：服务端 `udp_idle_timeout`、`udp_max_flows`、`udp_max_datagram`、`udp_queue_depth`、`udp_queue_bytes`、`udp_rate_limit_pps`；客户端仅有 `udp_idle_timeout` 与 `udp_max_datagram`。客户端不暴露队列参数，目标→隧道方向由数据连接写队列背压。

> 2026-11-21 P1 修订（取代本文早前的“UDP 出口不注入 PP”）：UDP 出口允许 `proxy_protocol = "v2"`，每数据报注入 `Protocol::Datagram` header；`v1` + UDP 直接配置失败。UDP 入口 v2 放到 P2，仍强制 `trusted_proxies`。`dst_addr` 改为 socket `local_addr()` 的 best-effort 值，不引入 `public_addr`。
>
> 2026-11-24 P2 实现补充：入口 PP 的映射键使用 PP 解析出的真实 `src_addr`，但回包发往 UDP socket 的对端（反代/LB），否则响应会绕过反代。服务端**访客→隧道方向**的每流队列按“数据报数 + 字节数”双上限，并额外占用该客户端的 `buffer_bytes` 本地准入；额度不足时丢弃整个数据报，不阻塞数据连接。TCP 入口 PP 使用独立端口时，`Open.dst_addr` 优先取 PP header 的 destination；否则取 accepted socket 的 `local_addr()`。
>
> 2026-11-24 实现同步（与上文规范条文的差异）：服务端反向（隧道→访客）与客户端隧道→目标方向只有固定深度的流事件通道 + `buffer_bytes` 准入，没有每流字节上限；客户端目标→隧道方向没有应用层队列，直接由数据连接写队列反压。分片重组曾只限制单流单报 65507 B，现已补每会话 8 MiB 预算；每流字节/包/丢弃分因计数已实现，但只输出为 stderr 文本，没有指标面。
>
> 2026-11-20 补充（ADR-0019）：UDP 映射键增加 `client_id` 与 `user`，`Open` 携带 `user`；`user` 与 `client_id`、`name` 一起构成隧道命名空间。

## 理由

- 按访客源地址建流是 frp/gost 验证过的做法：客户端为每条流建一个 connected UDP socket，响应天然回到正确的流，不需要在业务数据里塞标识。
- 一个数据报分片成多个 `Datagram` 帧，既遵守 16 KiB 的帧上限，又能承载 64 KiB 的 UDP 负载；隧道有序，分片无需额外序号。
- UDP 帧可丢弃是它与 TCP 流的核心差异：如果用流控把 UDP 也做成“必须送达”，一条视频流会把整条连接拖死。
- 明确“隧道内可靠有序”与“原生 UDP 不可靠”的差异，避免使用者把它当成低延迟游戏加速器。

## 后果

- 服务端需要 UDP socket 表、映射表与定时器；客户端需要为每条流维护 socket 与接收任务。
- DNS 客户端如果每次查询换源端口，会产生大量短命流；用 `udp_max_flows` 与 60 s 超时兜底。当前没有内建指标，流创建速率只能从外部日志/系统调用侧观察。
- 分片与重组增加 codec 状态；必须测试“超大报”“分片丢失（连接断开）”“分片交错（应拒绝）”。
- 每流计数已实现并在有丢弃时输出，但仍是文本日志、没有指标面；跨进程聚合、告警与历史趋势都依赖外部采集，指标/管理面留待后续版本。
- 分片重组有每会话 8 MiB 预算，超出时表现为丢包；该预算与单报 65507 B 上限共同约束内存，`udp_max_flows`（默认 4096）仍限制流数量。
- 客户端目标→隧道方向没有应用层丢包队列，突发流量会反压 UDP 读取并最终表现为内核丢包；这与服务端访客方向的“整报丢弃”语义不同。
- 出口 PP v2 已可用，但要求本地 UDP 服务按每个 datagram 解析；不支持 PP 的服务必须保持 `off`。header 会占用 28/52 字节，超大 UDP 报在 PP 模式下更容易被丢弃。
- `dst_addr` 在通配绑定下是 `0.0.0.0`/`::`，在 NAT 后是内网地址；依赖精确目的 IP 的 UDP 服务需要具体 `bind`，或使用 P2 已提供的入口 PP。审计不依赖 `dst_addr`。
- 隧道传输的可靠性会把 UDP 的丢包变成时延；高实时场景需要 KCP/QUIC 传输，且应调小 `max_frame` 以降低单帧重传代价。
- 客户端使用 `connect` 的 UDP socket，只接受来自 target 地址的响应；若本地服务从不同源端口回复，会被内核丢弃。v1 不支持这种形态，需要时改为非 connected socket 并按源地址校验（留 v2）。

## 备选方案

- **每隧道单流 + 数据报内嵌 5-tuple**：服务端实现简单，但客户端无法把响应分发给正确的访客（多个访客共用一个本地 socket），除非再实现一套应用层 demux；否决。
- **TCP 模拟 UDP（长度前缀）**：能跑 DNS，但破坏无连接语义、无法处理乱序容忍与 ICMP；且与“支持任意 UDP 服务”的目标不符；否决。
- **维持 v1 不支持（原 ADR-0018）**：与 2026-11-20 的产品决策冲突；已废弃。
