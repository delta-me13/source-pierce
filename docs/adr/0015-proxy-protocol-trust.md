# ADR-0015：PROXY protocol 信任模型与出口注入

- 状态：已接受（2026-11-20 确认：入口 PP 必须配置 `trusted_proxies`；2026-11-21 补充 P1 出口 PP、UDP v2 与 `dst_addr` 默认语义；2026-11-24 按 P2 实现同步解析校验与审计日志边界）
- 日期：2026-11-19（2026-11-20 确认，2026-11-21 修订）
- 关联：ADR-0006、ADR-0007、ADR-0012、ADR-0013、ADR-0018

## 背景

ADR-0006 把入口 PP 解析写成“反代场景开启”，但没有定义**谁有权声明真实 IP**。PROXY header 是明文、可伪造的：若监听端口对公网开放且无源地址校验，任何访客都能声称自己是 `1.2.3.4`，真实 IP 链路（项目核心价值）会直接失真，并污染审计日志。

出口方向还有两个问题：

- ADR-0007 的出口 PP 头缺少 destination，本地服务看到的目的地址会是本地目标而非公网入口；
- UDP 的 PP 语义与 TCP 不同：v1 没有标准 UDP 形式，v2 要求**每个数据报**自带 header，且 header 与 payload 必须在同一个 datagram 内。若把“只支持 TCP PP”直接套到 UDP，会把“不支持”误写成“永远不注入”。

## 决策

### 入口：信任边界（P2）

1. **默认关闭**；开启时必须提供 `trusted_proxies = ["10.0.0.0/8", "192.168.0.0/16", ...]`，列表为空则**启动失败**，不允许“先开着再说”。
2. **端口策略以独立端口为默认**：服务端 `[[server.tunnel]]` 增加 `proxy_protocol = off|v1|v2` 与可选 `proxy_protocol_port`。配置 `proxy_protocol_port` 时，`remote_port` 保持直连，PP 流量走独立端口；不配置时，`remote_port` 本身只接受 PP。TCP 允许 v1/v2，UDP 只允许 v2。同一端口混合模式（先探测首字节）暂不实现，避免首字节歧义与降级面。
3. **解析约束（TCP）**：最多读 536 字节（v2 上限），5 s 超时；v1 必须 ≤107 字节且以 `\r\n` 结束；v2 校验签名、版本/命令与地址族合法性。**当前不校验 v2 的 CRC32c TLV**（`proxy-header` 0.1.3 只暴露 `crc32c()`，解析时 TLV 被跳过）。任何解析失败**直接断开**，不回落为裸数据，避免降级歧义。UDP 入口对单个数据报整体解析，v2 头必须完整落在该数据报内；失败丢弃该数据报（无连接可断）。
4. **源地址优先级**：PP 解析出的 `src_addr` 覆盖 socket peer 并写入 `Open.src_addr`；二者 **IP** 不一致时打印告警，同时给出声称源与 socket 源；一致时不额外输出。当前“审计”是 stderr 文本，不是结构化审计记录。
5. **入口 PP 统一放在 P2，TCP 与 UDP v2 同阶段**：
   - P1 只做出口 PP；P2 实现 TCP 入口 PP 与 UDP v2 入口，二者都强制 `trusted_proxies`。
   - KCP/QUIC 的 UDP 入口不做 PP 解析：QUIC 首包必须是合法 QUIC 包，前置 LB 注入 PP 会破坏握手；KCP 同理。真实 IP 依赖 socket 源地址或在应用层握手中携带（ADR-0016、ADR-0018）。

### 出口：按隧道可选注入（P1）

6. **配置位置与取值**：`proxy_protocol` 只放在 `[[client.tunnel]]`，取值 `off`（默认）/`v1`/`v2`，不做全局开关。这样同一客户端可以只给确实需要真实 IP 的本地服务开启，避免“一开全开”把不支持 PP 的目标打挂。
7. **TCP 出口**：
   - `v1`/`v2` 均可用；在连接本地 `target` 成功后、写入首条业务数据前，写入**恰好一次** PP header。
   - source = `Open.src_addr`，destination = `Open.dst_addr`，端口取各自端口；`dst_addr` 不是本地 `target`。
   - header 写失败或地址无法编码时，关闭本地连接并回 `Close{RST, target_unreachable}`；不允许“写一半再退化成裸数据”。
8. **UDP 出口**：
   - **只允许 `v2`**。`proxy_protocol = "v1"` 与 `target = "udp://..."` 组合在配置加载阶段**告警并失败**（fast-fail），不做运行时静默降级。
   - 每个 UDP 数据报都必须携带 header，且 header + payload 在**同一个 datagram** 内；使用 PP v2 的 `Protocol::Datagram`。
   - header 长度：IPv4 28 B、IPv6 52 B；业务 payload 上限为 `min(udp_max_datagram, 65507 - header_len)`。超过上限丢弃整个数据报，不发送半截数据报。
   - 本地 UDP 服务必须按“每个 datagram 先解析 PP header”的方式工作；默认 `off`，不为“兼容旧服务”做自动探测。
9. **`dst_addr` 的默认语义**：
   - TCP：取 accepted `stream.local_addr()`；取不到时用监听地址兜底。直连时是访客实际连到的本地地址；DNAT/反代后是 NAT 后的地址。
   - UDP：取隧道 UDP socket 的 `local_addr()`；端口应等于 `remote_port`。
   - 没有 `public_addr` 配置项，也不使用 `IP_PKTINFO`/`SO_ORIGINAL_DST` 等平台相关手段。需要 UDP 的具体目的 IP 时，把已有的 `bind` 配成具体地址；多 VIP/NAT 的原始目的地址只能靠 P2 的入口 PP 还原。
   - 若 `dst_addr` 的 IP 是未指定地址，按 `src_addr` 的地址族填入 `0.0.0.0` 或 `::`，端口保持不变。这样 PP 的源/目的地址族一致，不会因通配绑定产生 `AddressFamilyMismatch`。
   - `dst_addr` 是 **best-effort**：可能是 `0.0.0.0`、内网地址或 NAT 后地址。审计只依赖 `src_addr + tunnel(client_id/user/name) + remote_port`，不把 `dst_addr` 当权威事实。
10. **地址族校验**：比较前先把 IPv4-mapped IPv6 归一化为 IPv4。归一化后若 `src_addr` 与具体的 `dst_addr` 地址族不同，**拒绝该流**（`OpenAck`/`Close` 用 `protocol_error`），不写半截 header；若 `dst_addr` 是未指定地址，按第 9 条填成与源同族，不算冲突。

### 实现与边界

11. **实现选型用 `proxy-header`**（0.1.3，v1/v2 编解码、无强制运行时依赖），替代 ADR-0006/0007 中的 `proxy-protocol-rs`——后者 `tokio` 是**非可选依赖**，放进 `srcp-proxy` 会让 compio-only 构建也编译 Tokio，破坏 ADR-0002 的依赖隔离。
12. **信任边界文档化**：README 明确“入口 PP 只应部署在可信反代之后”；直连部署不要开启，否则等同于允许伪造。出口 PP 只对明确支持 PP 的本地服务开启，默认关闭。

> 2026-11-20 决策：`trusted_proxies` 为入口 PP 的**强制项**，不是可选项；未配置或为空时启动失败。独立端口作为默认部署形态，混合模式仍为可选。
>
> 2026-11-21 P1 补充：出口 PP 从“只支持 TCP、只提 v1/v2”收敛为“每隧道 `proxy_protocol = off|v1|v2`；TCP 两者皆可；UDP 只允许 v2，v1 配置直接失败”。`dst_addr` 改为系统默认推导的 best-effort 值，明确不引入 `public_addr`。UDP 入口 v2 仍按 ADR-0010 放在 P2。
>
> 2026-11-24 P2 实现修订：入口 PP 的配置位置从 identity 的 `listen_tcp_proxy_protocol` 改为隧道级 `proxy_protocol` + 可选 `proxy_protocol_port`。原因是公网端口由 `[[server.tunnel]]` 绑定，identity 级监听无法映射到具体隧道；隧道级独立端口同样满足“默认独立端口、失败即断开”的信任模型。入口 PP 的源地址用于映射与 `Open.src_addr`；UDP 回包发往 socket peer（反代/LB），而不是声称的源地址。
>
> 2026-11-24 实现同步：可信网段校验对 TCP 在 accept 后、读取 header 前执行，对 UDP 在每报解析前执行；TCP 入口只接受 `Protocol::Stream`，UDP 入口只接受 `Protocol::Datagram`。v2 CRC32c 不校验；出口 UDP 超长直接静默丢弃，不计数；同端口混合模式未实现。审计相关输出为 stderr 文本（不一致时告警），不是结构化审计日志。

## 理由

- 白名单是唯一能在应用层实现的防伪造手段；PP 协议本身不含认证。
- 独立端口把“是否解析 PP”变成部署拓扑问题，而不是每连接的猜测问题，消除探测歧义与降级面。
- 失败即断开而不是回退：回退意味着攻击者可以先用畸形 PP 让解析失败，再以裸连接进入，白名单形同虚设。
- 出口 PP 放在 `[[client.tunnel]]` 而不是全局：PP 是“本地服务能力”，不是“隧道网络能力”；按隧道配置才能让同一客户端混跑支持/不支持 PP 的服务。
- UDP 只允许 v2：v1 没有标准 UDP 形式，强行定义会制造私有方言；v2 的 `Protocol::Datagram` 是唯一可互操作的选择。
- 不为 `dst_addr` 引入 `public_addr`：它会把“部署事实”变成又一份需要维护的配置，且无法覆盖多 VIP/NAT；系统能给什么就用什么，精确目的地址交给入口 PP。
- `proxy-header` 的 `ProxyHeader::parse(&[u8])` 与 `encode_v1/encode_v2` 都是纯字节接口，正好落在 `srcp-proxy` 的 sans-IO 边界内（ADR-0017）。

## 后果

- 入口配置新增 `trusted_proxies`，以及每隧道的 `proxy_protocol` / `proxy_protocol_port`，启动时做 CIDR 解析与校验；入口能力在 P2 生效（TCP v1/v2、UDP v2），P1 只交付出口 PP。
- 出口配置新增每隧道 `proxy_protocol`，默认 `off`；UDP + `v1` 是配置错误，不是运行时警告。
- 需要把 `dst_addr` 一路带到客户端与出口注入点；`Open` 帧载荷已包含该字段（ADR-0012）。
- `dst_addr` 可能是未指定地址或 NAT 后地址，依赖“精确目的地址”的本地服务必须改用具体 `bind`，或使用 P2 已提供的入口 PP；这是明确的 v1 限制。
- UDP v2 的 header 会占用每个数据报 28/52 字节，`udp_max_datagram` 需要按 header 扣减；大包场景需注意 PP 超长丢弃（当前无计数）。
- 同端口混合模式未实现，因此没有首字节歧义；若后续启用，真实业务数据以 `PROXY ` 开头时仍需自行承担识别风险。
- 本地服务若不支持 PP，出口注入必须保持关闭，否则连接会被对端当成非法数据。

## 备选方案

- **只信任 PP 不做白名单**：实现最省事，但任何直连访客都能伪造来源；否决。
- **用 `proxy-protocol-rs` 的 `ProxyProtocolListener`**：功能完整且自带策略，但绑定 Tokio 且是监听器封装，compio 侧无法复用；否决。
- **新增 `public_addr` 配置**：能绕开通配绑定，但多一份部署事实、无法覆盖多 VIP/NAT，且用户已明确不进入配置；否决。
- **UDP 也允许 v1**：没有标准 UDP 形式，会导致自定义方言；否决。
- **UDP 出口默认探测本地服务是否支持 PP**：探测本身就要发一个畸形首包，且无法可靠判断；否决。
- **在 QUIC 入口前置自定义 UDP socket 适配器解析 PP 后再喂给 quinn**：技术上可行（quinn 允许自定义 AsyncUdpSocket），但要改写首包与源地址，复杂度和风险都高；v1 否决，留作需要 UDP 反代时的专项设计。
