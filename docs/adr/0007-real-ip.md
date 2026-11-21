# ADR-0007：真实 IP 透传链路

- 状态：已接受（`dst_addr`/`proto` 补充见 ADR-0014、ADR-0015；`user` 见 ADR-0019；2026-11-21 修订 `Open` 字段、`proxy-header` 与 `dst_addr` 语义）
- 落盘日期：2026-11-19
- 关联：ADR-0006、ADR-0014、ADR-0015、ADR-0019

## 决策

采用四步链路，将公网客户端真实 IP 透传至内网本地服务：

```text
公网客户端 ──TCP/KCP/QUIC──> 公网服务端
           ──Open{user,tunnel,proto,src_addr,dst_addr}──> 内网客户端
           ──PROXY header + 数据──> 本地服务
```

1. **公网服务端获取客户端 IP**：直连场景用原生 socket 地址（TCP `peer_addr`、KCP UDP 源地址、QUIC `remote_address`）；反代/NAT 场景用 PROXY protocol 解析，且必须配置 `trusted_proxies`（ADR-0015）。统一归一化为 `SocketAddr`。
2. **隧道传递**：`Open` 帧携带 `user`、`tunnel`、`proto`、`src_addr`、`dst_addr`，**不携带 `target`**。`target` 属于客户端本地配置（ADR-0014）；`client_id` 来自 token，不出现于帧中（ADR-0019）。
3. **`dst_addr` 是 best-effort 的公网入口地址**：
   - TCP 取 accepted `stream.local_addr()`，取不到时用监听地址兜底；
   - UDP 取隧道 socket 的 `local_addr()`，端口为 `remote_port`；
   - 通配绑定时 IP 可以是 `0.0.0.0`/`::`，DNAT/反代后是 NAT 后的地址；
   - **不引入 `public_addr` 配置**，也不使用 `IP_PKTINFO`/`SO_ORIGINAL_DST` 等平台相关手段。需要具体 UDP 目的 IP 时用已有的 `bind`；多 VIP/NAT 的原始目的地址交给 P2 入口 PP。
4. **内网客户端注入**：按 `[[client.tunnel]].proxy_protocol`（`off`/`v1`/`v2`，默认 `off`）决定是否注入：
   - TCP：连接本地服务成功后、首条业务数据前写入一次 PP header，source = `src_addr`，destination = `dst_addr`；
   - UDP：只允许 `v2`，每个数据报写入 `Protocol::Datagram` header，header + payload 在同一个 datagram 内；`v1` + UDP 在配置阶段失败。
   - 使用 `proxy-header` 的纯字节 `encode_v1/encode_v2`，不使用 `proxy-protocol-rs`（后者强制依赖 Tokio，破坏 Compio 构建，ADR-0015）。
5. **本地服务解析**：本地服务需显式启用 PROXY protocol，解析出真实客户端 IP。不支持 PP 的服务必须保持 `off`，否则会把 header 当业务数据。

## 理由

这是 frp/gost 验证过的标准模式；`src_addr` 作为隧道元数据，使内网客户端不关心 IP 来源（socket 还是 PP header）。

`dst_addr` 只用于出口 PP 的 destination 和辅助审计，不承担“精确还原公网目的 IP”的职责：直连 + 具体绑定能给出准确值；通配/NAT 下系统本来就没有该信息，硬造一个 `public_addr` 只会制造第二份不一致的部署事实。

## 后果

- 整条链路中，只有“获取 IP”这一步与传输协议/运行时相关，其余步骤均为运行时无关的字节级协议逻辑。
- 出口 PROXY header 注入是 `srcp-client` 的每隧道可配置项，默认关闭；TCP 支持 v1/v2，UDP 只支持 v2。
- `dst_addr` 可能是未指定地址、内网地址或 NAT 后地址；依赖精确目的地址的本地服务需要具体 `bind`，或等 P2 入口 PP。审计以 `src_addr + tunnel + remote_port` 为准，不依赖 `dst_addr`。
- 开启 UDP v2 PP 后，每个数据报多 28/52 字节，`udp_max_datagram` 的有效值要扣减 header；超长报被丢弃并计数。

> 补充 1（ADR-0015）：`Open` 还需携带 `dst_addr`。出口 PROXY 头的 destination 若填本地 `target`，本地服务看到的目的是 `127.0.0.1:3306` 而非公网入口，会破坏依赖目的地址的审计与虚拟主机逻辑。
>
> 补充 2（ADR-0014）：`Open` 不再携带 `target`，改为携带 `tunnel` + `proto`（tcp/udp）。目标地址属于客户端本地配置，服务端不掌握内网拓扑；客户端按名字查表拨号。
>
> 补充 3（ADR-0015）：出口 PP 头的构造改用 `proxy-header` 的 `encode_v1/encode_v2`（纯字节接口），不再使用 `proxy-protocol-rs`（其 Tokio 依赖会污染 Compio 构建）。
>
> 补充 4（ADR-0019）：`Open` 还携带 `user`；服务端按 `(client_id, user, name)` 路由，`client_id` 来自 token，不出现于帧中。`Open` 仍不携带 `target`。
>
> 补充 5（2026-11-21）：`dst_addr` 明确为 best-effort，**不进入配置文件**；UDP 的 v2 出口 PP 与 `dst_addr` 默认推导见 ADR-0015、ADR-0018。
