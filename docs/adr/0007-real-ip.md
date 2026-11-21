# ADR-0007：真实 IP 透传链路

- 状态：已接受（`dst_addr`/`proto` 补充见 ADR-0014、ADR-0015；`user` 见 ADR-0019）
- 落盘日期：2026-11-19
- 关联：ADR-0006、ADR-0015

## 决策

采用四步链路，将公网客户端真实 IP 透传至内网本地服务：

```
公网客户端 ──TCP/KCP/QUIC──> 公网服务端 ──Open{src_addr}帧──> 内网客户端 ──PROXY header+数据──> 本地服务
```

1. **公网服务端获取客户端 IP**：直连场景用原生 socket 地址（TCP `peer_addr`、KCP UDP 源地址、QUIC `remote_address`）；反代/NAT 场景用 PROXY protocol 解析。统一归一化为 `SocketAddr`。
2. **隧道传递**：`Open` 帧携带 `{ stream_id, target, src_addr }`，加密压缩后传输。
3. **内网客户端注入**：连接本地服务后、转发首条业务数据前，用 `proxy-protocol-rs` Builder 构造并写入 PROXY header。
4. **本地服务解析**：本地服务需显式启用 PROXY protocol，解析出真实客户端 IP。

## 理由

这是 frp/gost 验证过的标准模式；`src_addr` 作为隧道元数据，使内网客户端不关心 IP 来源（socket 还是 PP header）。

## 后果

- 整条链路中，只有“获取 IP”这一步与传输协议/运行时相关，其余步骤均为运行时无关的字节级协议逻辑。
- 出口 PROXY header 注入是 `srcp-client` 的可配置项，默认关闭。

> 补充 1（ADR-0015）：`Open` 还需携带 `dst_addr`。出口 PROXY 头的 destination 若填本地 `target`，本地服务看到的目的是 `127.0.0.1:3306` 而非公网入口，会破坏依赖目的地址的审计与虚拟主机逻辑。
>
> 补充 2（ADR-0014）：`Open` 不再携带 `target`，改为携带 `tunnel` + `proto`（tcp/udp）。目标地址属于客户端本地配置，服务端不掌握内网拓扑；客户端按名字查表拨号。上文第 2 步的 `{target}` 与示意图应据此理解。
>
> 补充 3（ADR-0015）：出口 PP 头的构造改用 `proxy-header` 的 `encode_v1/encode_v2`（纯字节接口），不再使用 `proxy-protocol-rs`（其 Tokio 依赖会污染 Compio 构建）。
>
> 补充 4（ADR-0019）：`Open` 还携带 `user`；服务端按 `(client_id, user, name)` 路由，`client_id` 来自 token，不出现于帧中。`Open` 仍不携带 `target`。
