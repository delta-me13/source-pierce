# ADR-0006：PROXY protocol 定位为可选适配层

- 状态：已接受（实现选型与 UDP 范围由 ADR-0015、ADR-0018 补充；2026-11-21 补充 UDP v2 出口）
- 落盘日期：2026-11-19
- 关联：ADR-0007、ADR-0015、ADR-0018

## 决策

PROXY protocol 在项目中作为**两处可选适配层**，默认关闭，按部署形态启用：

| 位置 | 作用 | 启用条件 |
|---|---|---|
| **公网服务端入口** | 从反代/NAT 后解析真实客户端 IP | 仅当前置代理/负载均衡/NAT 网关时 |
| **内网客户端出口** | 向本地服务注入真实客户端 IP | 仅当本地服务支持并需要真实 IP 时 |

## 理由

- 主部署形态（公网 IP 直连）下，三种传输均能原生拿到客户端地址，无需 PROXY protocol。
- 前置反代/NAT 场景下，PROXY protocol 是还原真实 IP 的标准手段（frp/gost 同款做法）。
- 内网本地服务需显式启用 PROXY protocol，否则该端口无法正常连接，因此出口注入必须是可选配置。

## 后果

- `srcp-proxy` crate 独立封装 v1/v2 的解析（入口）与构造（出口），可脱离传输单测。
- **UDP 相关只能使用 PROXY v2**（协议层限制）：P1 的 UDP **出口**可按隧道启用 v2，每个数据报独立带 header；UDP **入口** v2 放到 P2。v1 没有标准 UDP 形式，配置为 UDP + v1 时直接失败。
- 本地服务若启用 PROXY protocol，建议绑定在独立本地端口，避免影响内网直连。

> 补充 1（ADR-0015）：入口解析必须绑定可信代理 CIDR，否则任意来源可伪造真实 IP。
> 补充 2（ADR-0015）：`proxy-protocol-rs` 无条件依赖 Tokio，不适合放进运行时无关的 `srcp-proxy`；改用无强制运行时依赖的 `proxy-header`。
> 补充 3（ADR-0018，2026-11-21 修订）：v1 已支持 `udp://` 目标；UDP 出口允许 `proxy_protocol = "v2"`（默认 `off`），每个数据报 header + payload 同包，`v1` + UDP 配置失败。UDP 入口 v2 在 P2 实现，强制 `trusted_proxies`。不再使用 `proxy_protocol_in/out` 这种全局布尔命名。
