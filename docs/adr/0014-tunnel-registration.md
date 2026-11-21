# ADR-0014：隧道注册、数据连接池与控制面

- 状态：已接受（连接池 N/auto；2026-11-20 补充 `user`/token；2026-11-21 补充注册上限、分批注册、Attach TTL、移除 allow_client）
- 日期：2026-11-19（2026-11-20 按“连接池”决策修订）
- 关联：ADR-0007、ADR-0009、ADR-0012、ADR-0013、ADR-0018、ADR-0019

## 背景

ADR-007 的链路从 `Open` 帧开始，但前半段缺失：服务端怎么知道客户端提供哪些隧道？公网访客连到哪个端口？端口由谁决定？客户端掉线后端口怎么办？多客户端抢同一端口怎么办？

同时，原方案“每客户端一条多路复用连接”在两种情况下会成为瓶颈：单条 TCP 连接只能落在一个核上；公网丢包/高 BDP 时单 TCP 的吞吐上不去。因此数据面需要可配置的连接池，而不是固定一条连接。

## 决策

### 控制面

1. **控制连接**：每个客户端一条，承载握手、`Register`、`Ping/Pong`、`GoAway`，**不承载 `Attach`、`Open` 与业务 `Data/Datagram`**。`Attach` 只出现在数据连接上。
2. **注册流程**：握手完成（token 已绑定 `client_id`，`Auth` 不再携带 `client_id`）→ `Register{count, tunnels:[{user, name, proto, remote_port?}]}` → `RegisterAck{status, count, entries:[{user, name, remote_port, status}], session_id, attach_token, max_data_connections}`。`user` 省略时默认 `"default"`。
   - 每客户端总数最多 128 条隧道，`user/name` ≤32 字节；客户端启动时按总数预校验。
   - 单个 `Register` 必须 ≤`max_frame`；一条 `Register` 放不下时，客户端按编码大小拆成多个 `Register` **顺序发送**，服务端逐批处理并逐批回 `RegisterAck`。分批不是事务：已成功批次保留，失败批次可重试；重复注册按 `(client_id, user, name)` 幂等，端口不变。
   - 服务端对某批的**全局错误**（该批帧超 `max_frame`、总数将超过 128、token 不可用）用该批 `RegisterAck.status` 拒绝；单条隧道错误（未知隧道、端口冲突、未授权、proto 不符）用 entry `status` 部分成功。
   - `session_id`/`attach_token` 在首个成功批次返回；后续成功批次回显相同值。首个成功批次之前失败时为零；客户端保留已成功批次，不因后续批次失败回滚。
3. **端口权威在服务端**：`remote_port` 由服务端配置决定（`[[server.tunnel]]` 中 `client_id + user + name + proto + remote_port`）。客户端只能申请，不能占用未授权端口；未在服务端声明、或不在 token `users[]` 内的隧道一律拒绝注册。这是防止把公网服务器变成任意端口跳板的关键。客户端身份只由 token 的 `client_id` 决定，不再有独立的 `allow_client` 白名单，避免两份授权来源冲突；`Register` 只携带 `user/name/proto/remote_port`。
4. **target 完全由客户端持有**：注册报文不上报 `target`，`Open` 帧也不携带 `target`，只携带 `(user, tunnel)` 与 `proto`；客户端按 `(user, name)` 查本地配置后拨号。服务端自始至终不掌握内网拓扑。

### 数据连接池

5. **数量配置**：`data_connections = N`（`1..=64`）或 `"auto"`。
   - 固定 `N`：控制连接建立后即建立 `N` 条数据连接，容量可预期，启动成本 `N` 次握手。
   - `auto`：从 `min`（默认 1）开始，按负载扩缩，范围 `[min, max]`（默认 `1..=8`）。
6. **数据连接认领**：每条数据连接完成完整握手后，先发 `Attach{session_id, attach_token}`；服务端校验后把它绑定到该客户端会话。`attach_token` 是会话级凭证：控制连接关闭即失效，TTL 5 分钟，最多使用 `max_data_connections` 次；失败计入限速。没有有效 attach token 的连接不能接收 `Open`。
7. **自动扩缩容（客户端执行，服务端只设上限）**：
   - 扩容：单连接活跃流 > `scale_up_streams`（默认 64），或待发送字节 > `scale_up_queue_bytes`（默认 4 MiB），且距上次变更 > `scale_cooldown`（默认 10 s）；
   - 缩容：单连接活跃流 < `scale_down_streams`（默认 16）且持续 `scale_down_idle`（默认 60 s），且池大小 > `min`；
   - 缩容先发 `GoAway{scale_down}`，不再分配新流，等在途流结束或 30 s 后关闭；
   - 服务端用 `max_data_connections_per_client`（默认 16）兜底，超出的 `Attach` 直接拒绝。
8. **流分配**：服务端在新建访客流（TCP 连接或 UDP 映射）时，选择“活跃流最少”的数据连接，并列时轮询；`stream_id` 在**每条数据连接内独立分配**，`(conn_id, stream_id)` 唯一标识一条流。路由键为 `(client_id, user, name)`；`client_id` 来自 token，`key_id/identity` 不进入路由键。
9. **故障域**：单条数据连接断开只 RST 其上的流，其他连接不受影响，客户端按目标数量补建；控制连接断开则关闭全部数据连接并重新注册（v1 不做跨连接会话恢复）。
10. **容量上限**：每条数据连接沿用 ADR-0013 的 8 MiB 连接窗口；每客户端总缓冲上限 32 MiB（可配）是**服务端本地准入上限，不是线上窗口**，由各连接动态分摊，防止 `N` 条连接把内存放大 `N` 倍。超限时服务端暂停读取访客 TCP、丢弃 UDP，不新增帧。

> 2026-11-20 补充（QUIC，ADR-0016）：QUIC 上每条数据连接 = 一条独立 QUIC 连接 + 一条双向流；控制连接独立。`N` 条数据连接 = `N` 条 QUIC 连接 + 1 条控制连接。B 方案（一条 QUIC 连接承载 N 条流）记录为 v2 候选，仅面向大量连接、频繁扩缩场景。

### 端口与重连

11. **端口生命周期**：服务端启动时按配置**预绑定**全部隧道端口（TCP 或 UDP），绑定失败即启动失败；客户端未注册期间，访客连接/数据报被立即丢弃并计数。客户端掉线后保留端口 30 s（可配）等待重连。
12. **重连**：指数退避 1 s → 60 s，带 ±20% 抖动；重连成功后重新 `Register` 并重建数据连接池。v1 不恢复已建流。
13. **多客户端**：`client_id` 全局唯一、由服务端 token 配置决定且保持稳定；同一端口重复注册时后到者失败并收到明确 `status`，不影响先到者。轮换 token 时保持 `client_id` 不变。
14. **控制面保活**：控制连接与**每条数据连接**各自维护 `Ping/Pong`（`stream_id=0`）；控制连接的用于会话存活，数据连接的用于 NAT 保活与 RTT。`GoAway` 用于优雅下线/缩容（停止接新流，等待在途流排空，上限 30 s）。

> 2026-11-20 澄清（不改变决策）：控制连接不承载 `Attach`；握手帧统一为 `Auth`；每客户端 32 MiB 是服务端本地准入上限，不是线上窗口。

> 2026-11-20 补充（ADR-0019）：`Register`/`Open` 增加 `user`；路由键为 `(client_id, user, name)`；`client_id` 来自服务端 token，不由客户端声明；全局 PSK 由每客户端 token 取代，`Auth` 中不再有 `client_id`。

> 2026-11-21 补充：`Register` 每客户端最多 128 条隧道、`user/name` ≤32 字节；单帧放不下时按有序批次注册，某批全局错误只拒绝该批，单条错误用 entry `status` 部分成功。`attach_token` 为会话级凭证，控制连接关闭即失效，TTL 5 分钟、最多使用 `max_data_connections` 次。`allow_client` 已移除，客户端身份只由 token 的 `client_id` 决定。

## 配置示例

```toml
[client]
server_public_key = "server-k1.pub"
token             = "base64:..."
data_connections  = 4          # 1..=64，或 "auto"

[[client.tunnel]]
user   = "alice"
name   = "mysql"
target = "tcp://127.0.0.1:3306"

[client.pool]                 # 仅 data_connections = "auto" 时生效
min                    = 1
max                    = 8
scale_up_streams       = 64
scale_up_queue_bytes   = 4194304
scale_down_streams     = 16
scale_down_idle_secs   = 60
scale_cooldown_secs    = 10

[server.pool]
max_data_connections_per_client = 16
max_client_buffer_bytes         = 33554432   # 32 MiB
```

## 理由

- 单连接把“一个客户端的所有隧道”压在一个核与一条 TCP 上，加核无效；池化后可以按连接分散，且高 BDP 丢包时多 TCP 的聚合吞吐更好。
- 固定 `N` 给容量可预期的部署；`auto` 给流量波动的场景，二者共用一套 `Attach` 机制，不需要两套实现。
- 服务端分配流而不是客户端：访客侧由服务端 accept，它最清楚每条连接的负载；客户端只负责在收到 `Open` 的连接上应答，逻辑更简单。
- 用短时 `attach_token` 而不是只靠连接级凭证：同一客户端池内的数据连接也必须有独立绑定，避免任意连接混入别人的会话。
- 控制连接不承载数据，使扩缩容、心跳和业务流量的故障域分开。

## 后果

- 线协议新增 `Attach` 帧、`Open.proto` 与 `Open.user` 字段；`stream_id` 从“全局”变为“每连接”，指标与日志需带 `conn_id`。
- 客户端配置的 `data_connections` 不能超过服务端 `max_data_connections_per_client`；超出部分的 `Attach` 会被拒绝，客户端应回落到上限并告警。
- `N` 条连接意味着 `N` 份 NAT 映射与心跳，移动网络下空闲映射可能被回收，需要每连接保活。
- 内存上限需要客户端级配额兜底，否则 `N × 8 MiB` 会随配置线性增长。
- 自动缩容涉及“排空”，必须测试“有在途流时不强拆”和“30 s 超时后强制 RST”。
- 控制连接断开会导致所有访客断开（v1 取舍）；若需要控制面高可用，v2 再做多控制连接或会话恢复。

## 备选方案

- **单条多路复用连接（原方案）**：实现最简单，但单核/单 TCP 瓶颈明确；否决。
- **每隧道一条连接**：隔离性好，但 N 条隧道 N 次握手与 N 份心跳，NAT 压力大；否决。
- **服务端主动建连到客户端**：客户端在 NAT 后不可达，违背部署前提；否决。
- **服务端下发扩缩容指令**：控制更精确，但多一套 `Scale` 帧与状态机；客户端依据自身队列和活跃流已足够，留作 v2。
