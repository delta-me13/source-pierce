# ADR-0014：隧道注册、数据连接池与控制面

- 状态：已接受（连接池 N/auto；2026-11-20 补充 `user`/token；2026-11-21 补充注册上限、分批注册、移除 allow_client；2026-11-21 补充 P1 并发配额与三层容量；2026-11-23 控制重连与排空兜底落地）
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
6. **数据连接认领**：每条数据连接完成完整握手后，先发 `Attach{session_id, attach_token}`；服务端校验后把它绑定到该客户端会话。`attach_token` 是会话级**并发配额**：控制连接关闭即失效，不设独立 TTL；每条成功 `Attach` 占用一个槽，数据连接关闭释放，任何时刻活跃槽数不得超过 `RegisterAck.max_data_connections`。槽满时回 `GoAway{overload}`；token 无效/会话不存在回 `GoAway{auth_failed}`；失败计入限速。没有有效 attach token 的连接不能接收 `Open`。
7. **自动扩缩容（客户端执行，服务端只设上限）**：
   - 扩容：单连接活跃流 > `scale_up_streams`（默认 64），或待发送字节 > `scale_up_queue_bytes`（默认 4 MiB），且距上次变更 > `scale_cooldown`（默认 10 s）；
   - 缩容：单连接活跃流 < `scale_down_streams`（默认 16）且持续 `scale_down_idle`（默认 60 s），且池大小 > `min`；
   - 缩容由客户端在该数据连接上发 `GoAway{scale_down}`；服务端收到后**立即停止在该连接分配新流**，已有流继续，等在途流结束或 30 s 后由服务端关闭连接；客户端把该连接标记为 draining，继续服务已分配流并等待对端关闭，35 s 仍未关闭则强制关闭；
   - 服务端用 `max_data_connections_per_client`（默认 16）兜底，超出的 `Attach` 回 `GoAway{overload}` 并关闭。
8. **流分配**：服务端在新建访客流（TCP 连接或 UDP 映射）时，选择“活跃流最少”的数据连接，并列时轮询；`stream_id` 在**每条数据连接内独立分配**，`(conn_id, stream_id)` 唯一标识一条流。路由键为 `(client_id, user, name)`；`client_id` 来自 token，`key_id/identity` 不进入路由键。
9. **故障域**：单条数据连接断开只 RST 其上的流，其他连接不受影响；每个池槽独立按 1 s → 60 s（±20% 抖动）指数退避补建，稳定运行后重置，缩容/主动关闭不重试。控制连接断开则关闭全部数据连接并重新注册（v1 不做跨连接会话恢复）。
10. **三层容量上限**：流窗口、连接窗口、每客户端本地准入上限（默认 256 KiB / 8 MiB / 32 MiB）均在 `Hello/HelloAck` 中协商，生效值逐项取 `min`，并要求 `max_frame ≤ stream_window ≤ connection_window ≤ buffer_bytes`（ADR-0011、ADR-0013）。`buffer_bytes` 是**两端各自的本地准入上限，不是线上窗口**：服务端限制访客侧排队，客户端限制本地目标侧排队；`N` 条连接共享同一客户端配额，防止内存随 `N` 线性放大。超限时 TCP 暂停读取对应源、UDP 丢弃，不新增帧。服务端配置项为 `stream_window_bytes`/`connection_window_bytes`/`max_client_buffer_bytes`，客户端为 `stream_window_bytes`/`connection_window_bytes`/`max_buffer_bytes`。

> 2026-11-20 补充（QUIC，ADR-0016）：QUIC 上每条数据连接 = 一条独立 QUIC 连接 + 一条双向流；控制连接独立。`N` 条数据连接 = `N` 条 QUIC 连接 + 1 条控制连接。B 方案（一条 QUIC 连接承载 N 条流）记录为 v2 候选，仅面向大量连接、频繁扩缩场景。

### 端口与重连

11. **端口生命周期**：服务端启动时按配置**预绑定**全部隧道端口（TCP 或 UDP），绑定失败即启动失败；客户端未注册期间，访客连接/数据报被立即丢弃（当前不计数）。客户端掉线后保留端口 30 s（可配）等待重连。
12. **重连**：指数退避 1 s → 60 s，带 ±20% 抖动；重连成功后重新 `Register` 并重建数据连接池。v1 不恢复已建流。
13. **多客户端**：`client_id` 全局唯一、由服务端 token 配置决定且保持稳定；同一端口重复注册时后到者失败并收到明确 `status`，不影响先到者。轮换 token 时保持 `client_id` 不变。
14. **控制面保活**：控制连接与**每条数据连接**各自维护 `Ping/Pong`（`stream_id=0`）；控制连接的用于会话存活，数据连接的用于 NAT 保活与 RTT。`GoAway` 用于优雅下线/缩容（停止接新流，等待在途流排空，上限 30 s）。

> 2026-11-20 澄清（不改变决策）：控制连接不承载 `Attach`；握手帧统一为 `Auth`；每客户端 32 MiB 是本地准入上限，不是线上窗口。P1 起该上限改为两端各自配置、握手取 `min` 的 `buffer_bytes`。

> 2026-11-20 补充（ADR-0019）：`Register`/`Open` 增加 `user`；路由键为 `(client_id, user, name)`；`client_id` 来自服务端 token，不由客户端声明；全局 PSK 由每客户端 token 取代，`Auth` 中不再有 `client_id`。

> 2026-11-21 补充：`Register` 每客户端最多 128 条隧道、`user/name` ≤32 字节；单帧放不下时按有序批次注册，某批全局错误只拒绝该批，单条错误用 entry `status` 部分成功。`allow_client` 已移除，客户端身份只由 token 的 `client_id` 决定。
>
> 2026-11-21 P1 修订（取代本文早前的“TTL 5 分钟、最多使用 N 次”）：`attach_token` 改为**控制连接生命周期内的并发配额**，最多同时绑定 `max_data_connections` 条数据连接，连接关闭即释放槽，不设独立 TTL。容量从固定 8 MiB/32 MiB 改为 `Hello/HelloAck` 协商的三层值（流/连接/本地准入），生效值逐项取 `min`，两端同时执行。

## 配置示例

```toml
[client]
server_public_key     = "server-k1.pub"
token                 = "base64:..."
data_connections      = 4          # 1..=64，或 "auto"
stream_window_bytes   = 262144     # 64 KiB–4 MiB
connection_window_bytes = 8388608  # 256 KiB–64 MiB
max_buffer_bytes      = 33554432   # 1 MiB–1 GiB

[client.pool]                 # 仅 data_connections = "auto" 时生效
min                    = 1
max                    = 8
scale_up_streams       = 64
scale_up_queue_bytes   = 4194304
scale_down_streams     = 16
scale_down_idle_secs   = 60
scale_cooldown_secs    = 10

[[client.tunnel]]
user           = "alice"
name           = "mysql"
target         = "tcp://127.0.0.1:3306"
proxy_protocol = "off"        # off | v1 | v2；UDP 只允许 off/v2

[server]
stream_window_bytes     = 262144     # 64 KiB–4 MiB
connection_window_bytes = 8388608    # 256 KiB–64 MiB
max_client_buffer_bytes = 33554432   # 1 MiB–1 GiB

[server.pool]
max_data_connections_per_client = 16
```

## 理由

- 单连接把“一个客户端的所有隧道”压在一个核与一条 TCP 上，加核无效；池化后可以按连接分散，且高 BDP 丢包时多 TCP 的聚合吞吐更好。
- 固定 `N` 给容量可预期的部署；`auto` 给流量波动的场景，二者共用一套 `Attach` 机制，不需要两套实现。
- 服务端分配流而不是客户端：访客侧由服务端 accept，它最清楚每条连接的负载；客户端只负责在收到 `Open` 的连接上应答，逻辑更简单。
- 用带并发配额的 `attach_token` 而不是只靠连接级凭证：同一客户端池内的数据连接也必须有独立绑定，避免任意连接混入别人的会话；并发槽而不是总次数，才能在长控制会话中支持断线补建。
- 控制连接不承载数据，使扩缩容、心跳和业务流量的故障域分开。

## 后果

- 线协议新增 `Attach` 帧、`Open.proto` 与 `Open.user` 字段；`stream_id` 从“全局”变为“每连接”，指标与日志需带 `conn_id`。
- 客户端配置的 `data_connections` 不能超过服务端 `max_data_connections_per_client`；客户端启动后按 `RegisterAck.max_data_connections` 回落并告警，不把超出部分发成注定失败的 `Attach`。槽满时服务端回 `GoAway{overload}`，客户端应降低并发而不是重试风暴。
- `N` 条连接意味着 `N` 份 NAT 映射与心跳，移动网络下空闲映射可能被回收，需要每连接保活。
- 内存上限需要客户端级配额兜底：`N` 条连接共享 `buffer_bytes`，否则 `N × connection_window` 会随配置线性增长。
- 自动缩容涉及“排空”，必须测试“有在途流时不强拆”“30 s 后服务端关闭”“客户端 35 s 兜底强制关闭”。
- `attach_token` 不再有 5 分钟 TTL；控制连接存活期间补建数据连接不需要重新注册。代价是 token 泄露的窗口与控制会话同长，必须靠加密传输、日志脱敏和会话级吊销收敛。
- 控制连接断开会导致所有访客断开（v1 取舍）；若需要控制面高可用，v2 再做多控制连接或会话恢复。

## 备选方案

- **单条多路复用连接（原方案）**：实现最简单，但单核/单 TCP 瓶颈明确；否决。
- **每隧道一条连接**：隔离性好，但 N 条隧道 N 次握手与 N 份心跳，NAT 压力大；否决。
- **服务端主动建连到客户端**：客户端在 NAT 后不可达，违背部署前提；否决。
- **服务端下发扩缩容指令**：控制更精确，但多一套 `Scale` 帧与状态机；客户端依据自身队列和活跃流已足够，留作 v2。
