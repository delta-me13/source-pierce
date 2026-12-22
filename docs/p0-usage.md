# P4 使用说明（Tokio + TCP/KCP/QUIC；Compio 后端 TCP + QUIC）

- 状态：P4 可用（2026-11-28）；P5 完成（Compio 后端 TCP + QUIC，2026-12-22；KCP/P6 与 Compio UDP 目标转发仍缺）
- 范围：服务端身份签名、每客户端 token、临时 X25519、应用层 AEAD（TCP/KCP）、zstd、
  控制连接注册、`N/auto` 数据连接池、三层握手容量、TCP 出口 PROXY protocol、
  UDP 转发（分片/映射/队列/限额/空闲回收）、UDP 出口 PP v2、
  TCP/UDP 入口 PP（`trusted_proxies` 强制）、接收窗口与本地准入执行、
  控制/数据连接重连退避、握手/Attach 失败限速、流空闲超时、
  **QUIC 传输（自签证书 + SPKI pin、ALPN `srcp/1`、一连接一双向流、池上限 16）**、
  **KCP 传输（`kcp 0.5.3` sans-IO + 自建 UDP mux、单 socket 多 conv、池上限 16）**
- Compio 后端（P5）：TCP 与 QUIC 两套传输。TCP：控制握手/注册/心跳、固定 `N` 或 `auto`
  数据连接池、TCP 隧道双向转发（三层流控与会话级共享本地准入）、握手/`Attach` 失败限速
  与封禁、入口/出口 PROXY protocol v1/v2（`trusted_proxies`、独立 `proxy_protocol_port`）、
  TCP 多公钥轮换回退、服务端 Ctrl+C 优雅关闭与 `GoAway{scale_down}` 排空；
  QUIC（`compio-quic 0.8.2`）：控制连接与固定 `N`/`auto` 数据连接池、自签证书 + SPKI pin/有效期、
  ALPN `srcp/1`、每条 QUIC 连接一条双向流、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、
  同一 `Limiter` 失败限速、池上限 16、共享 `QuicConnector` 复用 TLS session resumption；
  仍未接入：UDP 目标转发（Compio UDP 整体未接入）与 KCP（P6；启动门禁 fail-closed）
- 未包含：控制面高可用、指标/管理面

> 文件名沿用 `p0-usage.md` 以免旧链接失效；内容已按 P4 与 P5 更新。

## 1. 构建

```bash
cargo build -p srcp-server -p srcp-client
cargo test --workspace
bash tests/e2e.sh          # 需要 Python 3；覆盖 TCP/QUIC 传输、UDP echo、出口/入口 PP、限额与重连
bash tests/e2e_compio.sh   # Compio 后端 TCP echo、重启重连与 Ctrl+C 优雅关闭（需先按「Compio 后端」一节构建；默认读 target-compio）
bash tests/e2e_compio_interop.sh  # 跨后端互通（两个二进制）：Tokio↔Compio 双向 echo，需先构建两种后端
bash tests/e2e_compio_rotation.sh  # TCP 多公钥轮换回退：Compio/Tokio 及两个跨后端组合，需先构建两种后端
bash tests/e2e_compio_quic.sh      # Compio QUIC echo/出口 PP v2/zstd/pin 拒绝/SNI 共享端口/优雅关闭重连（仅需 Compio 二进制）
bash tests/e2e_compio_quic_interop.sh # 跨后端 QUIC 互通：Tokio↔Compio 两个方向（需先构建两种后端）
```

默认启用 Tokio 后端。Compio 后端已实现 **TCP 与 QUIC** 链路（P5 完成），
构建与配置见下文「Compio 后端」。

### Compio 后端（P5：TCP + QUIC）

```bash
CARGO_TARGET_DIR=target-compio cargo clippy -p srcp-transport -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend --all-targets -- -D warnings
CARGO_TARGET_DIR=target-compio cargo test -p srcp-transport -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend
CARGO_TARGET_DIR=target-compio cargo build -p srcp-server -p srcp-client \
  --no-default-features --features compio-backend
bash tests/e2e_compio.sh    # 需先构建上面的二进制；目标目录默认 target-compio（含 PP 与 auto 场景）
bash tests/e2e_compio_rotation.sh  # TCP 多公钥轮换回退（需同时具备两套二进制）
bash tests/e2e_compio_quic.sh      # Compio QUIC 冒烟（仅需 Compio 二进制；目标目录默认 target-compio，PROFILE 默认 debug）
bash tests/e2e_compio_quic_interop.sh # 跨后端 QUIC 互通（需同时具备 Tokio 与 Compio 两套二进制；两个方向）
```

- 后端在编译期互斥：换后端 = 重新构建并换二进制，配置里没有 `backend` 字段；
  可用 `--version` 确认二进制编译进去的后端（`backend = compio`）。
- **平台驱动**：Linux 使用 io-uring，创建失败或所需 opcode 不受支持时自动回退到 polling
  （fusion）；Windows 使用 IOCP。workspace 为 `compio` 启用了 `io-uring` + `polling`
  feature；若自行以 `default-features = false` 且不带这两个 feature 构建 Compio 依赖，
  Linux 上会落到 stub 驱动并在首次 I/O 时 panic（`Stub driver does not support any operations`）。
- 控制监听：服务端在每个 identity 配置的 `listen_tcp` 与 `listen_quic` 上监听，
  **至少一个 identity 配置 `listen_tcp` 或 `listen_quic`**；两者都未配置（例如只配
  `listen_kcp`）时启动报「没有可监听的 TCP/QUIC 控制地址」；`listen_kcp` 由启动门禁拒绝；
  `proto = "udp"` 的隧道会被跳过并打印提示，不会绑定其 `remote_port`；
  同一地址的多个 identity 共享监听器：TCP 按 `Hello.key_id` 选身份，QUIC 按 SNI 选证书；
- **配置门禁（fail-closed）**：Compio 后端只对仍未实现的能力在启动前拒绝：
  - 客户端 `transport = "kcp"` 启动报错并提示改用 Tokio 后端；`transport = "tcp"`/`"quic"` 均放行；
  - 服务端任一 identity 配置 `listen_kcp` 时启动报错并提示改用 Tokio 后端（即使同时配置了
    TCP/QUIC 监听）；`listen_quic` 已支持；`[server.kcp]`、`[client.kcp]` 参数在 Compio 下不使用；
  - `proto = "udp"` 的隧道在服务端启动时跳过并打印提示、不绑定端口；属于显式跳过；
  - 入口/出口 PROXY protocol、`data_connections = "auto"`、TCP 多公钥回退、QUIC 的
    `server_name`/`insecure`/多公钥 pin 均已实现，配置加载阶段的校验（PP 端口冲突、启用入口 PP
    必须配置非空 `trusted_proxies`、池参数、公钥去重等）对 Tokio 与 Compio 两种构建一致；
- **安全限速（与 Tokio 共用的 `srcp-server::limiter`）**：服务端在认证前占用握手槽，
  全局 1024、单 IP 16 个并发半开；只对 MAC 验证后的 `Auth` 失败（`BadMac`）记账并单发
  `HandshakeError`，预认证失败不记账、不回应；数据连接首帧 `Attach` 非法/会话不存在/
  凭证错误/会话已关闭均记账并回 `GoAway`；失败按 CIDR 前缀聚合（IPv4 /24、IPv6 /64；
  `::ffff:a.b.c.d` 形式的 IPv4-mapped 地址先归一化为 IPv4 再聚合，不会让所有 mapped
  地址挤进同一个 `::/64` 失败桶），
  令牌桶 10、约 6 s 恢复 1 个，耗尽后封禁 30 s，封禁期内新握手不进入认证；
- **QUIC 服务端加固（Compio）**：TLS 握手超时 5 s、等待首条双向流超时 10 s；同一 IP 同时处于
  TLS/首流握手的上限 16，全局 pending 上限 256；pending 超过 128（全局上限的一半）时对新连接
  发 Retry 做地址验证；已封禁 IP 在 TLS 之前直接 `refuse`；单条 TLS/ALPN/pin/首流失败限速记录
  日志并回调计入同一 `Limiter`，不阻塞 accept；首条流之后出现第二条双向流以应用错误码 2 关闭
  整条连接，单向流由 `max_concurrent_uni_streams = 0` 阻断；
- 数据连接池：固定值 `N` 与 `auto` 均支持；初始条数（固定值或 `auto` 的 `pool.min`）与
  服务端 `max_data_connections_per_client` 取较小值；`auto` 采用与 Tokio 相同的扩缩策略：
  单连接峰值活跃流 ≥ `scale_up_streams` 或待发送字节 ≥ `scale_up_queue_bytes` 时扩容，
  低负载候选连接在持续空闲 `scale_down_idle` 后发送 `GoAway{scale_down}` 缩容，
  检查/冷却周期为 `scale_cooldown`；固定 `N` 不扩缩；
- QUIC 数据连接池：每条数据连接 = 1 条 QUIC 连接 + 1 条双向流 + 1 次 TLS 握手 + 1 次应用层握手；
  固定 `N`/`auto` 扩缩与 TCP 同策略；QUIC 下客户端把 `data_connections`（固定值或 `auto` 的
  `pool.max`）截断到 16，服务端在 `RegisterAck.max_data_connections` 与 `Session` 上同样截断到 16；
- 已实现：TCP 控制连接握手/注册/`Ping`/`Pong`（收到 `GoAway` 时结束该会话）、
  控制连接断线后退避重连、每条数据连接独立握手与 `Attach`、服务端按活跃流最少
  + 轮询分配、`Open`/`OpenAck`/`Data`/`WindowUpdate`/`Close`、流/连接窗口与
  `buffer_bytes` 本地准入、每条流 300 s 空闲超时、控制/数据连接 90 s 空闲判定；
- 本地准入：服务端按客户端跨数据连接共享、客户端按会话跨数据连接共享，大小
  均取握手协商后的 `buffer_bytes`（与 Tokio 侧一致）；
- 接收窗口回填：收到的 `Data` 从连接/流接收窗口扣除后，释放窗口信用绑定在入队租约的
  析构上（写出成功、流被 RST、写入失败或队列丢弃都会回填并发送 `WindowUpdate`），
  不会因慢目标/重置造成连接接收窗口泄漏；对端 `Close{RST}` 会立即取消中继 writer、
  丢弃待写缓冲且不再回 RST；目标/访客写入失败会立即通知中继并重置该流；
- 协议对齐：`Open` 到达即登记流状态并建事件通道，`OpenAck` 之前到达的 `Data` 会
  正常入队缓冲（ADR-0013）；打开失败先回 `OpenAck{status}` 再回 `Close{RST,status}`；
- 入口 PROXY protocol：TCP v1/v2，`trusted_proxies` 强制（来源不在其中直接拒绝且不读取
  任何头字节）；`proxy_protocol_port` 为独立 PP 端口时 `remote_port` 仍是直连端口，
  未配置时 `remote_port` 本身要求 PP；解析失败/超时/非 Stream 协议断开连接；解析出的
  source/destination 写入 `Open.src_addr`/`Open.dst_addr`（与 Tokio 一致）；
- 出口 PROXY protocol：客户端按隧道 `proxy_protocol = "v1"/"v2"`，连上目标后、`OpenAck`
  之前写出 PP 头；地址先归一化 IPv4-mapped，目的 IP 未指定按源地址族补全，族不一致回
  `ProtocolError`；构造失败或写出失败回 `OpenAck{status}` + `Close{RST,status}`；
- 多公钥 TCP 轮换回退：客户端 `server_public_key` 可配置数组，TCP 按顺序尝试，当前公钥
  不被服务端接受（预认证阶段静默断开）时回退到下一把并重连；控制连接与每条数据连接
  独立按序尝试（每次新握手都从第一把开始，不回写配置）；仅对预认证阶段被拒绝/对端关闭类失败回退，
  服务端明确回 `HandshakeError`（如 `BadMac`、版本或套件不匹配）时直接报错、不换钥匙重试；
  Tokio TCP 与 Compio TCP 行为一致；QUIC 的
  其余公钥仍只作为证书 pin（第一把用于 `Hello.key_id`/SNI）；
- QUIC 连接与流映射：Compio 客户端在 `serve` 期创建一个共享 `QuicConnector`（同一 `Endpoint`/
  `ClientConfig`），控制连接与所有数据连接复用；每条 QUIC 连接独立完成 TLS 1.3 与四帧应用层
  握手，控制首帧 `Register`、数据首帧 `Attach`；客户端建连后立刻打开首条双向流，服务端只接受
  第一条双向流；
- QUIC TLS：服务端为每个 `listen_quic` identity 用身份私钥自签 X.509v3 证书（与 Tokio 共用
  `crate::cert::identity_cert`；10 年、`notBefore` 提前 1 天；`identity.cert` 外部证书仍可用）；
  客户端 `server_public_key` 第一把用于 `Hello.key_id` 与默认 SNI，其余公钥全部作为允许的 pin；
  校验顺序 TLS 握手 → SPKI pin（`SHA-256(SPKI)` 全 32 字节）→ 有效期（允许 ±300 s 时钟偏差）→
  ALPN `srcp/1`，不校验证书链、SAN 或 hostname；`server_name` 缺省 `<key_id_hex>.srcp`，共享端口
  按 SNI 精确选证书，单 identity 端口未知/缺失 SNI 回退唯一证书；`insecure = true` 只跳过 pin
  与有效期并打印警告；
- QUIC 传输参数：`max_idle_timeout` 60 s、keep-alive 关闭、0-RTT 关闭（从不调用 `into_0rtt`）、
  `max_concurrent_bidi_streams = 1`、`max_concurrent_uni_streams = 0`、`initial_mtu = 1200`；
  传输窗口取 `max(stream_window, 32 MiB)` / `max(connection_window, 40 MiB)`（连接接收与发送
  窗口按连接窗口），保证不低于应用层协商值；不使用 QUIC DATAGRAM（Compio 无 UDP 目标转发）；
- QUIC 加密边界：业务帧 `flags.bit1 = 0`，只依赖 TLS 1.3/QUIC 包保护，不发送应用层 ECDH 公钥、
  不派生应用层会话密钥，不叠应用层 AEAD；四帧握手（`sig_s`/`mac_c`）照常执行，zstd 仍可用；
  出口 PP v1/v2 在客户端连上 TCP 目标后、`OpenAck` 前写出；
- QUIC 多公钥：仅第一把用于握手身份，其余只作为允许的证书 pin；第一把不被服务端接受时不做
  TCP 式轮换回退（TCP 多公钥回退不适用于 QUIC）；
- QUIC 日志：服务端认证后输出 `QUIC 连接 {peer} 已认证：conn_id=…，identity=…，key_id=…，SNI=…，ALPN=…`；
  客户端握手成功后输出 `QUIC 已连接 {server}，conn_id=…，key_id=…，SNI=…，ALPN=…`；
  **不输出 QUIC 版本与 session resumption 命中状态**（`compio-quic`/`quinn-proto` 不暴露），
  关闭原因仅体现在错误文本中，无新增指标面；
- QUIC 重连：控制/数据连接退避、`GoAway` 分类与 TCP 相同；服务端强杀时不发 `CONNECTION_CLOSE`，
  客户端要等 `max_idle_timeout` 60 s 才判死控制连接（优雅关闭/端点关闭可快速感知并重连）；共享
  `QuicConnector` 使 TLS 1.3 session resumption 缓存可跨控制/数据连接复用，但是否命中不可观测；
- **尚未实现（Compio）**：UDP 转发（Compio UDP 整体未接入）与 KCP（P6）；服务端跳过 `proto = "udp"`
  的隧道并提示、不绑定其端口；客户端 `transport = "kcp"` 启动报错并提示改用 Tokio；Compio 客户端
  对 `Open.proto = Udp` 回 `OpenAck{status=BadProto}` + `Close{RST}` 拒绝；
- 优雅关闭：Compio 服务端收到 Ctrl+C 后置停止标志、停止接受新连接。TCP 下给每个活跃会话的数据
  连接发送 `GoAway{normal}`，有界排空 5 s 后退出；数据连接收到 `GoAway{scale_down}` 时停止分配
  新流并在 30 s 内等待现有流排空（与 Tokio 对齐；排空等待不阻塞帧循环，在途流的 `Close`/`Data`/
  `WindowUpdate` 仍会被处理，活跃流清零即释放）。**QUIC 下（Tokio 同源）**：停止标志立即唤醒
  控制监听任务并释放 `QuicListener`，`endpoint.close(0, "listener closed")` 立即关闭该端点全部连接
  （含在途流）；随后 5 s 只是让关闭帧发出/客户端退避重连的有界窗口，入队的 `GoAway{normal}` 为
  best-effort、不保证先于端点关闭送达，QUIC 在途流不保证排空。E2E 实测客户端约 1–2 s 内记录
  「控制会话结束」并重连成功（自 Ctrl+C 到重连与再次 echo 约 8–9 s，含 5 s 窗口与退避），无需等 60 s；
  强杀服务端进程仍要等 60 s 空闲超时（TCP 后台连接排空不受 QUIC 端点关闭影响）；
- 控制连接收到 `GoAway` 视为会话结束并回到重连循环（两端客户端一致；不会当作正常退出
  结束进程）；
- Compio 侧控制与数据连接退避为 1 s → 60 s 指数退避（±20% 抖动）；控制连接退避仅在
  「`Register` 成功后稳定存活 ≥ 10 s」时重置（数据连接槽同样按稳定 10 s 重置），
  `GoAway{scale_down}`/主动关闭不重试；
- 已知差异：Tokio 客户端的 `OpenAck` 前 `Data` 预注册缓冲尚未补齐（Compio 客户端已按
  ADR-0013 对齐）；现有服务端均等到 `OpenAck` 后才读取访客/目标，因此当前自带组合不受影响，
  接入其它符合协议的实现时需注意；
- 验证：`tests/e2e_compio.sh` 覆盖顺序 64 KiB/1 MiB/4 MiB、并发流争用、半关闭、
  服务端强杀后控制重连/重新注册/数据池重建、`CTRL_BREAK`/`SIGINT` 优雅关闭
  （日志出现 `收到 Ctrl+C`/`服务端已停止`、进程以 0 退出、重启后 echo 恢复）；入口 PP
  v2 独立端口 / v2 占用主端口 / v1 独立端口与直连端口，客户端出口 PP 在目标侧解析出
  的源/目的地址与入口 PP 声称值逐字节核对（PP 目标回显地址行后再 echo），以及无头连接
  被拒绝；`auto` 池由活跃流触发扩容、空闲缩容并验证缩容后继续转发；
  `tests/e2e_compio_interop.sh` 用两个进程验证 Tokio 服务端+Compio 客户端与
  Compio 服务端+Tokio 客户端两个方向的 TCP 互通；`tests/e2e_compio_rotation.sh`
  验证客户端 `[k1, k2]` 在仅 k2 服务端上回退（控制连接与数据连接各一次）、服务端切回
  仅 k1 后重连不再回退（Compio/Tokio 及两个跨后端组合）；`cargo test` 补充了帧粘拆包/
  大帧、`Notify`、握手限速/记账接线、配置门禁、关闭广播、接收窗口回填、排空、入口 PP
  解析与客户端归一化/池状态/待发送字节统计等回归；E2E 未覆盖故障注入与丢包/弱网模拟；
- Compio QUIC 验证：`tests/e2e_compio_quic.sh`（968 行，附 `tests/e2e_compio_quic_check.py`）覆盖单 identity
  `listen_quic` 控制连接 + 2 条数据连接、64 KiB/1 MiB/4 MiB echo、出口 PP v2（目标侧解析地址校验）、
  zstd、错误 pin（k2.pub 打 k1 服务端）被拒（客户端日志含「握手失败」，服务端已认证计数不增）且不
  影响原有正确客户端、新正确客户端仍可注册 echo、k1/k2 双 identity 共享 `listen_quic` 按 SNI 选证书、
  Ctrl+C/`CTRL_BREAK` 优雅关闭后重启自动重连并再次 echo/PP；另覆盖 [5] `auto` 数据连接池（独立 token/
  `client_id=office-auto`，`min=1`/`max=2`、`scale_up_streams=1`、`scale_down_idle_secs=2`、
  `scale_cooldown_secs=1`：活跃流触发 1→2 扩容，活跃流仍在时选中空闲扩容连接发 `GoAway{scale_down}`
  缩容回 1，缩容后 2 条并发 1 MiB echo 继续转发）与 QUIC 多公钥 pin（`server_public_key = [k1.pub, k2.pub]`
  两把均作 SPKI pin、第一把 k1 用于握手并派生 SNI、扩容新增连接仍用 k1，不做回退）。脚本只针对 Compio
  二进制（默认 `target-compio`，`PROFILE` 默认 `debug`），不覆盖 UDP/KCP/入口 PP/出口 PP v1/故障注入/
  弱网模拟/强杀后 60 s 重连等待；`tests/e2e_compio_quic_interop.sh`（需两套二进制）覆盖跨后端 QUIC 互通
  两个方向（Tokio 服务端 + Compio 客户端、Compio 服务端 + Tokio 客户端）：各为 QUIC 控制 + 2 条数据连接
  + 64 KiB/1 MiB/4 MiB echo，断言 zstd 与 ALPN/SNI 日志，并等待客户端「已建立」=2、「QUIC 已连接」=3、
  服务端「数据连接已绑定」=2 后再 echo（避免慢机假通过）；两个脚本均已纳入 CI `compio` job；`e2e_compio_quic.sh` 扩展 [5] 后本地连续 3 次全绿（约 22–23 s/次），评审尾帧修复与 `office-auto` 独立
  token 调整后已重跑通过（约 23 s）；互操作脚本本地两个方向实跑通过；Linux 本地未实跑，远端 CI 首跑为准；

## 2. 生成身份密钥与 token

```bash
./target/debug/srcp-server keygen --out keys/server-k1.key
./target/debug/srcp-server token
```

`keygen` 会同时写出：

- `keys/server-k1.key`：PKCS#8 PEM 私钥，用于握手签名与 QUIC 自签证书；
- `keys/server-k1.pub`：SPKI PEM 公钥，交给客户端；
- 终端打印 `key_id`（`SHA-256(SPKI)[0..16]` 的十六进制）。

`token` 会打印一个 `base64:...` 形式的 ≥32 字节 secret 及其 `token_id`。
把 secret 配到服务端 token 和客户端；`token_id` 仅用于排查，不需要配置。

## 3. 服务端配置

```toml
[server]
public_listen = "0.0.0.0"          # 公网隧道端口的默认绑定地址
stream_window_bytes = 262144       # 64 KiB–4 MiB
connection_window_bytes = 8388608  # 256 KiB–64 MiB
max_client_buffer_bytes = 33554432 # 1 MiB–1 GiB

[[server.identity]]
id = "k1"
key = "keys/server-k1.key"
listen_tcp = "0.0.0.0:7000"        # 控制 + 数据连接共用入口
# listen_kcp = "0.0.0.0:7001"      # 可选：KCP（UDP），不能与 QUIC 同地址
# listen_quic = "0.0.0.0:7002"     # 可选：QUIC（UDP），与 KCP 分开监听
# cert = "certs/server-k1.pem"     # 可选：外部证书；为空时用私钥自签

[[server.token]]
secret = "base64:..."              # keygen token 的输出
identity = "k1"
client_id = "office-a"             # 服务端权威的稳定客户端标识
users = ["alice"]
enabled = true

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "ssh"
proto = "tcp"
remote_port = 2222                 # 公网端口，服务端启动时预绑定

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "dns"
proto = "udp"
remote_port = 5353
udp_idle_timeout = 60              # 秒，1..=3600
udp_max_flows = 4096               # 每隧道并发访客映射
udp_max_datagram = 65507           # 单个业务 payload 上限
udp_queue_depth = 256              # 每流排队数据报数
udp_queue_bytes = 1048576          # 每流排队字节数
udp_rate_limit_pps = 0             # 每流入站包速率；0=不限

[server.pool]
max_data_connections_per_client = 16   # 1..=64

[server.kcp]                       # 可选；不写则用默认值
mtu = 1400                         # 576..=1500
nodelay = true
interval = 10                      # ms
resend = 2
no_congestion = false
send_window = 256
receive_window = 256
session_timeout_secs = 180
close_timeout_secs = 5
cookie = true                      # 无状态 cookie 可达性预认证（ADR-0021）；默认开
cookie_ttl_secs = 30               # cookie 有效期（秒），1..=600（不超过密钥保留窗口）
```

规则：

- 同一 `(client_id, user, name)` 只能出现一次；同一协议内 `remote_port` 唯一，
  TCP 与 UDP 可以复用同一个端口号；
- `user/name` 为 `[a-z0-9][a-z0-9_-]{0,31}`；
- token 的 `identity` 必须引用存在的 identity 别名；
- 隧道必须同时存在于 `[[server.tunnel]]` 与 token 的 `users[]` 中；
- 多个 identity 可复用同一个 `listen_tcp`，按 `Hello.key_id` 选择身份；
- 多个 identity 也可复用同一个 `listen_kcp`，按 `Hello.key_id` 选择身份（KCP 仅 Tokio；Compio 下 `listen_kcp` 由启动门禁拒绝）；
- 多个 identity 也可复用同一个 `listen_quic`，服务端按 SNI（`<key_id_hex>.srcp`）
  选择证书；共享 QUIC 端口时客户端必须发送匹配的 SNI，单 identity 端口可省略
  或使用任意 DNS 名（回退到唯一证书）；
- `listen_tcp` 与 `listen_kcp`/`listen_quic` 可以使用相同数字端口（TCP 与 UDP
  不同层）；KCP 与 QUIC 同为 UDP，配置加载阶段会拒绝同地址/同端口冲突；
- 三层容量必须满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer`；
  最终生效值逐项取客户端/服务端的较小值；
- QUIC/KCP 下服务端把 `max_data_connections_per_client` 截断到 16（ADR-0016/0020）；Compio 的 QUIC 同样截断，KCP 尚未接入 Compio。

## 4. 客户端配置

```toml
[client]
server = "203.0.113.10:7000"
transport = "quic"                # tcp（默认）| kcp | quic
server_public_key = "keys/server-k1.pub"
# 轮换时可写数组：TCP 按顺序尝试（当前公钥不被接受时回退到下一把）；
# QUIC 第一把用于 Hello.key_id 与默认 SNI，其余只用于证书 pin
# server_public_key = ["keys/server-k1.pub", "keys/server-k2.pub"]
# server_name = "203.0.113.10"     # 可选；默认 <key_id_hex>.srcp
# insecure = false                 # 仅开发：跳过 QUIC pin 与有效期校验
token = "base64:..."
data_connections = 4              # 1..=64，或 "auto"
max_frame = 16384                 # 1 KiB–64 KiB，最终取双方较小值
stream_window_bytes = 262144
connection_window_bytes = 8388608
max_buffer_bytes = 33554432
zstd = true

[client.kcp]                      # 可选；不写则用默认值；两端 MTU/窗口应一致
mtu = 1400
nodelay = true
interval = 10
resend = 2
no_congestion = false
send_window = 256
receive_window = 256
session_timeout_secs = 180
close_timeout_secs = 5

[client.pool]                     # 仅 data_connections = "auto" 时参与扩缩
min = 1
max = 8
scale_up_streams = 64
scale_up_queue_bytes = 4194304
scale_down_streams = 16
scale_down_idle_secs = 60
scale_cooldown_secs = 10

[[client.tunnel]]
user = "alice"
name = "ssh"
target = "127.0.0.1:22"           # 也接受 tcp://127.0.0.1:22
proxy_protocol = "off"            # off | v1 | v2

[[client.tunnel]]
user = "alice"
name = "dns"
target = "udp://127.0.0.1:53"     # scheme 决定 proto
proxy_protocol = "off"            # UDP 只允许 off | v2
udp_idle_timeout = 60
udp_max_datagram = 65507
```

- `data_connections` 会被服务端 `max_data_connections_per_client` 收敛；
  超出时客户端告警并使用服务端上限。QUIC 下客户端自身也把固定值与 `pool.max`
  截断到 16。
- `proxy_protocol` 是**每隧道**配置，默认 `off`。TCP 支持 v1/v2；
  UDP 只允许 `off`/`v2`，`v1` + UDP 在配置加载阶段直接失败。
- 开启 PP 后，TCP 在连接本地目标成功后、首条业务数据前写入一次 header；
  UDP 对**每个数据报**写入 PP v2 `Protocol::Datagram` header，header 与 payload
  必须在同一个 datagram 内。source 是访客地址，destination 是服务端下发的 `dst_addr`。
- `dst_addr` 是 best-effort：直连 + 具体 `bind` 时准确；通配绑定时可能是
  `0.0.0.0`/`::`；NAT/反代后是 NAT 后的地址。入口 PP 解析到 destination 时优先使用它。
- UDP 的 `udp_idle_timeout` 应不大于服务端值；任一端先到都会关闭映射。
- 客户端到目标方向按数据连接写队列背压，不额外做应用层丢包；服务端访客方向
  才使用 `udp_queue_depth`/`udp_queue_bytes` 的丢包队列。
- 需要 UDP 的具体目的 IP 时，把 `bind` 配成具体地址；没有 `public_addr` 配置项。

### QUIC 传输

Tokio 与 Compio 后端均支持 QUIC：Tokio 使用 `quinn 0.11.12`，Compio 使用 `compio-quic 0.8.2`（两者都基于
`quinn-proto 0.11.19`，但分属不同构建，各自只编译一条 QUIC 栈）。以下校验规则与传输参数对两种后端一致；
Compio 侧特有的能力边界与日志差异见「Compio 后端」一节。

```bash
# 可选：导出某个 identity 当前的自签证书（私钥不导出），并打印 SPKI pin
./target/debug/srcp-server cert gen --config server.toml --identity k1 --out certs/k1.pem
```

- 服务端启动时为每个 `listen_quic` identity 用身份私钥自签 X.509v3 证书（10 年，
  `notBefore` 提前 1 天）；每次重启证书序列号/签名会变，但 SPKI 不变，因此 pin 不变。
  配置 `identity.cert = "..."` 可改用外部 PEM 证书；证书公钥必须与 identity 私钥匹配，
  否则启动失败。
- 客户端 `server_public_key` 必填；pin 是 `SHA-256(SPKI)` 全 32 字节。校验顺序：
  TLS 握手 → SPKI pin → 有效期 → ALPN `srcp/1`；不校验证书链、SAN 或 hostname。
- `server_name` 缺省为 `<key_id_hex>.srcp`；共享 QUIC 端口必须使用该默认名，
  否则服务端找不到证书。单 identity 端口接受任意 SNI（包括自定义 DNS 名）。
- `insecure = true` 只跳过 pin 与有效期，仍会校验 ALPN 与应用层 `Hello/Auth`；
  启动打印警告，仅用于开发。
- 每条控制/数据连接各占一条 QUIC 连接 + 一条双向流；服务端拒绝第二条双向流或
  任何单向流。Tokio 下 UDP 仍走应用层 `Datagram` 帧，不使用 QUIC DATAGRAM；Compio 暂未接入
  UDP 目标转发。
- 传输参数：`max_idle_timeout` 60 s、keep-alive 关闭、连接窗口 40 MiB 基准
  （按应用层 `connection_window` 提升到 ≤64 MiB）、流窗口 32 MiB
  （按应用层 `stream_window` 提升）、`initial_mtu` 1200、0-RTT 关闭；TLS 握手超时 5 s，单 IP
  同时握手上限 16，已封禁 IP 在 TLS 前拒绝；pending 超过 128 时对新连接
  发 Retry 做地址验证。
- 客户端在进程内共享一个 `QuicConnector`（同一 `Endpoint`/`ClientConfig`），
  控制与数据连接复用 TLS session resumption 缓存；`quinn 0.11` 与 `compio-quic 0.8.2` 均不暴露
  QUIC 版本与是否命中 resumption，日志不输出这两项。
- QUIC 业务帧 `flags.bit1=0`（TLS 已加密）；zstd 仍可用。
- 服务端日志输出 QUIC 连接的对端、`conn_id`、identity、`key_id`、SNI 与 ALPN；客户端输出
  `conn_id`、`key_id`、SNI 与 ALPN；单条连接的 TLS/首流失败限频记录日志，不会让 accept 停摆。

### 入口 PROXY protocol

入口 PP 默认关闭；开启时必须配置非空 `[server] trusted_proxies`，否则启动失败。

```toml
[server]
trusted_proxies = ["10.0.0.0/8", "192.168.0.0/16"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "ssh-pp"
proto = "tcp"
remote_port = 2222                 # 直连端口
proxy_protocol = "v2"              # tcp: v1/v2；udp: 只允许 v2
proxy_protocol_port = 2223         # PP 独立端口；LB/反代应指向这里

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "dns-pp"
proto = "udp"
remote_port = 5353
proxy_protocol = "v2"
proxy_protocol_port = 5354
```

- `proxy_protocol_port` 存在时，`remote_port` 保持直连；不配置时 `remote_port`
  本身只接受 PP（该端口不能再直连）。
- TCP 最多读 536 B / 5 s；解析失败直接断开，不回落裸数据。UDP 按每个数据报独立
  解析，失败丢弃该报，不回退。
- 只有 socket 源地址命中 `trusted_proxies` 的连接才会被解析；否则直接关闭/丢弃。
- 入口 PP 的源地址用于映射与 `Open.src_addr`；UDP 回包仍发往 socket 对端
  （反代/LB），不会绕过反代直接发给声称的源地址。
- 同一端口混合模式（先探测首字节）未实现，避免首字节歧义与降级面。

## 5. 启动与验证

```bash
./target/debug/srcp-server --config server.toml
./target/debug/srcp-client --config client.toml

# 另一个终端
curl -v http://203.0.113.10:2222/
```

服务端启动时会先绑定全部 `[[server.tunnel]]` 端口；客户端注册前，公网连接会被
立即丢弃。客户端注册后，服务端按“活跃流最少 + 轮询”把新流分配到池中的连接。

## 6. P3/P4 已实现的协议点

- `Hello/HelloAck` 增加 `stream_window`、`connection_window`、`buffer_bytes`，
  逐项取 `min` 并校验 `max_frame ≤ stream ≤ connection ≤ buffer`；
- 控制连接 `Register`（分批、幂等、每客户端 128 条上限）；
- 数据连接池：固定 `N` 或 `auto`，每连接独立握手 + `Attach`；
- `attach_token` 为控制连接生命周期内的并发配额，连接关闭释放槽；
- 服务端按活跃流最少 + 轮询分配流；单连接故障只影响其上的流；
- 流级与连接级 `WindowUpdate`，三层容量握手；
- 接收侧执行流/连接窗口：`Data` 超出窗口即协议错误并断开；
- `buffer_bytes` 本地准入：服务端统计访客侧待写字节，客户端统计目标侧待写字节；
  跨连接共享配额，额度不足时暂停读取，额度随写出归还；
- 缩容 `GoAway{scale_down}`：服务端停止分配新流，排空或 30 s 后关闭；
- TCP 出口 PROXY protocol v1/v2（`proxy-header`，运行时无关）；
- UDP 转发：`Datagram` 分片/重组、每访客源地址映射、服务端访客→隧道方向的
  每流双上限队列、`buffer_bytes` 本地准入、`udp_idle_timeout` 回收、`udp_max_flows` 限流；
- UDP 出口 PP v2（每报一个 header，header + payload 同包）；
- 入口 PP：TCP v1/v2 独立端口、UDP v2 每报解析，强制 `trusted_proxies`，
  解析失败即断开/丢包；
- 服务端 `dst_addr` 默认取 accepted `local_addr()`，UDP 取 socket local；
  入口 PP 解析到 destination 时优先使用；
- 控制连接断开后按 1 s → 60 s 指数退避（±20% 抖动）重连并重新 `Register`；
- 每条数据连接槽独立按 1 s → 60 s 指数退避（±20% 抖动）重连；稳定运行 10 s
  后重置退避，`GoAway{scale_down}` 与主动关闭不重试；
- 握手/Attach 失败按 CIDR 前缀（IPv4 /24、IPv6 /64）聚合的令牌桶限速：容量 10、约 6 s 恢复 1 个、
  耗尽后临时封禁 30 s（IPv4-mapped 先归一化）；全局 1024、单 IP 16 个并发半开握手槽；
- TCP 流 300 s 无双向数据发送 `Close{RST, idle_timeout}`；
- 数据连接与流日志带 `conn_id`/`stream_id`，QUIC 控制连接额外带
  `conn_id`/`key_id`，便于池化后排障；
- QUIC 控制/数据连接：每条连接独立 TLS 1.3 + 四帧握手，随后控制首帧 `Register`、
  数据首帧 `Attach`；服务端只接受首条双向流；
- QUIC 证书由 identity 私钥自签，客户端按 SPKI pin + 有效期校验，跳过
  SAN/hostname；共享端口按 SNI 选证书，单 identity 端口未知 SNI 回退唯一证书；
- QUIC 池与 TCP 共用 `auto` 扩缩策略，客户端与服务端都把上限收敛到 16；
  服务端在 `Session` 上强制该上限，不依赖客户端遵守 ack；
- TLS/ALPN/pin/首流失败计入与 TCP 相同的每 IP 失败限速；已封禁 IP 在 TLS 前
  拒绝，单 IP 同时握手上限 16，避免半开连接占满全局槽位；
- QUIC 重启后客户端按退避重连控制连接并重建数据连接池（E2E 覆盖）；
- KCP 控制/数据连接共用一个客户端 UDP socket，服务端按 `(peer, conv)` 路由；
  控制连接首帧 `Register`、数据连接首帧 `Attach`，与 TCP 完全相同；
- KCP 新会话只接受首个 `PUSH(sn=0)`，默认先回无状态 cookie 挑战（mux 级 `cmd=90`）、
  客户端回显验证通过后才建会话（ADR-0021），阻断为不可达源分配会话与缓冲；建会话
  前执行 IP 预认证；全局 4096、单 IP 64 个 session，accept 队列 256；
- `[server.kcp] cookie=false` 可关闭 cookie（回到首包即建会话），但**关闭即不防会话
  耗尽**，仅建议可信网络使用；cookie 密钥当前为进程内随机密钥（重启后全部重新挑战），
  持久化密钥文件（多实例共享）留作后续；
- KCP 单会话内存有界（接收通道、写队列与分片重组预算合计约 2–3 MB 量级），全局
  4096 会话上限决定理论天花板；cookie 阻断不可达源分配是主要缓解，可达源洪泛受
  单 IP 64 上限与 KCP 握手配额约束；
- KCP 池与 QUIC 一样收敛到 16；日志带 `conv`、`peer`、`local`、`identity`/`key_id`；
- KCP 不启用内置 AES/FEC，业务帧仍由应用层 AEAD 保护；MTU 1400、窗口 256、
  `nodelay(10 ms, resend=2)`；
- KCP 与 QUIC 同为 UDP，配置阶段拒绝同地址/同端口冲突；同一 KCP 地址的多个
  identity 自动合并，按 `Hello.key_id` 选身份；
- KCP 重启后客户端按退避重连控制连接并重建数据连接池（E2E 覆盖；有 Ping 时约 30–90 s，完全静默时最长 180 s）。

> 范围说明：以上 TCP 条目对 Tokio/Compio 两种后端均成立；QUIC 条目对 Tokio（`quinn 0.11.12`）与 Compio（`compio-quic 0.8.2`）均成立；KCP 条目仅 Tokio（Compio KCP 属 P6）。Compio 后端的能力细节与差异见前文「Compio 后端」；Compio 暂不提供 UDP 目标转发与 KCP。

## 7. P4 明确限制

- Tokio 后端支持 TCP/KCP/QUIC；Compio 后端支持 TCP 与 QUIC（P5 完成），Compio 的 KCP 属 P6；
  Compio 侧 UDP 目标转发仍未接入；
- 两种后端的 QUIC 同源限制：服务端进程被强杀时不会发送 `CONNECTION_CLOSE`，客户端要等
  `max_idle_timeout` 60 s 才把控制连接判死，因此强杀后的 QUIC 重连明显慢于 TCP；Ctrl+C 优雅关闭时
  端点立即 `close`、客户端约 1–2 s 感知并重连（`GoAway{normal}` 仅 best-effort、在途流不保证排空）；
  `quinn 0.11` 与 `compio-quic 0.8.2` 均不暴露 QUIC 版本与 session resumption 命中状态，日志无法记录；
- **QUIC 预认证失败记账的已知风险（两种后端同源，沿用 P3 未改）**：TLS/ALPN/pin/首流失败经失败回调
  直接进入按 CIDR 前缀聚合的限速封禁桶（IPv4 /24、IPv6 /64，10 令牌 → 30 s），已封禁 IP 在 TLS 前拒绝。
  UDP 来源可伪造，离路径攻击者可伪造受害者 /24 内约 10 个 Initial/畸形握手触发封禁；配错 pin 的客户端
  反复失败也可能连坐同网段。这与「预认证失败不记账」原则冲突，记录为已知风险；后续可改为仅地址验证后/
  认证后失败计数、独立限速桶或不对未验证来源记账；
- KCP 没有 FIN：客户端异常消失时服务端靠 90 s 应用层空闲、180 s
  `session_timeout`，或发送侧 12 次重传后的 dead-link 释放；正常 `Drop` 也只做
  本地 flush，对端不会立即收到关闭。
  `kcp 0.5.3` 不暴露 RTT/重传计数，日志只有 `conv` 与收发错误；
- KCP 无 FEC，弱网只依赖 ARQ 重传；KCP 头（conv/sn/长度）在 UDP 上可见，
  业务数据由应用层 AEAD 保护；
- 入口 PP 仍只服务于 TCP/UDP 公网入口，与隧道传输无关；同端口混合探测未实现；
- UDP 不保证可靠：服务端队列满、映射超限、PP 解析失败都会丢整个数据报；
  客户端目标→隧道方向由数据连接写队列背压，突发时表现为内核丢包；
  隧道本身可靠有序，因此未丢包时数据报顺序不会反转；
- 只有服务端访客→隧道方向的队列有字节上限；反向与客户端方向只有固定深度
  通道 + `buffer_bytes` 准入，没有每流字节上限；
- 每流字节/包/丢弃计数已实现，但只输出为 stderr 文本：服务端每 60 s 一条
  隧道级统计，有丢弃的流在关闭时各一条；没有指标面，跨进程聚合需外部采集；
- 分片重组按每会话 8 MiB 预算兜底（`MAX_REASSEMBLY_BYTES`），超出时丢弃
  该数据报残片，并在数据连接关闭时输出丢弃数；
- `buffer_bytes` 已按接收侧排队字节执行；它不替代流窗口/连接窗口，也不统计
  发送方已入队但尚未被对端消费的在途字节；
- 控制连接重连会重建数据连接池；数据连接槽也会独立退避重连，但 **v1 不恢复已建流**，
  失败的连接上的访客流会断开；
- 没有指标/管理面；日志为 stderr 文本，已带 `conn_id`/`stream_id`；
- **Compio 后端实现 TCP + QUIC（P5 完成）**：TCP 侧控制连接、固定 `N`/`auto` 数据连接池、
  TCP 隧道双向转发、握手/`Attach` 失败限速、入口/出口 PROXY protocol v1/v2、
  TCP 多公钥轮换回退、服务端 Ctrl+C 优雅关闭与 `GoAway{scale_down}` 排空已对齐；
  QUIC 侧控制连接、固定 `N`/`auto` 数据连接池（池上限 16）、自签证书 + SPKI pin/有效期、
  ALPN `srcp/1`、多 identity 按 SNI 共用端口、TCP 目标转发与出口 PP v1/v2、同一 `Limiter`
  失败限速、`GoAway`/优雅关闭/退避已接入；多公钥在 QUIC 下仅第一把用于握手身份、其余仅作 pin。
  仍缺：Compio UDP 目标转发（Compio UDP 整体未接入；服务端跳过 UDP 隧道，客户端对 `udp://`
  目标的 `Open` 回 `BadProto`）与 KCP（P6；`listen_kcp`/`transport = "kcp"` 启动门禁拒绝）；
  Compio QUIC 不输出 QUIC 版本与 resumption 命中日志；强杀服务端后客户端仍要等 60 s 空闲超时
  才判死控制连接；Ctrl+C 优雅关闭时端点立即关闭、客户端约 1–2 s 感知并重连，但 `GoAway{normal}` 仅
  best-effort、在途流不保证排空；
- Compio QUIC 的 E2E 未覆盖：入口 PP（用于 TCP/UDP 隧道，QUIC 传输无需它）、出口 PP v1、KCP/UDP、
  故障注入/弱网模拟、强杀后 60 s 重连等待、多 identity 共享端口下的未知 SNI 负例（仅 transport 单测覆盖）、
  并发流争用大流控、连接迁移；Linux 本地未跑，远端 CI 首跑为准；
- `compio-quic 0.8.2` 库层限制：从未建立过连接的 `Endpoint` 在最后一个用户句柄 `Drop` 后不会主动唤醒
  worker 回收 UDP socket（直到有包到达或 runtime 结束）；服务端/客户端长驻进程每 Runtime 只建一次
  endpoint，不受影响；同一 Runtime 内反复 bind→drop 释放端口需显式 `shutdown`（当前未暴露）；
- Compio 的 QUIC accept 结果队列为无界 mpsc（Tokio 为 `bounded(64)`）：pending 256/16 只约束握手进行中
  的连接，服务端 accept 循环及时消费，无实际堆积风险。

## 8. 安全注意

- token secret 至少 32 字节，必须高熵；`token_id` 是公开指纹，可由 secret 离线枚举，
  低熵 secret 会暴露；
- 私钥与 token 文件必须限制权限、禁止进入日志；`Debug` 已对 secret 脱敏；
- token 或身份私钥泄露都不能解密历史 TCP/KCP 流量（会话密钥来自临时 X25519），
  但 token 泄露可冒充客户端、私钥泄露可冒充服务端，需轮换/吊销；
- QUIC 的认证不依赖证书链，只依赖客户端配置的 SPKI pin + 应用层 `sig_s`（Tokio 与 Compio 校验规则一致）；
  轮换 identity 私钥时，必须先给所有客户端分发新 `server_public_key`，再切服务端；
  TCP 客户端可先配置 `[old, new]`，服务端切到 new 后客户端按顺序回退、无需重启；
  pin 配错会直接握手失败，`insecure` 只用于开发且会打印警告；
- QUIC 传输层 TLS/ALPN/pin/首流失败的预认证记账会把来源 IP 计入按 /24、/64 聚合的封禁桶（见第 7 节
  已知风险）：UDP 源可伪造，公网部署需知悉存在被离路径利用误封同网段的可能；生产环境必须保证 pin
  配置正确，避免客户端配置错误反复失败连坐同网段；
- `HandshakeError` 不签名、不加密，仅用于诊断；客户端不得据此做安全判断或自动降级；
- 入口 PP 只应在可信反代/LB 之后开启；`trusted_proxies` 为空会启动失败，
  不要把它当作可选装饰；
- PP header 是明文、可伪造的；不要对公网直连端口开启入口 PP。
