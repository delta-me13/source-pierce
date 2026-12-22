# ADR-0016：QUIC 凭据、加密边界与流映射

- 状态：已接受（2026-11-21：SPKI pin + 有效期、跳过 SAN/hostname、同协议不同 identity 可共端口、池 A、身份密钥/token、四帧握手；2026-11-26 定稿 P3 实施参数：quinn 0.11 + rustls 0.23、身份私钥自签证书、传输参数与池上限；2026-11-27 P3 实现记录；2026-12-22 追加 P5 Compio QUIC 实施记录与评审注记）
- 日期：2026-11-19（2026-11-21 修订）
- 关联：ADR-0005、ADR-0008、ADR-0011、ADR-0019

## 背景

ADR-005 把 QUIC 定为双运行时支持最完整的传输，ADR-008 写“QUIC 可依赖 TLS”，但同一份 ADR 又用“PSK 避免证书管理”作为整体理由——两者矛盾。QUIC 强制 TLS 1.3，而 `rustls` 不提供 external PSK 接口，所以 QUIC 必然需要证书或 pinning。ADR-0019 已确定多身份密钥 + 每客户端 token：客户端只需服务端公钥 + token。本 ADR 回答 QUIC 侧的两个问题：TLS 之上是否还要应用层 AEAD；以及数据连接如何映射（选 A：每条数据连接一条 QUIC 连接；B 留作 v2）。

## 决策

1. **传输层用 TLS 证书，不用 PSK**：每个服务端 identity 用 ADR-0019 的密钥对生成一张自签证书（`srcp-server cert gen` 可显式生成），默认有效期 10 年。客户端配置 `server_public_key`（可多个，用于轮换），证书校验规则为：
   - **校验 SPKI pin**：对证书的 `SubjectPublicKeyInfo` 做 SHA-256，必须命中客户端配置的公钥指纹；
   - **校验证书有效期**：`notBefore ≤ now ≤ notAfter`，允许少量时钟偏差；
   - **跳过证书链与 SAN/hostname**：自签证书没有 CA，客户端不要求 SAN 匹配连接地址，也不做 hostname verification；
   - `server_name` 可选：有则用作 TLS SNI；没有则用连接地址或由 `key_id` 派生的 `<key_id_hex>.srcp`。SNI 只用于**选择证书/identity**，不用于认证；
   - `insecure = true` 跳过 pin 与有效期校验，仅开发模式，启动时 `warn`。
   - 多 identity 分别对应不同客户端/租户；一个客户端固定使用其中一个 identity 的公钥 + token（ADR-0019）。

   > 术语：**SPKI** 是证书里公钥的 DER 结构，pin 是 `SHA-256(SPKI)`；**SAN** 是证书中的 DNS/IP 备用名列表，**hostname verification** 用它比对连接目标；**SNI** 是 TLS ClientHello 中的目标名，用于服务端选证书/虚拟主机，本身不认证；**validity** 是证书的 `notBefore/notAfter` 有效期。
2. **ALPN 固定为 `srcp/1`**，与线协议主版本绑定；未来不兼容升级用 `srcp/2` 并列监听。
3. **客户端身份在 TLS 之后的应用层完成**：复用 ADR-0011 的 `Hello/HelloAck/Auth/AuthAck` 四帧握手（QUIC 上仍跑一遍）；`Auth{mac_c}` 用客户端 token 认证，`client_id` 由 token 得到，不出现于帧中。v1 不使用客户端证书。服务端据此绑定 `client_id` 与隧道注册（ADR-0014、ADR-0019）。
4. **QUIC 不额外加应用层 AEAD**：TLS 1.3 提供密钥，QUIC 的包保护已对每个包做 AEAD，再套一层是双加密，CPU 没有收益。业务帧 `flags.bit1=0`；帧头与 payload 的完整性由 QUIC 包保护覆盖。应用层握手仍执行：`sig_s` 用服务端身份私钥做端到端签名（TLS 证书只证明 TLS 对端），`mac_c` 用客户端 token 认证；QUIC 不发送应用层 ECDH 公钥，也不派生应用层会话密钥（2026-11-20 决策 A）。
5. **连接与流映射（v1 方案 A，2026-11-20 确认）**：**每条数据连接 = 一条独立 QUIC 连接 + 一条双向流**；控制连接另开一条独立 QUIC 连接。因此 `N` 条数据连接 = `N` 条 QUIC 连接 + 1 条控制连接。多 identity 时，每条 QUIC 连接还必须与其 `key_id` 对应的证书/私钥一致。
   - 每条 QUIC 连接独立完成 TLS 1.3 与应用层 `Hello/HelloAck/Auth/AuthAck`，随后该连接上第一条业务帧为 `Attach`；
   - `stream_id`、`Ping/Pong`、`GoAway`、流控均以“数据连接”为作用域，与 TCP/KCP 的连接池语义一致；
   - 故障隔离与 ADR-0014 一致：一条 QUIC 连接断开只 RST 其上的流；
   - 不把每条隧道流映射为独立 QUIC 流；应用层 `stream_id` 已做多路复用；
   - 代价是 `N` 次 TLS + `N` 次应用层握手；用 TLS session resumption（仍为 1-RTT，0-RTT 关闭）降低重复握手成本；
   - **B 方案**（一条 QUIC 连接承载 `N` 条双向流，每条流作为一条数据连接）记录为 **v2 候选**：只在“大量连接、频繁扩缩”场景有明显收益（省 TLS 握手、利用 QUIC 原生多流），但需要重新定义 `Attach`、`Ping`、`GoAway`、`stream_id` 的作用域并处理双层层多路复用。v1 不采用；届时新增 ADR，不直接改写本条。
6. **入口模式（2026-11-21 修订，按 frp 式 per-identity 配置）**：
   - 每个 `[[server.identity]]` 可以分别配置 `listen_tcp` / `listen_kcp` / `listen_quic`，同一个 identity 可同时启用三种协议；不要求三个都配。
   - 服务端按 `(transport, address)` 自动分组：**不同 identity 对同一协议声明相同地址时，共享同一个监听器**。TCP/KCP 由应用层 `Hello.key_id` 选 identity；QUIC 由 TLS SNI 选证书，客户端默认发 `<key_id_hex>.srcp`。
   - 同一 identity 对同一 transport 只能声明一个地址；不同 identity 共享同一 `(transport, address)` 是合法的。共享 QUIC 端口必须带 SNI，无 SNI 拒绝；只有一个 identity 的 QUIC 端口可省略 SNI。
   - **不同协议分开监听**：TCP / KCP / QUIC 各自独立；TCP 与 KCP/QUIC 可以使用相同数字端口（TCP 与 UDP 是不同传输层），但 **KCP 与 QUIC 同为 UDP，不能使用同一 UDP 地址**。
   - 端口冲突在启动期校验并 fail fast。

7. **0-RTT 默认关闭**：重放风险与应用层幂等成本不匹配收益；v2 评估。
8. **连接迁移允许**：QUIC 原生支持，但 `src_addr` 在 `Open` 时固定，迁移不改变已建流的真实 IP 记录；新流使用迁移后的地址。
9. **依赖版本与构建边界**：`quinn` 与 `compio-quic` 均基于 `quinn-proto`，但版本线不同步（compio-quic 当前为 0.9.0-beta.1，compio 0.19 内部依赖 0.8.x）。两者分属**不同构建**（ADR-0017），不能在同一进程内共存，各自封装；在 CI 中锁定可编译的版本组合并加升级闸门。

   > 2026-12-22 P5 实施注：实际直接依赖并精确锁定稳定版 `compio-quic 0.8.2`（`default-features = false, features = ["ring"]`），`Cargo.lock` 中与 Tokio 的 `quinn 0.11.12` 同解析到 `quinn-proto 0.11.19`；上句关于 0.9.0-beta.1 / 0.8.x 的估计已被实施取代，详见「P5 Compio QUIC 实施记录」。

## P3 实施参数（2026-11-26 定稿）

以下把“QUIC 参数待细化”落成可实现的具体值；P3 实现以此为准，改动需新开 ADR 或在此追加日期。

1. **依赖与版本**：`quinn = "0.11.12"`（启用 `runtime-tokio`、`rustls-ring`；关闭 `platform-verifier`、`bloom`）、`rustls = "0.23"`。证书生成 `rcgen = "0.14"` 只用于 `cert gen` 与启动期自签，不进 `srcp-core`。全部版本写入 `Cargo.lock`；升级 QUIC 栈视为独立变更，必须重跑 QUIC E2E。
2. **证书与私钥**：直接复用 identity 的 ECDSA P-256 私钥（PKCS#8），在内存里生成自签 X.509v3，签名算法 `ecdsa_secp256r1_sha256`，有效期 10 年，`notBefore` 提前 1 天抵消时钟偏差；SAN 可选、只服务 SNI 可读性，不参与校验。启动时按需生成，同一 identity 反复重启生成的证书不同，但 SPKI 不变，pin 不受影响。`srcp-server cert gen --identity <alias> --out <cert.pem>` 只导出证书供检查或给其他 QUIC 栈使用，私钥不导出。
   - SPKI pin = `SHA-256(SPKI)` 全 32 字节；`key_id` 仍是同一哈希的前 16 字节，客户端可交叉校验。
   - 轮换 = 更换 identity 私钥；客户端先分发新 `server_public_key`，再切服务端。
3. **客户端校验顺序**：TLS 握手 → SPKI pin → 有效期 → ALPN。`server_public_key` 必填，支持单路径或数组；`server_name` 可选，缺省用 `<key_id_hex>.srcp`；`insecure = true` 仅开发模式，启动打印警告并同时跳过 pin 与有效期。
4. **ALPN**：固定 `srcp/1`，与线协议主版本绑定。
5. **流映射与首帧**：每条 QUIC 连接由客户端先开一条双向流，随后立刻跑应用层四帧握手；控制连接第一帧必须是 `Register`，数据连接第一帧必须是 `Attach`。服务端只接受第一条双向流；出现第二条双向流、任何单向流或非首帧乱序即协议错误并关闭整条连接。**不使用 QUIC DATAGRAM 扩展**：UDP 目标仍走 `Datagram` 帧，与 TCP/KCP 完全一致。
6. **传输参数**：

   | 参数 | 取值 | 理由 |
   |---|---|---|
   | `max_idle_timeout` | 60 s | 大于应用层 45 s 判死（UDP 15 s `Ping` × 3），避免传输先断而掩盖应用层诊断 |
   | `keep_alive_interval` | 关闭 | 应用层 `Ping` 已保活，避免双份心跳 |
   | `max_concurrent_bidi_streams` | 1（服务端下发） | 一条 QUIC 连接 = 一条数据连接 |
   | `max_concurrent_uni_streams` | 0 | 不使用单向流 |
   | `initial_max_data` / `send_window` | 40 MiB 基准，按应用层 `connection_window` 提升（≤64 MiB） | 高于默认应用层窗口，保证传输层不先于应用层成为瓶颈 |
   | `initial_max_stream_data_{bidi_local,bidi_remote}` | 32 MiB | 单流承载整条数据连接 |
   | QUIC DATAGRAM | 关闭 | 业务 UDP 走 `Datagram` 帧，保持三传输一致 |
   | `initial_mtu` | 1200 | 保守默认，避免路径 MTU 问题 |
   | 0-RTT / 连接迁移 | 关闭 / 允许 | 重放风险；迁移后新流用新地址（第 8 条） |
   | TLS session resumption | 启用（内存缓存，1-RTT） | 摊薄池内重复握手；0-RTT 仍关闭 |

   传输窗口必须 ≥ 协商后的应用层 `connection_window`：应用层三层窗口仍是内存与公平性的权威，QUIC 窗口只作为“不要卡住”的下限。

7. **池与容量**：QUIC 下 `data_connections` 默认 `1..=8`、上限 16；每条数据连接 = 1 条 QUIC 连接 + 1 条双向流 + 1 次 TLS + 1 次应用层握手。`max_data_connections_per_client` 在 QUIC 构建内截断到 16。`auto` 扩缩策略、阈值与 TCP 共用。
8. **失败与限速**：TLS/ALPN/pin/有效期失败、应用层握手失败、`Attach` 失败都计入与 TCP 相同的 `Limiter`（按 CIDR 前缀聚合的令牌桶：IPv4 /24、IPv6 /64，容量 10、约 6 s 恢复 1 个、耗尽后封禁 30 s，IPv4-mapped 先归一化为 IPv4；实现见 `srcp-server::limiter`；2026-12-22 按实际实现更正，原「10 次/IP → 30 s」表述不准确）；`GoAway` 语义不变。对端 `application_close` 按错误码映射为 `Retired`/`Failed`：缩容类不重连，其余按槽位退避重建，不重试同一条连接。该记账策略的已知风险见「P5 Compio QUIC 实施记录」第 12 条。
9. **日志**：QUIC 连接建立时输出对端、`conn_id`、identity、`key_id`、SNI、ALPN；QUIC 版本与是否命中 session resumption 未输出（`quinn 0.11` 不暴露）；关闭原因通过连接错误文本体现，不新增指标面。
10. **P3 范围**：完成 Tokio + QUIC 的控制连接、数据连接池、TCP 与 UDP 目标转发、出口 PP 注入；入口 PP 不变（公网入口仍是 TCP/UDP 监听，与隧道传输无关）。KCP 属 P4。

## 理由

- 自签 + SPKI pin 在“无公网域名、无 ACME”的自托管工具里是最低运维成本的方案，同时保留对中间人的防护。
- 客户端只配置服务端公钥（可多个）即可匹配多 identity；轮换时先分发新公钥，再切换服务端证书，不需要 CA。
- 每条数据连接一条 QUIC 连接，使 TCP/KCP/QUIC 共用同一套“数据连接 + Attach + stream_id”语义，P0–P4 的 codec 与连接池测试资产可以直接复用；代价是 QUIC 侧的握手次数与连接数随池大小线性增长。
- B 方案保留给“大量连接、频繁扩缩”的 v2 场景：届时应先有实测数据证明握手成本是瓶颈，再承担双层层多路复用的协议复杂度。
- 明确 0-RTT 与流映射的取舍，避免实现者在 P3 临时发挥。

## 后果

- 客户端多一个必填项 `server_public_key`（或公钥集）；缺失时启动失败（而不是静默跳过校验）。QUIC 的 `server_name` 可选：单 identity 端口可用地址，共享端口默认用 `<key_id_hex>.srcp`；证书只校验 SPKI pin + 有效期，不校验 SAN/hostname。
- 跳过 SAN/hostname 意味着不再校验“连接地址是否属于该证书”，安全性完全依赖 SPKI pin + 应用层 `sig_s`；同一公钥若被多个租户复用，无法靠 SAN 区分，必须保证一个 identity 一把密钥。证书有效期检查依赖本机时钟，时钟错误会导致误拒。
- 多 identity 可以各自用独立端口，也可以对同一协议声明相同地址由服务端自动合并；QUIC 合并时按 SNI 选证书，TCP/KCP 按 `key_id` 选身份。证书与 token 都要有轮换流程，客户端先更新公钥集。
- QUIC 业务帧不走应用层 AEAD：`flags.bit1=0`，省掉 nonce/tag 与一次 AEAD 计算；代价是帧头没有独立的 AAD 绑定，完整性依赖 QUIC 包保护（密钥来自 TLS 1.3）。当前部署中 QUIC 是端到端的，因此这是可接受的。
- 若未来在 QUIC 终止点加入反代（TLS 在中间终止），端到端机密性消失；`sig_s` 仍能验证源站，但数据对终止点可见，必须重新评估是否恢复应用层 AEAD；不能默认“有 TLS 就安全”。
- QUIC 池采用 A 后，`N` 条数据连接意味着 `N` 条 QUIC 连接 + 1 条控制连接；服务端连接数、文件描述符与每连接状态随 `N` 增长，默认 `1..=8`、上限 16 是必要约束。
- TLS session resumption 可以摊薄重复握手，但每条数据连接仍需应用层 `Auth` 与 `Attach`；0-RTT 保持关闭，避免握手重放。
- B 方案（单连接多流）不提供灰度开关；若 v2 采用，必须新增 ADR 并明确其与 `Attach`/`Ping`/`GoAway` 的语义差异。
- `compio-quic` beta 状态是已知风险：P5 前需评估是否锁定到 compio 内置版本，或推迟 P5。（2026-12-22 实施注：实际选用稳定版 `compio-quic 0.8.2` 并精确锁定，见「P5 Compio QUIC 实施记录」。）
- QUIC 与 TCP 的认证路径不同（TLS + 应用层 `sig_s`/`mac_c` vs 纯应用层 `sig_s`/`mac_c`），排障文档需分别说明。

## 备选方案

- **QUIC 也走 PSK**：`rustls` 无 external PSK API，需要自研 TLS 扩展或换 TLS 栈，成本远超收益；否决。
- **公开 CA 证书 + 域名**：运维门槛高（域名、ACME、续期），与自托管定位不符；作为可选部署方式保留，不作为默认。
- **TLS 上强制应用层 AEAD**：安全上更保守，但 CPU 翻倍且无实际威胁模型支撑；否决为默认，保留开关。
- **B：一条 QUIC 连接承载 `N` 条双向流，每条流作为一条数据连接**：省 TLS 握手、利用 QUIC 原生多流，适合大量连接与频繁扩缩；但连接级故障/拥塞影响全部流，且要重定义 `Attach`/`Ping`/`GoAway`/`stream_id` 作用域。v1 不采用，作为 v2 候选保留。

## P3 实现记录（2026-11-27）

P3 已按上述参数落地，以下记录实现时的具体选择与已知偏差：

1. **依赖**：`quinn 0.11.12` + `rustls 0.23.46`（ring）；证书生成用 `rcgen 0.14.10`（只进 `srcp-server`），客户端解析证书用 `x509-cert 0.3.1`（只进 `srcp-transport`）。`quinn` 关闭 `platform-verifier` 与 `bloom`。
2. **流映射**：客户端 `connect` 后立刻 `open_bi`，第一帧（`Hello`）同时充当该流的首个 STREAM 帧；服务端为每条 `Incoming` 并发完成 TLS（5 s 超时）与首条双向流（10 s 超时）后再放入接收队列，慢连接不会阻塞其他新连接。`accept` 只把监听器关闭视为错误，单条连接的 TLS/首流失败记录限频日志并跳过。首条流之后若再出现双向流，后台守卫任务以应用错误码 2 关闭整条连接；单向流由 `max_concurrent_uni_streams=0` 阻断。
3. **证书**：启动期为每个 `listen_quic` identity 生成自签证书（10 年、`notBefore` 提前 1 天）。`srcp-server cert gen --config <toml> --identity <alias> --out <pem>` 导出 PEM 并打印 SNI 与 pin；私钥不导出。`identity.cert` 可选：配置后从该 PEM 读取外部证书，私钥仍用 identity 私钥，启动时由 rustls 校验二者匹配（SPKI 不一致会启动失败）；为空时自签。
4. **客户端公钥集合**：`server_public_key` 支持单个路径或数组；第一把用于 `Hello.key_id` 与默认 SNI，所有公钥都作为允许的 pin。这样轮换时可以先分发新公钥，再切服务端。单 identity 端口对未知 SNI 回退到唯一证书，因此 `server_name` 可配置任意 DNS 名；共享端口仍要求 `<key_id_hex>.srcp`，未知 SNI 直接拒绝。
5. **失败限速**：`bind_quic_server_with` 在创建监听器时注入失败回调；QUIC TLS/ALPN/pin/首流失败在后台握手任务里把对端 IP 交给服务端 `Limiter`，计入与 TCP 共享的按 CIDR 前缀（IPv4 /24、IPv6 /64）聚合令牌桶（容量 10、约 6 s 恢复 1 个、耗尽后封禁 30 s；2026-12-22 按实现更正，原「10 次/IP → 30 s」不准确）。`bind_quic_server_with_admission` 另在 TLS 之前按来源 IP 做准入：已封禁 IP 直接 `refuse`，不会消耗 TLS/首流槽位。单 IP 同时握手上限 16，全局 256；应用层握手与 `Attach` 失败沿用原有路径。
6. **池上限**：服务端在 QUIC 控制连接返回的 `RegisterAck.max_data_connections` 截断到 16，并把该值写入 `Session.max_data_connections` 强制生效；客户端在 `transport=quic` 时同时截断 `data_connections` 与 `pool.max` 到 16，并告警。
7. **连接复用**：客户端在 `serve` 期创建一个 `QuicConnector`（共享 `Endpoint` + `ClientConfig`），控制连接与所有数据连接复用它，因此 rustls 的 TLS 1.3 session resumption 缓存可以跨连接命中。服务端仍按每条连接独立完成 TLS。客户端日志输出 `conn_id`/`key_id`/SNI/ALPN。**偏差**：`quinn 0.11` 未暴露 QUIC 版本与 session resumption 命中状态，因此这两项不写日志。
8. **0-RTT**：客户端从不调用 `into_0rtt()`，即 0-RTT 关闭；保持 1-RTT。keep-alive 关闭，靠应用层 `Ping`。
9. **验证**：`srcp-transport` 单元测试覆盖 QUIC 双向流、错误 pin 后监听器继续服务、`insecure` 跳过 pin、单 identity 自定义 SNI、共享端口 SNI 选证书/未知 SNI 拒绝、共享 `QuicConnector` 连续建连；`tests/e2e.sh` 覆盖 QUIC 控制 + 2 数据连接、TCP 4 MiB、UDP 1/1000/60000 B、出口 PP v2、服务端重启重连，以及两个 identity 共享 QUIC 端口。

## P3 审计修复（2026-11-27）

验收审计发现并修复以下问题，未改变线协议：

1. **单条坏连接不再阻塞监听**：`QuicListener::accept` 跳过 per-connection TLS/首流失败（限频日志），服务端不再把这类错误当成监听器级错误做 200 ms 退避。
2. **预认证资源上限**：TLS 握手 5 s 超时；同一 IP 同时握手上限 16；已封禁 IP 在 TLS 前由 `admit` 回调拒绝；全局 pending 为 256，pending 超过 128 时对新连接发 Retry 做地址验证。
3. **session resumption 真正生效**：客户端共享 `QuicConnector`；数据连接复用同一 `Endpoint`/`ClientConfig`。
4. **服务端强制 16 条池上限**：`Session.max_data_connections` 使用与 `RegisterAck` 相同的截断值，不再只依赖客户端遵守。
5. **单 identity 自定义 SNI**：`SniResolver` 对未知 SNI 回退唯一证书；共享端口行为不变。
6. **TCP `Stream::local_addr`**：改用 accepted socket 的实际本地地址，而不是监听器通配地址。
7. **窗口对齐**：QUIC 传输窗口不再固定 40 MiB，而是按应用层协商值取 `max(配置, 40 MiB)`，保证传输窗口 ≥ 应用层 `connection_window`（上限 64 MiB）。

## P5 Compio QUIC 实施记录（2026-12-22）

P5 第二步把 QUIC 接入 Compio 后端，作为独立构建与 Tokio + QUIC 并存（ADR-0017）。上文决策与 P3 参数继续适用；以下记录 Compio 侧的具体落地、与 P3 的差异和已知限制。

1. **依赖与版本锁定**：`srcp-transport` **直接依赖**并精确锁定 `compio-quic = { version = "=0.8.2", default-features = false, features = ["ring"], optional = true }`，仅由 `compio-backend` 启用；`quic` feature 只保留运行时无关公共依赖（`rustls`、`x509-cert`、`ring`），`tokio-backend` 引入 `quinn`、`compio-backend` 引入 `compio-quic`，同一构建只编译一条 QUIC 栈。实现位于 `srcp-transport/src/compio/quic.rs`，直接 `use compio_quic::…`，不额外包一层 crate，也不把 `quinn-proto` 列为直接依赖（相关类型经 `compio_quic` 再导出）。`Cargo.lock` 锁定 `compio-quic 0.8.2`、`compio 0.19.2`、`compio-driver 0.12.5`；`compio-quic 0.8.2` 的清单要求 `quinn-proto ^0.11.13`，与 `quinn 0.11.12` 都解析到 `quinn-proto 0.11.19`，属同一版本线；两者仍分属不同构建，不能在同一进程内共存。升级 QUIC 栈（`compio-quic` 或 `quinn-proto` 解析结果变化）视为独立变更，必须重跑 Compio QUIC 单测与 E2E。
2. **TLS 与证书校验（与 P3 同源）**：`compio/quic.rs` 与 `tokio/quic.rs` 各自实现、安全逻辑保持同步。服务端经 `crate::cert::identity_cert` 为每个 `listen_quic` identity 自签（或读取外部 PEM）证书；rustls 仅 TLS 1.3、ring provider、`SniResolver` 按 SNI 选证书（共享端口精确匹配 `<key_id_hex>.srcp`，未知/缺失 SNI 拒绝；单 identity 端口对任意/缺失 SNI 回退唯一证书）；ALPN 固定 `srcp/1`。客户端 `PinVerifier`：`insecure = true` 跳过 pin 与有效期；否则解析 X.509 校验证书有效期（允许 ±300 s 时钟偏差）与 SPKI 的 `SHA-256` 命中 `pins` 中任一项，跳过证书链、SAN 与 hostname。`server_public_key` 必填，第一把用于 `Hello.key_id` 与默认 SNI，所有公钥作为允许的 pin（多公钥仅作 pin，P3 语义不变；任意一把命中即可，第二把命中由单测覆盖）。
3. **流映射与首条双向流**：每条 QUIC 连接仍只承载一条双向流（控制连接一条、每条数据连接各一条），未采用 B 方案，未使用 QUIC DATAGRAM。客户端 `connect` 建立连接后立刻 `open_bi`（compio-quic 的 `Connection::open_bi` 为同步接口），随后立即运行应用层四帧握手；服务端为每条 `Incoming` 拉起独立握手任务（不同连接之间并发），依次完成 TLS（`incoming.accept()` future，5 s 超时）与首条双向流（`accept_bi()`，10 s 超时）后才交给接收队列。首条流之后，后台守卫任务若再收到双向流，以应用错误码 2 关闭整条连接并 `reset`/`stop` 该流；单向流由 `max_concurrent_uni_streams = 0` 阻断。单条连接的 TLS/首流失败限频记录日志并回调计数，不会阻塞 accept。
4. **传输参数、窗口与关闭语义**：与 P3 参数表一致，Compio 的 `TransportConfig` 设置 `max_idle_timeout = 60 s`、`keep_alive_interval = None`、`max_concurrent_bidi_streams = 1`、`max_concurrent_uni_streams = 0`、`stream_receive_window = max(stream_window, 32 MiB)`、`receive_window = send_window = max(connection_window, 40 MiB)`、`initial_mtu = 1200`；保证传输窗口不低于应用层协商值（应用层 `stream_window ≤ 4 MiB`、`connection_window ≤ 64 MiB`）。**0-RTT 关闭**：客户端从不调用 `into_0rtt`，保持 1-RTT。流 I/O 以 compio `AsyncRead`/`AsyncWrite` 封装：`flush` 为空操作（写入即进入 quinn 发送队列）；`QuicWrite::shutdown` 先 `send.finish()`，等待 `send.stopped()` 至多 2 s 后 `connection.close(0, "closed")`；读错误中应用错误码 0 映射为 `UnexpectedEof`（正常关闭），其余映射为 `ConnectionReset`；写错误映射为 `BrokenPipe`。`QuicShared::drop` 在连接尚无 `close_reason` 时以应用错误码 0 主动 `connection.close(0, "stream closed")`，避免服务端单流守卫持有的 `Connection` 让已丢弃/被拒的连接挂到 60 s 空闲超时；已有正常关闭原因（如 `GoAway` 排空后的关闭）不被覆盖。`FramedStream::shutdown`（Tokio 与 Compio 的 `framed.rs` 均新增）经底层写半端 `shutdown`（Compio `AsyncWrite::shutdown`；Tokio `net::Stream`/`QuicStream`/`QuicWrite` 同步补充，QUIC 为 `finish` → 等 `stopped` ≤2 s → `close(0)`）先让已入队帧发出再释放连接；握手失败诊断帧在 `send_handshake_error` 后显式 `framed.shutdown().await`，防止 `QuicShared::drop` 的立即 `close(0)` 先于 `SendStream::drop` 丢弃已入队未发送的尾帧（见第 11 条评审修复）。
5. **池上限与握手成本**：每条数据连接 = 1 条 QUIC 连接 + 1 条双向流 + 1 次 TLS 握手 + 1 次四帧应用层握手。与 P3 相同，QUIC 下客户端把固定的 `data_connections` 与 `auto` 的 `pool.max` 截断到 16（配置加载层统一处理，Compio 的 `transport = "quic"` 同样生效）；服务端 `RegisterAck.max_data_connections` 与 `Session.max_data_connections` 都取 `min(config.max_data_connections_per_client, 16)`，不依赖客户端遵守。固定 `N`/`auto` 扩缩、分配、排空与重连复用会话层逻辑，QUIC 只替换传输。
6. **预认证上限与失败限速**：TLS 握手 5 s 超时、首流等待 10 s 超时；同一 IP 同时处于 TLS/首流握手的连接上限 16、全局 pending 上限 256；当 pending **超过 128**（全局上限的一半）时对新 `Incoming` 发 `retry()` 做地址验证（已通过验证、无法再次 retry 的连接按正常流程继续，仍受上限约束）；全局或单 IP 达上限即 `refuse()`。`admit` 回调在 TLS 之前检查 `Limiter::is_blocked`，已封禁 IP 直接 `refuse`，不消耗 pending 名额；TLS/ALPN/pin/首流失败通过回调 `Limiter::record_failure(peer.ip())` 计入与 TCP 共享的 `srcp-server::limiter`（与握手/`Attach` 失败共用按 CIDR 前缀聚合的令牌桶：IPv4 /24、IPv6 /64，容量 10、约 6 s 恢复 1 个、耗尽后封禁 30 s）；应用层握手与 `Attach` 失败沿用同一限速路径。`PendingGuard` 以 RAII 归还全局与每 IP 计数（正常结束、提前返回或 panic 展开均释放）。**已知风险（P1，沿用 Tokio P3，本批未改）**：TLS/ALPN/pin/首流失败在预认证阶段即按来源 IP 进入上述 /24、/64 聚合封禁桶，而 `admit` 在 TLS 前按 `is_blocked` 拒绝；UDP 来源可伪造，离路径攻击者可伪造受害者 /24 内约 10 个 Initial/畸形握手触发 30 s 封禁，配错 pin 的客户端反复失败也可能连坐同网段；与 P0-2「预认证失败不记账」原则冲突。未改原因与后续方向见第 12 条。
7. **共享 `QuicConnector` 与 session resumption**：Compio 客户端在 `serve` 期创建一次 `QuicConnector`（内部持有同一 `Endpoint` 与 `default_client_config`），控制连接、每个数据池槽位、缩容后补建与断线重连都复用它；每条数据连接仍是独立 QUIC 连接、独立 TLS 与四帧握手。共享同一 `Endpoint`/`ClientConfig` 使 rustls 的 TLS 1.3 session resumption 内存缓存可跨控制/数据连接复用（仍为 1-RTT、0-RTT 关闭），与 P3 设计一致。
8. **日志能力限制（与 P3 的差异）**：服务端认证后输出 `QUIC 连接 {peer} 已认证：conn_id=…，identity=…，key_id=…，SNI=…，ALPN=…`；客户端握手成功后输出 `QUIC 已连接 {server}，conn_id=…，key_id=…，SNI=…，ALPN=…`（SNI 为配置值）。`compio-quic 0.8.2` 基于 `quinn-proto 0.11.19`，与 P3 的 `quinn 0.11.12` 一样不暴露协商出的 QUIC 版本，也不暴露本次 TLS 是否命中 session resumption；因此 Compio 侧同样**不输出 QUIC 版本与 resumption 命中状态**，只记录 `conn_id`/`key_id`/SNI/ALPN 与错误文本，不新增指标面。这只是可观测性限制，不代表关闭了 resumption。
9. **Compio 与 Tokio P3 实现的其它差异**：compio-quic 的 `Endpoint`/`Connection`/流为线程本地句柄，future 不要求 `Send`；服务端通过 `UdpSocket::bind` + `Endpoint::new` + `wait_incoming()` 泵接收，握手任务由 `spawn_connection` 拉起；客户端 `connect` 超时 10 s；`QuicListener` 在 `Drop` 时调用 `endpoint.close(0, "listener closed")`。`GoAway{scale_down}` 排空、退避重置与 `GoAway` 分类复用与 TCP 相同的会话逻辑。**优雅关闭语义（Tokio 同源）**：Ctrl+C 时 `begin_shutdown` 立即唤醒控制监听任务，释放 `Listener::Quic` → `QuicListener::drop` 立即 `endpoint.close(0, "listener closed")` 关闭该端点全部连接（含在途流）；随后 `sleep 5 s` 只是让关闭帧发出/客户端退避重连的有界窗口；`notify_sessions_goaway` 对数据连接入队的 `GoAway{normal}` 是 best-effort，不保证先于 `endpoint.close` 送达，QUIC 在途流不保证排空（TCP 后台连接排空不受影响）。Compio QUIC E2E 实测客户端约 1–2 s 内记录「控制会话结束」并重连成功（自 Ctrl+C 到重连与再次 echo 总约 8–9 s，含 5 s 窗口与退避），无需等 60 s；但服务端进程被强杀时不发 `CONNECTION_CLOSE`，客户端仍须等 `max_idle_timeout` 60 s 才判死控制连接。Compio 未接入 UDP 目标转发（无 QUIC DATAGRAM）；服务端跳过 `proto = "udp"` 的 UDP 隧道，客户端对 `Open.proto = Udp` 回 `OpenAck{BadProto}` + `Close{RST}`。另：Compio 的 accept 结果队列用无界 mpsc（Tokio 为 `bounded(64)`）；pending 256/16 只约束握手进行中的连接，服务端 accept 循环及时消费，无实际堆积风险，已在代码注释声明差异。
10. **验证与未完成项**：`srcp-transport/src/compio/quic.rs` 共 10 项单测（Compio 构建的 transport lib 13 项 = `Notify` 3 + QUIC 10），覆盖双向流 roundtrip、错误 pin 被拒后监听器仍服务后续连接、慢流不阻塞 accept、`insecure` 跳过 pin、`any_configured_pin_is_accepted`（`pins = [错误, 正确]` 时第二把命中成功）、共享端口 SNI 选证书与未知 SNI 拒绝、单 identity 自定义 SNI、共享 `QuicConnector` 连续建连、接线层回归（`admit` 拒绝在 TLS 前 `refuse` 且不触发失败回调、未知 SNI 的 TLS 失败经 `on_failure` 回调计数、随后正确连接仍可被 accept）与 `dropping_accepted_stream_closes_connection_promptly`（服务端丢弃流后连接及时关闭、客户端读立即结束，不挂到 60 s）。`tests/e2e_compio_quic.sh`（附 `tests/e2e_compio_quic_check.py`）覆盖单 identity 控制 + 2 条数据连接、64 KiB/1 MiB/4 MiB echo、出口 PP v2、zstd、错误 pin 不毒化监听（客户端日志含「握手失败」、服务端已认证计数不增）、新正确客户端注册 echo、k1/k2 共享 `listen_quic` 按 SNI 选证书、Ctrl+C/`CTRL_BREAK` 优雅关闭重启后自动重连并再次 echo/PP，以及 `auto` 池（独立 token/`client_id=office-auto`；`min=1`/`max=2`：活跃流触发 1→2 扩容、活跃流仍在时选中空闲扩容连接发 `GoAway{scale_down}` 缩容回 1，缩容后 2 条并发 1 MiB echo 继续转发）与多公钥 pin（`[k1.pub, k2.pub]` 两把均作 pin、第一把 k1 握手并派生 SNI、扩容新增连接仍用 k1）；`tests/e2e_compio_quic_interop.sh` 覆盖跨后端 QUIC 互通两个方向（Tokio 服务端 + Compio 客户端、Compio 服务端 + Tokio 客户端：各 QUIC 控制 + 2 条数据连接 + 64 KiB/1 MiB/4 MiB echo，断言 zstd 与 ALPN/SNI 日志；等待已建立=2、QUIC 已连接=3、服务端数据连接已绑定=2 后再 echo）。两个脚本均已接入 CI `compio` job。完整验证数字与评审修复见 ADR-0010 的 2026-12-22 P5 完成条目。**未完成/未验证**：Compio UDP 目标转发、Compio KCP（P6）；Compio QUIC E2E 未覆盖入口 PP（用于 TCP/UDP 隧道，QUIC 传输无需它）、出口 PP v1、KCP/UDP、故障注入/弱网模拟、强杀后 60 s 重连等待、多 identity 共享端口下未知 SNI 负例（仅 transport 单测覆盖）、并发流争用大流控、连接迁移；Linux 本地未跑，远端 CI 首跑为准；QUIC 版本与 resumption 命中无日志。
11. **评审修复（2026-12-22，两批独立评审 + lead 复核）**：
    - **P1 尾帧丢失**：为连接清理加入的 `QuicShared::drop` 立即 `close(0)` 会在未 split 的 `QuicStream` 释放时先于 `SendStream::drop` 关闭连接，确定性丢弃已入队未发送的尾帧，导致服务端 MAC 后握手失败（`BadMac`/`AuthFailed`）的 `HandshakeError` 诊断帧丢失、客户端退化为通用 I/O 错误。修复：`FramedStream` 增加 `shutdown`（Compio 走 `AsyncWrite::shutdown`；Tokio 的 `FramedStream`/`Stream`/`QuicStream`/`QuicWrite` 同步新增 `shutdown`，QUIC 为 `finish` → 等 `stopped` ≤2 s → `close(0)`）；Tokio `runtime.rs` 与 Compio `compio_runtime.rs` 在 `send_handshake_error` 后显式 `framed.shutdown().await` 再释放；服务端新增 `quic_post_mac_failure_delivers_handshake_error_frame` 回归（真实 QUIC 监听 + 篡改 `Auth` → 客户端收到 `HandshakeError{BadMac}` 再 EOF 且 limiter 记账）。
    - **P2 连接清理**：`QuicShared::drop` 仅在 `close_reason()` 为 `None` 时 `close(0, "stream closed")`（不覆盖正常关闭原因）；服务端丢弃流（限速拒绝/非法首帧/握手失败等）不再被单流守卫持有的 `Connection` 拖到 60 s；Tokio 与 Compio 各新增 `dropping_accepted_stream_closes_connection_promptly` 回归。
    - **多公钥 pin 第二把有效**：新增 Compio transport 单测 `any_configured_pin_is_accepted`（`pins = [错误, 正确]` 第二把命中成功）。
    - **E2E 加固**：`e2e_compio_quic.sh` 增加 [5] `auto` 池 + 多公钥数组 pin，`auto` 客户端改用独立 token/`client_id=office-auto`（避免与在线 `office-a` 同 `client_id` 的 session 路由耦合）；错误 pin 用例断言客户端日志含「握手失败」；`e2e_compio_quic_interop.sh` 等待 `已建立`=2、`QUIC 已连接`=3、服务端 `数据连接已绑定`=2 后再 echo，避免慢机假通过；CI `compio` job 更新两个 QUIC 步骤与注释。
    - **文档/注释漂移**：client `compio_runtime` 模块注释明确 KCP 启动前 fail-closed、UDP 目标运行时 `Open → OpenAck{BadProto} + Close{RST}`、服务端 UDP 隧道跳过；client/server `main.rs` 注释更新；ADR-0016 原「10 次/IP → 30 s」改为 limiter 实际语义（按 CIDR 前缀聚合的 10 令牌桶）。
12. **评审注记——评审指出、经 lead 决策不在本批改动的已知风险/遗留**：
    - **预认证失败计入封禁桶（共享 P1，Tokio P3 同源）**：见第 6 条。本批沿用 Tokio P3 既有行为、保持两端一致，未改；后续可改为仅对地址验证（Retry 后）或认证后失败计数、独立限速桶、或不对未验证来源记账。
    - **QUIC 优雅关闭语义（Tokio 同源）**：见第 9 条。控制面/HTTP 快速重连成立，但不应把 QUIC 描述为「5 s 有界排空后释放监听器／在途流完成排空」；`GoAway{normal}` 为 best-effort，端点 `close` 立即关闭全部连接；TCP 后台连接排空不受影响。
    - **compio-quic 0.8.2 库层 socket 回收**：从未建立过连接的 `Endpoint` 在最后一个用户句柄 `Drop` 后不会主动唤醒 worker 回收 UDP socket（直到有包到达或 runtime 结束）；server/client 长驻进程每 Runtime 只建一次 endpoint，无影响；同一 Runtime 内反复 bind→drop 释放端口需显式 `shutdown`（当前未暴露），记为库限制/后续项。
    - **Compio accept 队列为无界 mpsc**（Tokio `bounded(64)`）：pending 256/16 只约束握手进行中的连接；服务端 accept 循环及时消费，无实际堆积风险，已加代码注释声明差异。
    - **E2E 未覆盖范围**：见第 10 条末段。
