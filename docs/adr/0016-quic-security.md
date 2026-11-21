# ADR-0016：QUIC 凭据、加密边界与流映射

- 状态：提议（2026-11-21 更新：SPKI pin + 有效期、跳过 SAN/hostname；同协议不同 identity 可共端口；池 A、身份密钥/token、四帧握手已定；QUIC 参数待细化）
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
- `compio-quic` beta 状态是已知风险：P5 前需评估是否锁定到 compio 内置版本，或推迟 P5。
- QUIC 与 TCP 的认证路径不同（TLS + 应用层 `sig_s`/`mac_c` vs 纯应用层 `sig_s`/`mac_c`），排障文档需分别说明。

## 备选方案

- **QUIC 也走 PSK**：`rustls` 无 external PSK API，需要自研 TLS 扩展或换 TLS 栈，成本远超收益；否决。
- **公开 CA 证书 + 域名**：运维门槛高（域名、ACME、续期），与自托管定位不符；作为可选部署方式保留，不作为默认。
- **TLS 上强制应用层 AEAD**：安全上更保守，但 CPU 翻倍且无实际威胁模型支撑；否决为默认，保留开关。
- **B：一条 QUIC 连接承载 `N` 条双向流，每条流作为一条数据连接**：省 TLS 握手、利用 QUIC 原生多流，适合大量连接与频繁扩缩；但连接级故障/拥塞影响全部流，且要重定义 `Attach`/`Ping`/`GoAway`/`stream_id` 作用域。v1 不采用，作为 v2 候选保留。
