# ADR-0011：会话握手、密钥派生与帧加密

- 状态：已接受（2026-11-21：握手帧 4 KiB/5 s、rekey 32 GiB、token_id 派生、HandshakeError 0x11 失败路径；2026-11-21 补充 P1 三层容量字段）
- 日期：2026-11-19（2026-11-21 修订）
- 关联：ADR-0008、ADR-0009、ADR-0012、ADR-0016、ADR-0019

## 背景

ADR-008 只写了「每帧独立 nonce 或会话级计数器」，二选一未定；ADR-009 的帧类型里没有握手/认证帧；帧头也未纳入完整性保护。这三处一旦写入线上字节流就难以回退，且 nonce 重用对 GCM 是灾难性的。必须在 P0 冻结。

原方案用全局 PSK 同时做双向认证和会话密钥，存在三个问题：无法吊销单个客户端；PSK 泄露可解历史流量；QUIC 需要 TLS 证书而 `rustls` 不提供 external PSK。ADR-0019 已把身份密钥、token 与 `user` 命名空间拆开；本 ADR 只定握手、密钥派生和帧加密。

## 决策

1. **握手在应用层、与传输无关**，每条连接只握手一次，所有流共用该会话：

   ```text
   Hello    { ver, caps, required_caps, key_id(16B), token_id(16B),
              client_nonce(32B), client_ecdh_pk(0|32B), suites,
              max_frame, stream_window, connection_window, buffer_bytes }
   HelloAck { ver, caps, required_caps, key_id(16B),
              server_nonce(32B), server_ecdh_pk(0|32B),
              suite, max_frame, stream_window, connection_window,
              buffer_bytes, sig_s(64B) }
   Auth     { mac_c(32B) }
   AuthAck  { status, mac_s2(32B) }
   ```

   - `key_id` / `token_id` 的选择与绑定规则见 ADR-0019：服务端按 `key_id` 选身份、按 `token_id` 选 token，并校验 `token.identity` 解析出的 `key_id` 与 `Hello.key_id` 一致。
   - `sig_s`：服务端身份私钥对握手转录的 ECDSA P-256 签名（固定 64 B，`r||s`）。客户端用 `key_id` 对应的公钥验签，认证服务端。
   - `mac_c` / `mac_s2`：用客户端 token 做的 HMAC-SHA256，认证客户端并确认密钥。`client_id` 由 token 得到，**不再出现在 `Auth` 中**。
   - TCP/KCP 的 `client_ecdh_pk` / `server_ecdh_pk` 必须为 32 B；QUIC 上为空（0 B），因为 QUIC 已有 TLS 1.3 ECDHE。长度用 1 字节前缀编码。
   - 握手四帧在三种传输上都是**应用层明文 + 签名/HMAC**（QUIC 上仍被 TLS 包保护包裹）；`AuthAck` 之前不得携带业务数据。
   - 握手四帧的 payload 统一 ≤4 KiB，握手超时 5 s；超限或超时直接关闭，不分配更大缓冲。
   - **P1 三层容量字段**：`Hello`/`HelloAck` 在 `max_frame` 之后各增加 `stream_window`、`connection_window`、`buffer_bytes` 三个 `u32`（单位字节）。它们属于握手转录的一部分，被 `sig_s`/`mac_c` 覆盖；`AuthAck` 不变。
     - `stream_window`：每流初始接收窗口，默认 256 KiB，范围 64 KiB–4 MiB，且必须 ≥ 协商后的 `max_frame`。
     - `connection_window`：每数据连接初始接收窗口，默认 8 MiB，范围 256 KiB–64 MiB，且必须 ≥ `stream_window`。
     - `buffer_bytes`：每客户端本地准入上限（**不是线上窗口**），默认 32 MiB，范围 1 MiB–1 GiB，且必须 ≥ `connection_window`。
     - 双方对每个字段取 `min(客户端值, 服务端值)` 作为生效值；`max_frame` 仍取 `min`。若单边值越界，回 `HandshakeError{status=malformed}`；若各自合法但合并后不满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer_bytes`，回 `HandshakeError{status=unsupported_caps}` 并说明是容量下限不兼容。
     - 两层窗口和 `buffer_bytes` 都按**双向独立**使用：每个方向各自有流窗口/连接窗口，接收方按生效值执行；`buffer_bytes` 由两端各自在本地执行。TCP 达到上限时停止读取；UDP 队列满时丢弃整个数据报，不占连接窗口。

2. **版本与密码套件只在握手协商**，帧内不再携带 `version`（见 ADR-0012）。`Hello` 的 payload 固定以 `u16 ver` 开头，10 字节帧头也固定，服务端在解析完整握手前就能读到版本。版本不支持时回 `HandshakeError{status=bad_version, supported_versions=[...]}` 后关闭；握手阶段不使用 `GoAway`（此时还没有加密上下文）。

3. **密钥派生**：

   - **TCP/KCP（前向保密）**：
     `Z = X25519(client_eph_sk, server_eph_pk)`，双方临时密钥每条连接现生成；
     `PRK = HKDF-Extract(salt = client_nonce || server_nonce, ikm = Z)`；
     `th = SHA-256(CH || SH || sig_s || AU || mac_c)`；
     `k_c2s = HKDF-Expand(PRK, "srcp/1 c2s" || th, 32)`；
     `k_s2c = HKDF-Expand(PRK, "srcp/1 s2c" || th, 32)`。
     拒绝全零/低阶 X25519 共享秘密；临时私钥在派生后立即 `zeroize`。
   - **QUIC**：TLS 1.3 ECDHE 已提供前向保密与包保护；不发送 `client_ecdh_pk/server_ecdh_pk`，不派生应用层会话密钥，也不做应用层 AEAD。
   - **token 只用于认证**：`k_auth = HKDF-Expand(HKDF-Extract(salt = client_nonce, ikm = token_secret), "srcp/1 handshake", 32)`；token **不进入 `PRK`**。`mac_c` / `mac_s2` 用 `k_auth` 计算。
   - 服务端身份私钥 `sk` 只用于 `sig_s`，不进入任何 KDF。

4. **帧加密（TCP/KCP）**：ChaCha20-Poly1305 或 AES-256-GCM。默认按 CPU 选 AES-256-GCM（有 AES-NI/ARMv8 加密扩展）否则 ChaCha20-Poly1305；握手协商后固定，不在会话中切换。

5. **Nonce 结构**：12 字节 = `epoch:u32be || counter:u64be`，**随帧显式传输**（代价 12 B/帧，16 KiB 帧下约 0.07%）。每个 epoch 内 counter 从 0 单调递增；接收方要求同一 epoch 内 counter 严格递增、拒绝回退的 epoch。epoch 0 的密钥就是 `k_dir`；达到 2^31 帧或 32 GiB 时发送方 `epoch+1`、counter 归零，并以 `HKDF-Expand(k_dir, "srcp/1 epoch" || u32be(epoch), 32)` 派生新密钥；接收方从帧内的 epoch 推导同一密钥，无需额外控制帧。

6. **AAD = 帧头 10 字节**（type/flags/stream_id/payload_len）。长度字段先认证再分配内存，避免伪造长度的内存放大攻击。

7. **重放防护**：会话内接收方要求 counter 严格递增；跨会话由服务端缓存最近 `(token_id, client_nonce)`（10 分钟窗口）拒绝重放握手；未知/禁用 `token_id` 直接拒绝。

8. **加密位置（按传输区分，2026-11-20 决策 A）**：

   - **TCP/KCP**：AEAD **强制在应用层**，业务帧一律开启，不提供关闭开关；KCP 内置 AES-CFB 无完整性，不能替代。
   - **QUIC**：TLS 1.3 提供密钥，QUIC 包保护已对每个包做 AEAD，因此 QUIC 业务帧 **`flags.bit1=0`，不套应用层 AEAD**；帧的机密性与完整性由 QUIC 包保护覆盖。应用层握手仍执行，用于 token 认证和服务端端到端签名（`sig_s`），但不派生应用层密钥。
   - **握手四帧**在三种传输上都是 `flags.bit1=0`；`AuthAck` 之后：TCP/KCP 必须 AEAD，QUIC 保持 `bit1=0`。

9. **token 要求**：每个客户端一个或多个 token；token 为 ≥32 字节随机值，`token_id = SHA-256(token_secret)[0..16]`（公开指纹，不单独配置）；服务端维护 `token_id → {secret, identity, client_id, users[], enabled}`（ADR-0019）。token 只用于 `mac_c`/`mac_s2`，不得进入 KDF；日志与 `Debug` 输出必须脱敏；比较必须常量时间。

10. **能力协商（2026-11-20 确认 `required_caps`）**：

    - `Hello.caps` 是客户端**支持**的能力位图（bit0 数据连接池、bit1 UDP 目标、bit2 zstd、bit3 PP-TCP）；`HelloAck.caps` 是协商结果 `caps_client & caps_server`。两端各自的 `required_caps` 表示本端要求对端必须支持的能力子集，必须满足 `required_caps ⊆ 本端 caps`。
    - 接收方若 `required_caps & !local_caps != 0`，握手失败（`unsupported_caps`）；协商结果 `negotiated = caps_client & caps_server`，只有 `negotiated` 中的能力可以使用。
    - 未在 `negotiated` 中的能力，不得发送对应帧或使用对应语义（如未协商 zstd 却置 `flags.bit0`、未协商 UDP 却发 `Datagram`）。

11. **v1 帧类型集合冻结**：`caps/required_caps` 只协商能力，不用于引入新的帧类型。新增帧类型属于不兼容变更，走 v2（或未来专门的 `Extension` 帧），不能靠“忽略未知类型”扩展——这与 ADR-0012 的严格解析一致。

12. **握手失败诊断（HandshakeError，0x11）**：
    - 版本/套件/能力/格式或 `Auth` 校验失败时，服务端在关闭前发送一条 `HandshakeError`；它是**版本无关的固定布局**，未来的 v2/v3 客户端也必须能解析。
    - 布局：`server_ver:u16, status:u8, supported_count:u8, supported_versions:u16[count], reason:string`；`flags.bit1=0`、不压缩、`stream_id=0`、payload ≤1 KiB。
    - `status` 复用统一 `Status` 枚举：`1 bad_version`、`2 bad_mac`、`3 no_suite`、`4 unsupported_caps`、`5 malformed`、`8 unauthorized`、`15 internal`。
    - `HandshakeError` 在密钥建立前发送，**不签名、不加密**；它只是诊断信息，客户端只记录/展示，不据此做安全判断，也不自动降级版本。
    - `AuthAck` 只在成功路径使用（`status=0`）；失败路径不再用 `AuthAck.status`。收到 `HandshakeError` 后服务端关闭连接。

## 理由

- 临时 X25519 + 服务端签名是标准的前向保密组合：长期私钥只证明“这是谁”，临时密钥只负责“这次会话的密钥”，两者职责分离。
- token 不进入 KDF，使 token 泄露不再能解密历史流量；token 泄露只剩“主动冒充该客户端”的风险，可通过禁用 token 收敛。
- 服务端身份私钥不进入 KDF，使私钥泄露不能解密历史流量；客户端仍能通过 `sig_s` 识别真实服务端，避免 token 泄露后服务端也被冒充。
- 每条连接独立的 ECDH 密钥与方向密钥，消除双向 nonce 空间交叉；计数器 nonce 可被单元测试穷举验证。
- 把版本、套件、`key_id`、`token_id`、两个 ECDH 公钥都放进同步转录，是对降级、替换与反射攻击成本最低的防御。
- 把 nonce 与密钥状态放进 sans-IO 会话对象（ADR-0017），两种运行时共用同一份经过测试的实现。

## 后果

- 会话对象持有临时私钥、方向密钥、epoch、双向计数器，必须单写者模型更新（与 Compio thread-per-core 一致）；Tokio 侧用 `&mut` 独占或 per-connection task 保证。
- **前向保密成立**：token 或服务端身份私钥日后泄露，都不能解密此前录制的流量；能解历史的只剩“会话期间临时私钥泄露”。
- 服务端仍需保护身份私钥与 token 文件：私钥泄露可冒充**未来**的服务端，token 泄露可冒充对应客户端；两者同时泄露才是完整冒充。
- 每条 TCP/KCP 连接多 2 个 X25519 临时密钥、1 次 ECDH 和 1 次签名/验签；QUIC 不增加应用层 ECDH，但保留 `sig_s` 作为端到端认证。
- 重密钥逻辑与帧计数需要测试覆盖边界（2^31-1 → 2^31、32 GiB）；rekey 只从 `k_dir` 派生，不恢复已删除的临时私钥。
- TCP/KCP 的业务帧都走应用层 AEAD；QUIC 由包保护覆盖，应用层不加密。CPU 开销按传输分别统计。
- 帧头 `flags.bit1` 的校验按传输：TCP/KCP 在 `AuthAck` 之后必须为 1；QUIC 业务帧必须为 0；握手四帧在所有传输上为 0。错配即协议错误。
- P1 的 `Hello/HelloAck` 比 P0 多 12 字节容量字段，**P0 与 P1 不互通**。由于 v1 尚未发布，本次直接扩展同版本握手，不保留 P0 兼容；已有 P0 进程必须与 P1 同时升级。将来 v1 发布后再改握手字段，需走版本升级或 `caps` 条件解析。

## 备选方案

- **继续用全局 PSK**：实现简单，但无法吊销单个客户端，且 PSK 泄露可解历史；否决。
- **静态 ECDH（客户端临时 × 服务端身份密钥）**：少一个服务端临时密钥，但服务端长期私钥日后泄露即可解历史，不是完整前向保密；不作为默认。
- **QUIC 也叠应用层 ECDH + AEAD**：TLS 已经提供 ECDHE 和包保护，重复加密没有收益；否决。
- **TCP/KCP 直接上 TLS 1.3**：FS 与加密现成，但 KCP 上跑 TLS 需要自定义 BIO，且与现有帧层重复；改动过大，不作为 v1。
- **引入 Noise（`snow`）做完整握手**：能顺带获得身份隐藏，但多一层协议理解成本，且 QUIC 场景已有 TLS 会重复；若未来需要更强身份隐藏再评估。
