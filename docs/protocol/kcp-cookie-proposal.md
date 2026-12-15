# KCP 无状态 cookie 协议改动方案（已评审 · 已实施）

> 状态：**已评审并实施（2026-12-15）**。对应 [ADR-0021](../adr/0021-kcp-stateless-cookie.md)（已接受）。开放问题 §8 已拍板，实现注记见 ADR-0021「实现注记」节；字节级设计以本文与实现为准。

## 1. 威胁模型与现状

- 攻击者伪造源地址，向 KCP 端口批量发送首包 `PUSH(sn=0)`。
- 现状（`srcp-transport` 的 `KcpMux::handle_datagram`）：首包 → `admit(peer.ip())` → 容量检查 → `KcpSession::new` → 入 accept 队列。会话分配收发窗口缓冲（`send_window`/`receive_window` 各 256、MTU 1400，约 0.7 MB/会话）。
- 后果：全局 4096 会话上限可被垃圾会话占满（每 IP 64 上限对分布式伪造无效），合法客户端遭容量拒绝；服务端向伪造源回 KCP ACK，构成小放大。
- 止血版（2026-12-14）已做：KCP 独立握手配额、失败记账后移到 MAC 验证之后、预认证失败静默不回应。**残留缺口**：仍会为不可达源分配 `KcpSession` 与缓冲。

## 2. 目标 / 非目标

**目标**
- 不为不可达源分配 `KcpSession` 与缓冲。
- 服务端零存储（无状态），cookie 验证 O(1)。
- 与现有配额/封禁体系正交，不替换它们。

**非目标**
- 不显著降低包放大：伪造包本就近乎 1:1 回一个 KCP ACK，cookie 挑战也是约 1 个包；cookie 的核心收益是**阻止会话/缓冲分配**，不是减少包数。
- 不改变 TCP/QUIC 路径（QUIC 已有地址校验，TCP 源地址不可伪造）。
- 不做 0-RTT、FEC、KCP 内置加密（ADR-0020 非目标）。

## 3. Cookie 令牌设计（无状态）

```text
cookie = Seal(cookie_key, addr ‖ conv ‖ issued_at_ms ‖ nonce)
```

| 字段 | 说明 |
|---|---|
| `cookie_key` | 服务端对称密钥（≥32 B 随机），与身份私钥、token、握手会话密钥**分离**；定期轮换（建议分钟级），服务端同时持有「当前 + 上一把」覆盖轮换窗口 |
| `addr` | 签发时的 peer `SocketAddr`，把 cookie 绑定到源地址，防跨地址重放/盗用 |
| `conv` | 绑定 KCP 会话号，防会话混淆 |
| `issued_at_ms` | 签发时间戳；配合有效期（建议 30 s）做过期拒绝 |
| `nonce` | 8–16 B 随机，保证同 `addr`/`conv` 多次签发的 cookie 互不相同，防重放 |

- `Seal`：AEAD（AES-256-GCM 或 ChaCha20-Poly1305，复用 ADR-0011 的套件选择）或至少 HMAC-SHA256 + 绑定字段。密封而非明文，防伪造与篡改（见开放问题 Q2）。
- **验证**：解封 → 校验 `addr`/`conv`/有效期 → 通过。服务端不存任何 per-client 状态，故「无状态」。

## 4. 包与流程（mux 级，推荐方案 A）

KCP 固定头（`kcp::KCP_OVERHEAD`）没有承载 cookie 的字段，`cmd` 位于偏移 4（`KCP_CMD_PUSH = 81`）。因此在同一 UDP socket 上引入 **mux 级 cookie 包**，与 KCP 包区分（区分方式见开放问题 Q1）：

```text
客户端                                服务端 mux
  │ -- PUSH(sn=0), conv=C ----------> │  无会话；不建会话、不分配缓冲
  │ <------- CookieChallenge{cookie}  │  Seal(addr, C, now, nonce)；零状态
  │ -- CookieRetry{cookie} ----------> │  Unseal + 校验 addr/C/有效期
  │                                   │  通过 → admit/容量 → KcpSession::new → 入 accept 队列
  │ -- PUSH(sn=0)（KCP 重传）-------> │  首包由重传送达；会话建立后正常路由
  │                                   │  失败/过期 → 丢弃（重传触发重新挑战，自愈，见 Q4）
```

- `CookieChallenge` / `CookieRetry` 为 mux 级小帧（数十字节），不含 KCP 会话状态。
- 服务端 `KcpMux::handle_datagram` 在「无会话 + 首包 `PUSH(sn=0)`」分支处插入 cookie 门控：`admit` 在**挑战签发前**检查（封禁 IP 完全不回包，审计项 ②）；cookie 验证通过后建会话时再复核 admit 与容量。
- 客户端 `KcpConnector` 识别 `CookieChallenge` 即原样回显（无存储、无密钥，Q6 已拍板）；服务端验证通过后才建会话，首包由客户端 KCP 重传送达。

**方案 B（降级备选）**：cookie 走应用握手（新增预 `Hello` 帧或 `Hello` 扩展字段），仍先建 `KcpSession`，握手验证 cookie 后才准入/入 accept。实现较简，但每个伪造源仍分配一个会话缓冲，只减轻、不根治耗尽。

## 5. 代码边界（分层，ADR-0003）

- **`srcp-core`**：新增 `CookieSealer`（密钥持有、轮换、`Seal`/`Unseal`、有效期），纯密码学、sans-IO、双运行时共用（对齐 ADR-0017）。
- **`srcp-transport`（KCP mux）**：用 core 的 `CookieSealer` 做可达性门控；mux 级 cookie 包的编解码。**传输层不解析应用帧**，cookie 包是传输构造，不违反 ADR-0003。
- **`srcp-server` / `srcp-client`**：服务端注入 cookie 开关与有效期（`KcpServerOptions`）；轮换周期为内部参数（默认 300 s，未暴露给运维）；客户端只做挑战回显（无密钥、无策略注入）。
- **配置**：`[server.kcp]` 增 `cookie`（默认开启）与 `cookie_ttl_secs`（缺省 30，1..=600，不超过密钥保留窗口）；cookie 密钥当前为进程内随机密钥（无密钥文件，重启后全部重新挑战），持久化密钥文件留作后续。

## 6. 兼容性与迁移

- v1 尚未发布（ADR-0011 后果节）：可直接纳入、无回退负担；P4 既有进程与新版需同步升级（与既有「P0 与 P1 不互通」的处理一致）。
- 若需渐进：`cookie` 开关。关闭时维持现状（止血版），开启时强制 cookie。**「关闭 = 不防会话耗尽」必须写入运维文档**，避免误以为默认安全。
- 旧客户端遇强制 cookie 会握不上手——属预期，需运维同步升级。

## 7. 测试计划

- **单元**：cookie `Seal`/`Unseal` 往返；过期拒绝；跨 `addr`/`conv` 拒绝；密钥轮换窗口（当前 + 上一把均可验）。
- **mux**：伪造源首包拿不到会话（无 cookie 回显则不建会话、不入 accept）；合法客户端一次往返后建会话。
- **回归**：现有 KCP e2e（控制 + 数据连接、TCP/UDP、出口 PP、重启重连）在 cookie 开启下全绿。
- **耗尽**：模拟大量伪造首包，断言会话表不增长、合法客户端不被容量拒绝。

## 8. 开放问题（已拍板，2026-12-15）

- **Q1 → 保留 `cmd=90`**：`kcp 0.5.3` 状态机只认 `81..=84`，其余命令被
  `Error::UnsupportedCmd` 拒绝；cookie 包复用 KCP 头布局（conv 偏移 0、LE，`get_conv`
  可用），两端 mux 在喂给会话前先识别 cmd=90，不会进入 KCP 状态机。
- **Q2 → HMAC-SHA256 + 绑定字段**：绑定 `peer 地址 ‖ conv ‖ issued_at ‖ nonce`；比
  AEAD 轻，绑定字段防跨地址/跨会话重放（`srcp-core::crypto::CookieSealer`）。
- **Q3 → TTL 30 s、轮换 5 min**：服务端同时持有「当前 + 上一把」覆盖轮换窗口，旧
  密钥丢弃时 `zeroize`。
- **Q4 → 丢弃**：客户端 KCP 在无 ACK 时重传首包，触发服务端重新挑战，自愈；无需
  记录重试次数（保持无状态）。
- **Q5 → 提供开关，默认开启**：`[server.kcp] cookie` 默认 true；关闭维持止血版行为
  （首包即建会话）。「关闭 = 不防会话耗尽」写入运维文档。
- **Q6 → 客户端 mux 拦挑战即回显**：客户端无需存储、无需密钥；服务端验证通过后才
  建会话，首包由 KCP 重传送达（建连 +~1 RTO），与 `add_client` 的会话生命周期不冲突。

## 9. 结论（2026-12-15）

已按**方案 A**实施（ADR-0021 转「已接受」）：`srcp-core` 密封器（sans-IO）+
`srcp-transport` mux 门控与回显 + `srcp-server` 配置注入，`[server.kcp] cookie`
默认开启。**Hello 语法预检不采纳**（只能过滤明显垃圾、挡不住 Hello 形状伪造，且
违反 ADR-0003 分层）。cookie 密钥当前由 mux 生成随机密钥（进程内有效）；持久化
密钥文件（多实例共享）留作后续。
