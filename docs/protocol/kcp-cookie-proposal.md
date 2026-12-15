# KCP 无状态 cookie 协议改动方案（草案 · 待评审）

> 状态：**草案，未生效**。对应 [ADR-0021](../adr/0021-kcp-stateless-cookie.md)（提议）。本文给出字节级设计、流程、代码边界与开放问题，供评审；评审通过前不得据此冻结接口或实现。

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
  │ -- CookieRetry{cookie, PUSH(sn=0)} --> │  Unseal + 校验 addr/C/有效期
  │                                   │  通过 → admit/容量 → KcpSession::new → 入 accept → input(PUSH)
  │                                   │  失败/过期 → 丢弃（或重发一次挑战，见 Q4）
```

- `CookieChallenge` / `CookieRetry` 为 mux 级小帧（数十字节），不含 KCP 会话状态。
- 服务端 `KcpMux::handle_datagram` 在「无会话 + 首包 `PUSH(sn=0)`」分支处插入 cookie 门控；`admit` 与容量检查保留在 cookie 验证**通过之后**。
- 客户端 `KcpConnector` 需识别 `CookieChallenge`、保存 cookie、重发时携带。注意客户端 `add_client` 已先本地建会话（`mux.rs`），回显逻辑与该会话生命周期的衔接是开放问题 Q6。

**方案 B（降级备选）**：cookie 走应用握手（新增预 `Hello` 帧或 `Hello` 扩展字段），仍先建 `KcpSession`，握手验证 cookie 后才准入/入 accept。实现较简，但每个伪造源仍分配一个会话缓冲，只减轻、不根治耗尽。

## 5. 代码边界（分层，ADR-0003）

- **`srcp-core`**：新增 `CookieSealer`（密钥持有、轮换、`Seal`/`Unseal`、有效期），纯密码学、sans-IO、双运行时共用（对齐 ADR-0017）。
- **`srcp-transport`（KCP mux）**：用 core 的 `CookieSealer` 做可达性门控；mux 级 cookie 包的编解码。**传输层不解析应用帧**，cookie 包是传输构造，不违反 ADR-0003。
- **`srcp-server` / `srcp-client`**：注入 cookie 密钥与策略（是否强制、有效期、轮换周期）；客户端回显逻辑。
- **配置**：`[server.kcp]` 增 `cookie_required`（默认值待定）、`cookie_ttl`、轮换周期；cookie 密钥文件与身份私钥/token 文件分离。

## 6. 兼容性与迁移

- v1 尚未发布（ADR-0011 后果节）：可直接纳入、无回退负担；P4 既有进程与新版需同步升级（与既有「P0 与 P1 不互通」的处理一致）。
- 若需渐进：`cookie_required` 开关。关闭时维持现状（止血版），开启时强制 cookie。**「关闭 = 不防会话耗尽」必须写入运维文档**，避免误以为默认安全。
- 旧客户端遇强制 cookie 会握不上手——属预期，需运维同步升级。

## 7. 测试计划

- **单元**：cookie `Seal`/`Unseal` 往返；过期拒绝；跨 `addr`/`conv` 拒绝；密钥轮换窗口（当前 + 上一把均可验）。
- **mux**：伪造源首包拿不到会话（无 cookie 回显则不建会话、不入 accept）；合法客户端一次往返后建会话。
- **回归**：现有 KCP e2e（控制 + 数据连接、TCP/UDP、出口 PP、重启重连）在 cookie 开启下全绿。
- **耗尽**：模拟大量伪造首包，断言会话表不增长、合法客户端不被容量拒绝。

## 8. 开放问题（评审前需拍板）

- **Q1**：mux 级 cookie 包如何与 KCP 包区分（保留 `cmd` 值 / 魔数前缀 / 其它）？须避免与合法 KCP 头冲突，且客户端 mux 能先于 KCP 状态机识别。
- **Q2**：`Seal` 用 AEAD 还是 HMAC + 绑定字段？AEAD 更稳但多一次解密；HMAC 更轻。
- **Q3**：cookie 有效期与密钥轮换周期的具体值。
- **Q4**：验证失败/未回显时，是重发一次挑战（防单包丢失）还是直接丢弃？
- **Q5**：是否提供 `cookie_required` 开关供可信部署降级，还是一律强制？
- **Q6**：客户端 `add_client` 已先本地建会话，cookie 回显如何与现有会话生命周期、conv 分配不打架？

## 9. 建议

- 若服务端暴露于**不可信公网**、存在主动攻击威胁模型：按方案 A 实施，作为独立专项（ADR-0021 转「已接受」后再动代码）。
- 若部署可信、无主动攻击担忧：维持止血版，ADR-0021 可转「已否决/搁置」。
- **Hello 语法预检：不采纳**（只能过滤明显垃圾、挡不住 Hello 形状伪造，且违反 ADR-0003 分层）。