# srcp Wire Protocol v1（草案）

- 状态：草案，跟随 ADR-0011/0012/0013/0014/0016/0018/0019；未冻结，实现前可改
- 日期：2026-11-21
- 适用范围：TCP / KCP / QUIC 三种传输上的同一条应用层帧协议

本文把 ADR 的决策落成可实现的字节布局。**ADR 是决策来源，本文是实现细节**；冲突时以 ADR 为准，并回头修本文。

---

## 1. 约定

- 所有整数大端序（network order）。
- `string` = `u16` 字节长度 + UTF-8 字节（长度 ≤1024）。
- `addr` = `family:u8`（4 或 6）+ 4/16 字节地址 + `port:u16be`。
- `bytes` = `u32` 长度 + 原始字节（仅用于可能超过 64 KiB 的字段；普通字段用 `string`）。
- `key_id` = 16 字节，`SHA-256(SPKI(public_key))[0..16]`；客户端从公钥计算。
- `token_id` = 16 字节，`SHA-256(token_secret)[0..16]`（公开指纹，不是秘密）。
- `ecdh_pk` = `u8` 长度（0 或 32）+ 公钥字节；TCP/KCP 必须 32，QUIC 必须 0。
- 所有帧 = 10 字节头 + payload。加密帧的 payload 是 `nonce || ciphertext || tag`。

## 2. 连接与握手

### 2.1 传输映射

| 传输 | 建立方式 | 业务帧的机密性/完整性 |
|---|---|---|
| TCP | `TcpStream` | 应用层 AEAD（X25519 会话密钥 + token 认证） |
| KCP | 每个数据连接一个 KCP conv，底层 UDP | 应用层 AEAD（X25519 会话密钥 + token 认证） |
| QUIC | 一条双向 QUIC 流承载帧协议 | TLS 1.3（**不叠应用层 AEAD**） |

三种传输都跑同一套 `Hello/HelloAck/Auth/AuthAck` 握手，之后跑同一套帧。服务端身份私钥只用于 `sig_s` 与 QUIC 证书；客户端 token 只用于 `mac_c/mac_s2`；QUIC 已有 TLS 1.3 ECDHE，因此不发送应用层 ECDH 公钥、不派生应用层会话密钥。

### 2.2 消息序列

```text
client                                  server
  |-- Hello{ver,caps,required_caps,      |
  |          key_id,token_id,             |
  |          client_nonce,ecdh_pk,...} -->|
  |<-- HelloAck{ver,caps,required_caps,   |
  |             key_id,server_nonce,      |
  |             ecdh_pk,suite,max_frame,  |
  |             sig_s} -------------------|
  |-- Auth{mac_c} ---------------------->|
  |<-- AuthAck{status,mac_s2} -----------|
  |== TCP/KCP: 之后业务帧 AEAD 加密 ======|
  |== QUIC: 之后业务帧明文，由包保护加密 ==|
```

- 握手帧的 `flags.bit1=0`，**应用层明文 + 签名/HMAC**（QUIC 上仍被包保护包裹）；**不得携带业务数据**。
- 服务端按 `key_id` 选身份密钥、按 `token_id` 选 token，并校验 `token.identity` 解析出的 `key_id` 与 `Hello.key_id` 一致。
- `sig_s` 是服务端身份私钥对转录的签名；客户端验签后才发送 `Auth`。
- `AuthAck.status=0` 后：TCP/KCP 用临时 X25519 派生会话密钥并开始帧 AEAD；QUIC 只完成身份绑定，业务帧仍为明文（由 QUIC 包保护加密）。
- 握手阶段不做 `GoAway`；失败时服务端在关闭前发 `HandshakeError`（0x11），客户端只记录/展示，不据此做安全判断，也不自动降级。`AuthAck` 只用于成功路径（`status=0`）。

### 2.3 转录与密钥

记 `CH` 为 `Hello` payload（不含帧头），`SH` 为 `HelloAck` payload 去掉末尾 `sig_s(64B)` 的部分，`AU` 为 `Auth` payload 去掉末尾 `mac_c` 的部分。

```text
th1 = CH || SH
sig_s = ECDSA-P256-SHA256(sk_key, "srcp/1 server" || th1)   // 64B, r||s
th2 = th1 || sig_s || AU
mac_c = HMAC-SHA256(k_auth, "srcp/1 client" || th2)
th3 = th2 || mac_c || status
mac_s2 = HMAC-SHA256(k_auth, "srcp/1 ack" || th3)

k_auth = HKDF-Expand(HKDF-Extract(salt=client_nonce, ikm=token_secret),
                     "srcp/1 handshake", 32)
```

- `client_nonce/server_nonce` 各 32 字节随机；`key_id/token_id` 在 `CH` 中，`sig_s` 覆盖它们。
- 服务端用 token 校验 `mac_c`；客户端用 `key_id` 对应的公钥（可来自公钥集）校验 `sig_s`。`client_id` 由 token 得到，不出现在帧中。
- 签名必须用 `key_id` 对应公钥验签；`HelloAck.key_id` 必须与 `Hello.key_id` 一致。

TCP/KCP 的会话密钥：

```text
Z   = X25519(client_eph_sk, server_eph_pk)   // 拒绝全零/低阶
PRK = HKDF-Extract(salt = client_nonce || server_nonce, ikm = Z)
th  = SHA-256(CH || SH || sig_s || AU || mac_c)
k_c2s = HKDF-Expand(PRK, "srcp/1 c2s" || th, 32)
k_s2c = HKDF-Expand(PRK, "srcp/1 s2c" || th, 32)
```

- token **不参与** `PRK`；服务端身份私钥也不参与。
- 每方向独立密钥；临时私钥在派生后立即 `zeroize`。
- `client_nonce` 由服务端按 `(token_id, client_nonce)` 缓存 10 分钟，重复即拒绝握手（防重放）。
- 重密钥：当某方向帧数达到 2^31 或字节数达到 32 GiB，epoch+1，`k_epoch = HKDF-Expand(k_dir, "srcp/1 epoch" || u32be(epoch), 32)`，counter 归零；epoch 0 的密钥就是 `k_dir`，接收方按帧内 epoch 推导同一密钥。
- **QUIC 不执行上面的 X25519/PRK 步骤**：TLS 1.3 已经提供 ECDHE 前向保密与包保护；应用层只保留 `sig_s` 与 token 认证。

### 2.4 握手帧

`Hello`（0x01，stream_id=0）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `ver` | u16 | 1 |
| `caps` | u32 | 本端支持的能力：bit0 数据连接池、bit1 UDP、bit2 zstd、bit3 PP-TCP |
| `required_caps` | u32 | 本端要求对端必须支持的子集，必须 `⊆ caps` |
| `key_id` | [u8;16] | 客户端选择的服务端身份公钥指纹 |
| `token_id` | [u8;16] | 客户端 token 指纹，由 token secret 计算 |
| `client_nonce` | [u8;32] | 随机 |
| `client_ecdh_pk` | ecdh_pk | TCP/KCP 32B；QUIC 0B |
| `suite_count` | u8 | 1..=8 |
| `suites` | u16 × count | 1=AES-256-GCM，2=ChaCha20-Poly1305 |
| `max_frame` | u32 | 客户端上限，1 KiB–64 KiB |

`HelloAck`（0x02）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `ver` | u16 | 取双方较小值，必须为 1 |
| `caps` | u32 | 协商结果 `caps_client & caps_server` |
| `required_caps` | u32 | 本端要求对端支持的能力子集，必须 `⊆ caps` |
| `key_id` | [u8;16] | 必须与 `Hello.key_id` 一致 |
| `server_nonce` | [u8;32] | 随机 |
| `server_ecdh_pk` | ecdh_pk | TCP/KCP 32B；QUIC 0B |
| `suite` | u16 | 选定套件 |
| `max_frame` | u32 | `min(双方)` |
| `sig_s` | [u8;64] | 服务端身份私钥签名，见 2.3 |

`Auth`（0x03）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `mac_c` | [u8;32] | 见 2.3，token HMAC |

`AuthAck`（0x04）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `status` | u8 | 0 ok；失败路径改用 `HandshakeError` |
| `mac_s2` | [u8;32] | 见 2.3，token HMAC |

`HandshakeError`（0x11，stream_id=0）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `server_ver` | u16 | 服务端当前版本，如 1 |
| `status` | u8 | 1 bad_version、2 bad_mac、3 no_suite、4 unsupported_caps、5 malformed、8 unauthorized、15 internal |
| `supported_count` | u8 | 0..=8 |
| `supported_versions` | u16 × count | 服务端支持的版本 |
| `reason` | string | 可选诊断，长度 ≤256 |

- `HandshakeError` 是**版本无关的固定布局**；`flags.bit0/1`、`bit3/4` 必须为 0，不压缩、不加密、不签名，payload ≤1 KiB。
- 它只是诊断：MITM 可伪造或丢弃；客户端不得用它做安全判断，也不得据此自动降级。
- 服务端发送后关闭连接；客户端收到后记录并关闭。
- QUIC 的 TLS/ALPN 版本失败用 QUIC `CONNECTION_CLOSE`；应用层 `HandshakeError` 只覆盖 TLS 建立后的应用握手。

## 3. 帧层

### 3.1 帧头

```
0        1        2                6                10
+--------+--------+----------------+----------------+
| type   | flags  | stream_id      | payload_len    |
+--------+--------+----------------+----------------+
```

| 位 | 含义 |
|---|---|
| `flags.bit0` | payload 已压缩（zstd） |
| `flags.bit1` | 应用层 AEAD：握手帧 0；TCP/KCP 业务帧 1；QUIC 业务帧 0 |
| `flags.bit2` | 保留，必须为 0 |
| `flags.bit3` | `Datagram` 首片 |
| `flags.bit4` | `Datagram` 末片 |
| `flags.bit5..7` | 必须为 0 |

合法性矩阵：

| 帧类别 | bit0 | bit1 | bit3/4 |
|---|---|---|---|
| 握手四帧（Hello/HelloAck/Auth/AuthAck） | 必须 0 | 必须 0 | 必须 0 |
| `HandshakeError` | 必须 0 | 必须 0 | 必须 0 |
| TCP/KCP 业务帧 | 0，或协商 zstd 后 1 | 必须 1 | 必须 0 |
| QUIC 业务帧 | 0，或协商 zstd 后 1 | 必须 0 | 必须 0 |
| `Datagram` | 0，或协商 zstd 后 1 | 按传输 | `FIRST/LAST`；单帧两位置位 |

### 3.2 帧类型

| 值 | 名称 | 归属 | 说明 |
|---|---|---|---|
| 0x01 | Hello | 会话 | 握手 |
| 0x02 | HelloAck | 会话 | 握手 |
| 0x03 | Auth | 会话 | 握手 |
| 0x04 | AuthAck | 会话 | 握手 |
| 0x05 | Open | 流 | 打开 TCP/UDP 流 |
| 0x06 | OpenAck | 流 | 打开结果 |
| 0x07 | Data | 流 | TCP 字节 |
| 0x08 | WindowUpdate | 流/连接 | 流控 |
| 0x09 | Close | 流 | 半关闭/复位 |
| 0x0A | Ping | 会话 | 保活/RTT |
| 0x0B | Pong | 会话 | 保活/RTT |
| 0x0C | GoAway | 会话 | 优雅关闭/错误 |
| 0x0D | Register | 会话 | 隧道注册 |
| 0x0E | RegisterAck | 会话 | 注册结果 |
| 0x0F | Datagram | 流 | UDP 数据报 |
| 0x10 | Attach | 会话 | 数据连接认领 |
| 0x11 | HandshakeError | 会话 | 握手失败诊断（版本无关） |

- 会话帧必须 `stream_id=0`；流级帧必须 `stream_id≠0`；`WindowUpdate` 例外：`0` = 连接级，`≠0` = 流级。
- `stream_id` 的 bit31 必须为 0；每条数据连接内单调递增、永不复用；达到 2^31-1 后关闭该数据连接并由池补建，禁止回绕。
- 未知 type、保留 flag、非法 stream_id → `GoAway{protocol_error}` 后断开。

### 3.3 加密帧（TCP/KCP）

```
header(10) || nonce(12) || AEAD(payload) || tag(16)
```

- 会话密钥来自 X25519（TCP/KCP）；`nonce = epoch:u32be || counter:u64be`，随帧传输，不重用。
- AAD = 10 字节帧头；长度先认证再分配。
- 压缩在加密前：`payload -> zstd -> AEAD`；接收端反向。仅当 zstd 能力已协商时允许 `flags.bit0=1`；握手帧禁止压缩；解压后长度必须 ≤`max_frame`，zstd window ≤`max_frame`，否则协议错误。
- `payload_len` = `12 + len(ciphertext) + 16`。

### 3.4 QUIC 帧

```
header(10) || payload
```

- QUIC **不套应用层 AEAD**：`payload_len = len(payload)`，没有 nonce/tag。
- 机密性与完整性由 QUIC 包保护提供（密钥来自 TLS 1.3 握手），覆盖整条流（含帧头）；应用层只保留 `flags.bit1=0` 的约定。QUIC 不发送应用层 ECDH，也不派生应用层会话密钥。
- 压缩仍在包保护之前：`payload -> zstd -> QUIC`；接收端反向。规则同 TCP/KCP：仅协商 zstd 后允许 `bit0`，解压后 ≤`max_frame`。

- `Hello/HelloAck/Auth/AuthAck` 统一按 4 KiB 上限读取，`HandshakeError` 按 1 KiB 上限读取；握手超时 5 s；`AuthAck` 之后才协商 `max_frame` 并按双方较小值读取业务帧。

## 4. 会话帧 payload

### 4.1 Register（0x0D）

```
u16 count             # 本批条数；每客户端总数 ≤128
repeat count:
  string user         # 默认 "default"，≤32 字节
  string name         # ≤32 字节
  u8     proto        # 0=tcp, 1=udp
  u16    remote_port  # 0=请求服务端分配；实际以服务端配置为准
```

- 单个 `Register` 必须 ≤`max_frame`；放不下时客户端按编码大小拆成多个 `Register` **顺序发送**，服务端逐批处理并逐批回 `RegisterAck`。
- 分批不是事务：已成功批次保留，失败批次可重试；重复注册按 `(client_id, user, name)` 幂等，端口不变。
- 每个 `Register` 批次单独做全局校验；某批失败只影响该批。

### 4.2 RegisterAck（0x0E）

```
u8       status       # 0 ok；全局超限时见 §9（13/18/8/19）
u16 count             # 全局 status != 0 时为 0
repeat count:
  string user
  string name
  u16    remote_port
  u8     status       # 单条结果，见 §9 子集
u64      session_id
u8[16]   attach_token
u16      max_data_connections
```

- 全局 `status != 0` 时该批 `count=0`；`session_id`/`attach_token` 在首个成功批次返回，后续成功批次回显相同值，首个成功前为零。
- 分批不是事务：后续批次失败不回滚已成功批次；客户端自行决定重试或退出。
- `status` 非 0 的条目不会占用端口。
- 客户端身份由 token 的 `client_id` 决定，`allow_client` 已移除；`Register`/`RegisterAck` 不携带 `client_id`。

### 4.3 Attach（0x10）

```
u64    session_id
u8[16] attach_token
```

- 数据连接在 `AuthAck` 之后**第一条**帧必须为 `Attach`，否则协议错误。
- 服务端校验通过后才把该连接加入池；之后才可能收到 `Open`。`attach_token` 为会话级凭证：控制连接关闭即失效，TTL 5 分钟，最多使用 `max_data_connections` 次；失败计入限速。
- 校验失败：`GoAway{auth_failed}` + 关闭。

### 4.4 Ping / Pong（0x0A / 0x0B）

```
u64 token
```

- `token` 由发送方生成，`Pong` 原样返回；用于 RTT 与保活。
- 控制连接与每条数据连接各自维护。

### 4.5 GoAway（0x0C）

```
u8     code      # 0 normal, 1 scale_down, 2 protocol_error,
                 # 3 overload, 4 auth_failed
string reason
```

- 收到 `GoAway` 后不再创建新流；已有流按 `code` 决定排空或 RST。
- `scale_down` 只出现在数据连接上。

## 5. 流帧 payload

### 5.1 Open（0x05）

```
string user
string tunnel
u8     proto       # 0=tcp, 1=udp
addr   src_addr
addr   dst_addr
```

- 服务端发起；`proto` 必须与注册时的 `proto` 一致。
- `dst_addr` 是公网入口地址（PP destination 或本地监听地址），用于出口 PP。
- **不含 target**；客户端按 `(user, tunnel)` 查本地配置。
- 服务端按 `(client_id, user, tunnel)` 路由；`client_id` 来自 token，不在帧中。

### 5.2 OpenAck（0x06）

```
u8 status   # 0 ok；其余见错误码
```

- TCP：`0` 表示本地 connect 成功。
- UDP：`0` 表示本地 socket 已创建/connect，不表示对端可达。
- `Open` 之后、`OpenAck` 之前，服务端最多可发 64 KiB `Data`；客户端按 `Open` 先建流并缓冲。
- `OpenAck` 失败回 `Close{RST, error_code}`，之后到达的 `Data` 丢弃；超时 10 s 由服务端回 `Close{RST, target_timeout}`，迟到 `OpenAck` 忽略。

### 5.3 Data（0x07）

原始字节，长度 ≤ `max_frame`。仅允许出现在 `proto=tcp` 的流上。

### 5.4 Datagram（0x0F）

原始 UDP 数据报分片。`flags.bit3/bit4` 标记首/末片。

- 单报总长 ≤65507；超过 `udp_max_datagram` 丢弃并计数。
- 同一数据报的分片不得与其他数据报交错。
- 仅允许出现在 `proto=udp` 的流上；`Data` 与 `Datagram` 不得混用。
- 接收方在新 `FIRST` 到达时若存在未完成数据报，丢弃残片并计数。

### 5.5 WindowUpdate（0x08）

```
u32 delta
```

- `stream_id=0` 表示连接级窗口，否则为流级。
- 窗口不得超过实现上限（流 4 MiB、连接 64 MiB）；溢出即协议错误。

### 5.6 Close（0x09）

```
u8  flags      # 1=FIN, 4=RST；bit1/2 保留为 0
u16 error_code
```

- `FIN`：发送方不再发送 `Data`，仍可接收；单向生效。
- 双方各自发出 `FIN` 后才回收 `stream_id`；`RST` 立即释放双向缓冲。
- `stream_id` 永不复用；不再使用 `FIN_R/FIN_W`。

## 6. 流控与状态机

- 流初始窗口 256 KiB，连接窗口 8 MiB；每客户端 32 MiB 是服务端**本地准入上限**，不是线上窗口，通过暂停读/丢弃 UDP 执行。
- TCP 流：接收缓冲达到窗口即停止读该连接，形成背压。
- UDP 流：队列上限 256 个数据报 / 1 MiB；队列满时丢弃整个数据报，不阻塞连接。UDP 不消耗连接窗口信用，内存只受每流队列与每客户端总缓冲上限约束。
- 状态：`Opening → Open → HalfClosedLocal/Remote → Closed`；非法迁移即协议错误。
- 空闲：TCP 流 300 s；UDP 流 60 s；连接 `Ping` TCP 30 s、UDP 15 s，3 次无 `Pong` 断开。

## 7. 连接池

- 控制连接：每客户端一条，只承载握手、`Register`、`Ping/Pong`、`GoAway`；第一帧必须是 `Register`。
- 数据连接：`data_connections = N`（1..=64）或 `auto`；每条独立握手 + `Attach`，第一帧必须是 `Attach`。
- 路由键：`(client_id, user, name)`；`client_id` 来自 token，`key_id/identity` 不进入路由键（ADR-0019）。
- QUIC：每条数据连接 = 一条独立 QUIC 连接 + 一条双向流；控制连接独立；`N` 条数据连接 = `N` 条 QUIC 连接 + 1 条控制连接（ADR-0016 方案 A）。
- 控制连接收到 `Attach`/`Open`/`Data`/`Datagram` 为协议错误；数据连接收到 `Register` 同样为协议错误。
- 流分配：服务端按“活跃流最少”选择数据连接，`stream_id` 每连接独立、从 1 单调递增。
- 自动扩缩容在客户端执行；服务端只做 `max_data_connections_per_client` 上限。
- 缩容：`GoAway{scale_down}` → 停止分配新流 → 等在途流结束或 30 s → 关闭。
- 单条数据连接断开只 RST 其上的流；控制连接断开关闭全部数据连接。

## 8. UDP 转发

- 映射键：`(client_id, user, tunnel, visitor_addr)`；映射值：`(data_conn, stream_id)` + 最后活跃时间。
- 新映射：服务端分配流并发 `Open{user, tunnel, proto=1}`；客户端建立 connected UDP socket。
- 超时：`udp_idle_timeout`（60 s）无双向数据报 → `Close{idle_timeout}`，删除映射。
- 单隧道并发映射上限 `udp_max_flows`（4096）。
- PP：UDP 入口/出口都不注入；真实 IP 取 UDP 源地址。

## 9. 错误码

统一 `Status` 枚举（`AuthAck.status`、`RegisterAck.status`/entry status、`OpenAck.status`、`Close.error_code` 共用数值）：

| 值 | 名称 | 允许出现的帧 |
|---|---|---|
| 0 | ok | 全部 |
| 1 | bad_version | HandshakeError |
| 2 | bad_mac | HandshakeError |
| 3 | no_suite | HandshakeError |
| 4 | unsupported_caps | HandshakeError、RegisterAck |
| 5 | malformed | HandshakeError、RegisterAck |
| 6 | unknown_tunnel | RegisterAck entry |
| 7 | port_conflict | RegisterAck entry |
| 8 | unauthorized | HandshakeError、RegisterAck、OpenAck、Close |
| 9 | bad_proto | RegisterAck entry |
| 10 | target_unreachable | OpenAck、Close |
| 11 | target_timeout | OpenAck、Close |
| 12 | too_many_streams | OpenAck、Close |
| 13 | too_many_tunnels | RegisterAck 全局 |
| 14 | protocol_error | OpenAck、Close |
| 15 | internal | HandshakeError、全部业务帧 |
| 16 | canceled | OpenAck、Close |
| 17 | idle_timeout | OpenAck、Close |
| 18 | message_too_large | RegisterAck 全局、OpenAck、Close |
| 19 | auth_failed | RegisterAck 全局、Close |

`GoAway.code` 是独立枚举：`0 normal`、`1 scale_down`、`2 protocol_error`、`3 overload`、`4 auth_failed`，不与 `Status` 混用。

## 10. 版本与兼容

- `ver=1`；不兼容变更走 `ver=2` + 新 ALPN / 端口。
- 同版本内的新增能力靠 `caps`/`required_caps`（ADR-0011）；未协商的能力不得发送对应帧。
- v1 帧类型集合冻结；新增帧类型属于不兼容变更，走 v2，不靠“忽略未知类型”扩展。

## 11. 安全注意事项

- 握手明文，但被服务端签名（`sig_s`）和 token HMAC（`mac_c/mac_s2`）覆盖；业务数据不得出现在 `AuthAck` 之前。
- `HandshakeError` 在密钥建立前发送，不签名、不加密；它只是诊断，客户端不得据此做安全判断或自动降级。
- 服务端必须按 `(token_id, client_nonce)` 缓存并拒绝重放，并限制半开握手数量/超时。
- `client_id` 不出现于握手帧；它由服务端 token 配置决定，客户端不能声明。
- TCP/KCP 的帧头不加密，元数据（类型、流号、长度）可被观察；QUIC 的帧头在包保护之内，观察者只能看到包大小与时间。
- TCP/KCP 的会话密钥来自临时 X25519，**前向保密成立**：token 或服务端身份私钥泄露不能解历史流量；KCP 内置 AES-CFB 必须关闭，不能替代应用层 AEAD。
- QUIC 由 TLS 1.3 提供前向保密；应用层 `sig_s` 提供端到端服务端认证。若在中间终止 TLS，帧内容对该中间点可见，但客户端仍能用 `sig_s` 验证源站；数据机密性不能默认仍然端到端。
- token 与身份私钥必须限制文件权限、日志脱敏，并在轮换/吊销时及时失效。
