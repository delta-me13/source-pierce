# srcp Wire Protocol v1（草案）

- 状态：草案，跟随 ADR-0011/0012/0013/0014/0015/0016/0018/0019；未冻结，实现前可改（2026-11-21 补充 P1 容量字段、出口 PP 与 `dst_addr` 语义）
- 日期：2026-11-21
- 适用范围：TCP / KCP / QUIC 三种传输上的同一条应用层帧协议

本文把 ADR 的决策落成可实现的字节布局。**ADR 是决策来源，本文是实现细节**；冲突时以 ADR 为准，并回头修本文。

---

## 1. 约定

- 所有整数大端序（network order）。
- `string` = `u16` 字节长度 + UTF-8 字节（长度 ≤1024）。
- `addr` = `family:u8`（4 或 6）+ 4/16 字节地址 + `port:u16be`。地址可以是 `0.0.0.0`/`::`，表示未指定；`Open.dst_addr` 允许未指定，接收方不得把它当成“具体公网地址”做安全判断。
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
| KCP | 每个 srcp 连接一个 KCP conv；客户端控制/数据连接共用一个 UDP socket，服务端按 `(peer, conv)` 路由 | 应用层 AEAD（X25519 会话密钥 + token 认证） |
| QUIC | 一条双向 QUIC 流承载帧协议 | TLS 1.3（**不叠应用层 AEAD**） |

三种传输都跑同一套 `Hello/HelloAck/Auth/AuthAck` 握手，之后跑同一套帧。服务端身份私钥只用于 `sig_s` 与 QUIC 证书；客户端 token 只用于 `mac_c/mac_s2`；QUIC 已有 TLS 1.3 ECDHE，因此不发送应用层 ECDH 公钥、不派生应用层会话密钥。

KCP 传输参数（P4 已实现，ADR-0020）：控制连接与数据连接各一个 conv，客户端共用一个 UDP socket；服务端只接受首个 `PUSH(sn=0)`，默认先回无状态 cookie 挑战（mux 级 `cmd=90`）、客户端回显验证通过后才建会话（ADR-0021；`[server.kcp] cookie=false` 可关闭，回到首包即建会话），建会话前做 IP 预认证与全局/单 IP 容量检查；MTU 1400、`nodelay(10 ms, resend=2)`、收发窗口 256、无 FIN（异常断连靠 90 s 应用层空闲/180 s 会话超时）；不使用 KCP 内置 AES/FEC，业务帧仍走应用层 AEAD；池上限 16。KCP 与 QUIC 同为 UDP，不能共用监听地址。cookie 是传输层构造，不进入应用 wire 协议。

QUIC 传输参数（P3 已实现，ADR-0016）：ALPN 固定 `srcp/1`；每条 QUIC 连接由客户端先开一条双向流，控制连接首帧 `Register`、数据连接首帧 `Attach`，服务端在 TLS（5 s 超时）完成后等首条双向流（10 s 超时），只接受首条；首条之后出现双向流或任何单向流即协议错误并关闭整条连接；不使用 QUIC DATAGRAM，UDP 目标仍走 `Datagram` 帧；`max_idle_timeout` 60 s、`keep_alive` 关闭（应用层 `Ping` 保活）、连接窗口 40 MiB 基准（按应用层 `connection_window` 提升到 ≤64 MiB）/ 流窗口 32 MiB、`initial_mtu` 1200；0-RTT 关闭、session resumption 启用（客户端共享 `QuicConnector`）；证书自签 ECDSA P-256（identity 私钥），客户端按 SPKI 全 32 字节 pin + 有效期校验，跳过 SAN/hostname；共享监听地址按 SNI `<key_id_hex>.srcp` 选择证书，单 identity 端口允许无 SNI 或任意 SNI（回退唯一证书）。QUIC 业务帧 `flags.bit1=0`，zstd 仍可协商；池上限 16。

### 2.2 消息序列

```text
client                                  server
  |-- Hello{ver,caps,required_caps,      |
  |          key_id,token_id,             |
  |          client_nonce,ecdh_pk,...     |
  |          max_frame,stream_window,     |
  |          connection_window,           |
  |          buffer_bytes} -------------->|
  |<-- HelloAck{ver,caps,required_caps,   |
  |             key_id,server_nonce,      |
  |             ecdh_pk,suite,max_frame,  |
  |             stream_window,            |
  |             connection_window,        |
  |             buffer_bytes,sig_s} ------|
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
- P1 的 `stream_window`/`connection_window`/`buffer_bytes` 位于 `CH`/`SH` 中，因此自动被 `sig_s`、`mac_c`、`mac_s2` 的转录覆盖；不需要新增 KDF 标签。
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
| `stream_window` | u32 | 每流初始接收窗口，64 KiB–4 MiB，默认 256 KiB |
| `connection_window` | u32 | 每数据连接初始接收窗口，256 KiB–64 MiB，默认 8 MiB |
| `buffer_bytes` | u32 | 每客户端本地准入上限，1 MiB–1 GiB，默认 32 MiB；不是线上窗口 |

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
| `stream_window` | u32 | `min(双方)`，生效流窗口 |
| `connection_window` | u32 | `min(双方)`，生效连接窗口 |
| `buffer_bytes` | u32 | `min(双方)`，生效本地准入上限 |
| `sig_s` | [u8;64] | 服务端身份私钥签名，见 2.3 |

- 容量字段协商：双方各自校验本地值在范围内，再对每个字段取 `min`；合并后必须满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer_bytes`，否则服务端回 `HandshakeError{status=unsupported_caps}`（单边越界回 `malformed`）。`HelloAck` 中填生效值，客户端必须按 `HelloAck` 的值执行，不得再使用自己的原始值。
- `buffer_bytes` 是本地准入，不产生线上信用；它只约束“可排队字节”，真正的发送信用仍是流窗口与连接窗口。
- P1 与 P0 的 `Hello/HelloAck` 不兼容（P0 没有这三个字段）；v1 尚未发布，不做兼容解析。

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
- `max_data_connections` 是服务端的并发上限；客户端实际池大小 `min(desired, max_data_connections)`，不得对超出部分发注定失败的 `Attach`。

### 4.3 Attach（0x10）

```
u64    session_id
u8[16] attach_token
```

- 数据连接在 `AuthAck` 之后**第一条**帧必须为 `Attach`，否则协议错误。
- 服务端校验通过后才把该连接加入池；之后才可能收到 `Open`。`attach_token` 是会话级**并发配额**：有效期与控制连接一致，不设独立 TTL；每条成功 `Attach` 占用一个槽，数据连接关闭释放，活跃槽数不得超过 `max_data_connections`；失败计入限速。
- 校验失败：token 无效/会话不存在回 `GoAway{auth_failed}`；活跃槽已满回 `GoAway{overload}`；两者都关闭连接。
- 客户端应在 `Attach` 成功后把该连接计入池；连接关闭（含被 `GoAway` 关闭）后释放槽，并按目标池大小补建。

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
- `dst_addr` 是 **best-effort 的公网入口地址**，不是本地 `target`：TCP 取 accepted `local_addr()`（取不到时用监听地址），UDP 取 socket `local_addr()`。通配绑定时 IP 可以是 `0.0.0.0`/`::`；NAT/反代后是 NAT 后的地址。出口 PP 原样使用该值；审计不依赖它（ADR-0015）。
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

- 单报总长 ≤65507；超过 `udp_max_datagram` 丢弃。
- 同一数据报的分片不得与其他数据报交错。
- 仅允许出现在 `proto=udp` 的流上；`Data` 与 `Datagram` 不得混用。
- 接收方在新 `FIRST` 到达时若存在未完成数据报，丢弃残片。

### 5.5 WindowUpdate（0x08）

```
u32 delta
```

- `stream_id=0` 表示连接级窗口，否则为流级；两级窗口分别维护，`Data` 同时消耗两级，`Datagram` 不消耗。
- 初始值来自握手的 `stream_window`/`connection_window`（生效值）；窗口不得超过上限（流 4 MiB、连接 64 MiB），溢出即协议错误。
- 接收方在字节写出/释放后分别回填流级和连接级 `WindowUpdate`；只回填一级会让另一级先耗尽。

### 5.6 Close（0x09）

```
u8  flags      # 1=FIN, 4=RST；bit1/2 保留为 0
u16 error_code
```

- `FIN`：发送方不再发送 `Data`，仍可接收；单向生效。
- 双方各自发出 `FIN` 后才回收 `stream_id`；`RST` 立即释放双向缓冲。
- `stream_id` 永不复用；不再使用 `FIN_R/FIN_W`。
- 回收后指向该 `stream_id` 的迟到 `Data`/`Datagram` 直接丢弃、不计协议错误（与迟到 `OpenAck` 忽略同语义）；协议不匹配的 `Data`/`Datagram`（如 TCP 流上的 `Datagram`）仍是协议错误。

## 6. 流控与状态机

- 三层容量：流窗口默认 256 KiB（64 KiB–4 MiB）、连接窗口默认 8 MiB（256 KiB–64 MiB）、每客户端本地准入默认 32 MiB（1 MiB–1 GiB）。三者由 `Hello/HelloAck` 协商，生效值逐项取 `min`，并满足 `max_frame ≤ stream_window ≤ connection_window ≤ buffer_bytes`；违反即握手失败。
- 窗口是**双向独立**的：每个方向各自维护流窗口和连接窗口；`Data` 同时消耗两级信用，`Datagram` 两者都不消耗。接收方写出/释放字节后分别回填流级与连接级 `WindowUpdate`。
- `buffer_bytes` 是两端各自的**本地准入上限，不是线上窗口**：服务端跨所有数据连接统计访客侧排队字节，客户端统计目标侧排队字节；TCP 达到上限时停止读取对应源，UDP 准入不足时丢弃整个数据报，不阻塞连接。
- 初始 `connection_window` 不得超过 `buffer_bytes`；运行中连接窗口可增长到 64 MiB，但本地排队字节始终以 `buffer_bytes` 为硬上限，表现为 TCP 背压而不是内存放大。
- 状态：`Opening → Open → HalfClosedLocal/Remote → Closed`；非法迁移即协议错误。
- 空闲：TCP 流 300 s；UDP 流 60 s；连接 `Ping` TCP 30 s、UDP 15 s，3 次无 `Pong` 断开。

## 7. 连接池

- 控制连接：每客户端一条，只承载握手、`Register`、`Ping/Pong`、`GoAway`；第一帧必须是 `Register`。
- 数据连接：`data_connections = N`（1..=64）或 `auto`；每条独立握手 + `Attach`，第一帧必须是 `Attach`。QUIC 构建下 N 上限为 16（每条数据连接 = 1 条 QUIC 连接 + 1 次 TLS 握手，ADR-0016）。`attach_token` 是控制连接生命周期内的并发配额，不设独立 TTL；每条成功 `Attach` 占一个槽，连接关闭释放。
- 路由键：`(client_id, user, name)`；`client_id` 来自 token，`key_id/identity` 不进入路由键（ADR-0019）。
- QUIC：每条数据连接 = 一条独立 QUIC 连接 + 一条双向流；控制连接独立；`N` 条数据连接 = `N` 条 QUIC 连接 + 1 条控制连接（ADR-0016 方案 A）。
- 控制连接收到 `Attach`/`Open`/`Data`/`Datagram` 为协议错误；数据连接收到 `Register` 同样为协议错误。
- 流分配：服务端按“活跃流最少”选择数据连接，并列时轮询；`stream_id` 每连接独立、从 1 单调递增；日志/指标必须带 `conn_id`（服务端本地分配，不在线上）。
- 自动扩缩容在客户端执行；服务端只做 `max_data_connections_per_client` 上限。客户端池大小取 `min(desired, RegisterAck.max_data_connections)`，槽满时服务端回 `GoAway{overload}`，客户端降低并发而不是重试风暴。
- 缩容：客户端在目标数据连接上发 `GoAway{scale_down}`；服务端收到后停止在该连接分配新流，已有流继续，在途流结束或 30 s 后由服务端关闭；客户端标记 draining，继续服务已分配流，35 s 仍未关闭则强制关闭。
- 单条数据连接断开只 RST 其上的流并释放 `attach_token` 槽；控制连接断开关闭全部数据连接并使 token 失效。

## 8. UDP 转发

- 映射键：`(client_id, user, tunnel, visitor_addr)`；映射值：`(data_conn, stream_id)` + 最后活跃时间 + 收/发数据报与字节计数 + 分因丢弃计数。入口 PP 开启时 `visitor_addr` 取 PP 解析出的真实源地址。
- 新映射：服务端分配流并发 `Open{user, tunnel, proto=1}`；客户端建立 connected UDP socket。
- 超时：`udp_idle_timeout`（60 s）无双向数据报 → `Close{idle_timeout}`，删除映射；客户端同样按该超时关闭本地 socket。
- 单隧道并发映射上限 `udp_max_flows`（4096），超出丢弃新访客数据报。
- 队列：**服务端访客→隧道方向**每条流按 `udp_queue_depth`（数据报数）与 `udp_queue_bytes`（字节数）双上限排队，同时占用该客户端的 `buffer_bytes` 本地准入；任一上限不足时丢弃整个数据报，不阻塞数据连接。服务端反向与客户端隧道→目标方向只有固定深度的流事件通道 + `buffer_bytes` 准入，没有每流字节上限；客户端目标→隧道方向不设应用层队列，由数据连接写队列反压。计数：服务端每 60 s 输出隧道级统计（新建流、收/发报数与字节、分因丢弃），有丢弃的流在关闭时额外输出一条；客户端在流关闭且有超长丢弃时输出一条。
- 分片重组：每会话所有 UDP 流的未完成分片共享 8 MiB 预算；预算不足时丢弃该数据报残片，不影响其他流。
- PP 出口：`[[client.tunnel]].proxy_protocol = "v2"` 时，每个数据报写入 PP v2 `Protocol::Datagram` header，header + payload 必须在同一个 datagram 内；`v1` + UDP 是配置错误。IPv4 header 28 B、IPv6 52 B，业务 payload 上限为 `min(udp_max_datagram, 65507 - header_len)`，超限丢弃整个数据报。本地 UDP 服务必须逐个 datagram 解析。
- PP 入口：`[[server.tunnel]].proxy_protocol = "v2"`，可配 `proxy_protocol_port` 使用独立端口；强制 `trusted_proxies`，按每个 datagram 独立解析，失败丢弃该数据报，不回退裸数据；KCP/QUIC 不做 PP。回包发往 socket 对端（反代/LB），不是声称的源地址。
- `dst_addr`：取隧道 socket `local_addr()`；入口 PP 解析出 destination 时优先使用它。通配时为 `0.0.0.0`/`::`，端口为 `remote_port`。它是 best-effort，不是本地 `target`，也没有 `public_addr` 配置项。
- TCP 入口 PP：`[[server.tunnel]].proxy_protocol = "v1"|"v2"`，必须配 `trusted_proxies`；`proxy_protocol_port` 存在时 `remote_port` 保持直连，否则 `remote_port` 只接受 PP。最多读 536 B / 5 s，解析失败直接断开；解析出的源地址写入 `Open.src_addr`，destination 优先写入 `Open.dst_addr`。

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

- `Attach` 槽满用 `GoAway{overload}`；token 无效用 `GoAway{auth_failed}`。
- `src_addr` 与具体的 `dst_addr` 地址族不一致（IPv4-mapped 归一化后）时，用 `Status::protocol_error` 拒绝，不写半截 PP header；不新增错误码。
- `dst_addr` 的 IP 为 `0.0.0.0`/`::` 不算地址族错误；按源地址族选择未指定地址即可。

## 10. 版本与兼容

- `ver=1`；不兼容变更走 `ver=2` + 新 ALPN / 端口。
- 同版本内的新增能力靠 `caps`/`required_caps`（ADR-0011）；未协商的能力不得发送对应帧。
- v1 帧类型集合冻结；新增帧类型属于不兼容变更，走 v2，不靠“忽略未知类型”扩展。
- P1 在 `Hello/HelloAck` 末尾增加三个 `u32` 容量字段，因此 **P0 与 P1 线上不兼容**。v1 尚未发布，本次不保留 P0 兼容；部署时必须两端同时升级。若未来 v1 已发布，同类扩展需走 `ver=2` 或 `caps` 条件解析。

## 11. 安全注意事项

- 握手明文，但被服务端签名（`sig_s`）和 token HMAC（`mac_c/mac_s2`）覆盖；业务数据不得出现在 `AuthAck` 之前。
- `HandshakeError` 在密钥建立前发送，不签名、不加密；它只是诊断，客户端不得据此做安全判断或自动降级。
- 服务端必须按 `(token_id, client_nonce)` 缓存并拒绝重放，并限制半开握手数量/超时。
- `client_id` 不出现于握手帧；它由服务端 token 配置决定，客户端不能声明。
- TCP/KCP 的帧头不加密，元数据（类型、流号、长度）可被观察；QUIC 的帧头在包保护之内，观察者只能看到包大小与时间。
- TCP/KCP 的会话密钥来自临时 X25519，**前向保密成立**：token 或服务端身份私钥泄露不能解历史流量；KCP 实现不启用内置加密；`kcp 0.5.3` 没有任何 CRC/校验和（标准 KCP 协议本身也无完整性机制），伪造与损坏包只被应用层 AEAD 与握手签名拒绝。
- QUIC 由 TLS 1.3 提供前向保密；应用层 `sig_s` 提供端到端服务端认证。若在中间终止 TLS，帧内容对该中间点可见，但客户端仍能用 `sig_s` 验证源站；数据机密性不能默认仍然端到端。
- token 与身份私钥必须限制文件权限、日志脱敏，并在轮换/吊销时及时失效。
