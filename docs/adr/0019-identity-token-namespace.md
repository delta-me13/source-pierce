# ADR-0019：服务端身份密钥、客户端 token 与 user 命名空间

- 状态：已接受（2026-11-20 建立；2026-11-21 补充 token_id 派生、同协议共端口、移除 allow_client）
- 日期：2026-11-20（2026-11-21 修订）
- 关联：ADR-0011、ADR-0012、ADR-0014、ADR-0016

## 背景

ADR-0011 原先用**全局 PSK** 同时完成服务端认证、客户端认证和会话密钥派生。这带来三个问题：

- 无法吊销单个客户端；一个 PSK 泄露影响所有客户端；
- PSK 参与密钥派生，泄露后可解密历史流量；
- QUIC 必须使用 TLS 证书，PSK 无法直接用于 `rustls` 的证书校验。

同时，部署上需要：

- 服务端可以为不同客户端准备**多套身份密钥和多套 token**；
- 客户端只拿“服务端公钥 + token”就能连接，不需要证书文件或全局 PSK；
- 同一个客户端可以给不同隧道指定 `user`，隔离隧道命名空间，便于分组管理。

因此把“身份”“凭据”“命名空间”拆成三个独立概念。

## 决策

### 服务端身份密钥

1. **一个身份 = 一对 ECDSA P-256 密钥**（`sk_i` / `pk_i`）。服务端可同时持有多套身份，分别给不同客户端/租户使用。
2. `key_id = SHA-256(SPKI(pk_i))[0..16]`（16 字节，公钥指纹）；客户端可从公钥自行计算，不需要额外分配 ID。
   配置里的 `id`（如 `k1`）只是本地别名；token 的 `identity` 引用该别名，服务端运行时映射到公钥指纹 `key_id`。
3. 私钥**只用于两件事**：签名握手转录（`sig_s`）和签发 QUIC 自签证书；**绝不参与会话密钥派生或数据加密**。
4. 客户端只需持有服务端公钥（一个或多个，用于轮换）；QUIC 侧仍由服务端用该密钥生成自签证书，客户端按 SPKI pin 校验。
5. 多身份用于不同客户端连接或轮换。每个 `[[server.identity]]` 可直接配置 `listen_tcp` / `listen_kcp` / `listen_quic`（同一个 identity 可同时启用三种协议）；不同 identity 对同一协议声明相同地址时，服务端自动合并为一个监听器：TCP/KCP 按 `Hello.key_id` 选身份，QUIC 按 SNI 选证书。不同协议分开监听；KCP 与 QUIC 同为 UDP，不能共用同一地址。

### 客户端 token

6. **token = 每个客户端独立的共享秘密**，≥32 字节随机值；`token_id = SHA-256(token_secret)[0..16]`（公开指纹，不单独配置）。token 必须是高熵随机值，否则指纹可被离线枚举。
7. 服务端维护 token 列表：

   ```text
   token_id(secret 指纹) → { secret, identity, client_id, users[], enabled }
   ```

   - `identity`：该 token 只能配对的服务器身份别名，解析后必须等于 `key_id`，防止拿 A 的 token 去连 B 的私钥；
   - `client_id`：稳定的客户端/租户标识，由服务端配置决定，**不由客户端声明**；
   - `users[]`：该 token 允许使用的 `user` 集合；
   - `enabled`：用于单独吊销。
8. 同一 `client_id` 可同时有多个 token（新旧并行），用于轮换；禁用旧 token 即吊销该客户端，不影响其他客户端。
9. token **只用于客户端认证和密钥确认**（`mac_c` / `mac_s2`），不进入任何会话密钥的 HKDF。

服务端配置示例：

```toml
[[server.identity]]
id          = "k1"             # 本地别名；线上 key_id 为公钥指纹
cert        = "server-k1.crt"
key         = "server-k1.key"
listen_tcp  = "0.0.0.0:7001"
listen_kcp  = "0.0.0.0:7002"
listen_quic = "0.0.0.0:7003"   # 与 k2 共用同一 QUIC 端口

[[server.identity]]
id          = "k2"
cert        = "server-k2.crt"
key         = "server-k2.key"
listen_tcp  = "0.0.0.0:7001"   # 与 k1 共用 TCP 端口
listen_kcp  = "0.0.0.0:7002"
listen_quic = "0.0.0.0:7003"   # 与 k1 共用 QUIC 端口，SNI 选证书

[[server.token]]
secret    = "base64:..."       # ≥32B；token_id 由 secret 计算
identity  = "k1"
client_id = "office-a"
users     = ["alice", "bob"]
enabled   = true
```

### 客户端配置

10. 客户端配置只需要：

    ```toml
    server_public_key = "server-k1.pub"  # 对应一个 key_id
    token             = "base64:..."     # ≥32B；token_id 由 secret 计算
    ```

    每条隧道再配置 `user`、`name`、`target`。客户端不需要 `token_id`、证书文件、CA 或全局 PSK；`token_id` 由 token 计算，是公开指纹。
11. `client_id` 由服务端 token 配置决定；客户端可用它做日志标签，但不能用它改变授权。

### user 命名空间

12. **隧道路由键 = `(client_id, user, name)`**。`client_id` 来自 token，是稳定租户标识；`key_id`/identity **不进入命名空间**。
13. 因此：

    - 换服务端身份密钥、轮换 token（只要 `client_id` 不变）都不会改隧道名；
    - 不同 `client_id` 可以使用相同的 `(user, name)`，互不冲突；
    - 同一 `client_id` 下，不同 `user` 可以拥有同名隧道，靠 `user` 隔离。
14. `user` 可省略，默认 `"default"`；建议显式配置。字符集 `[a-z0-9][a-z0-9_-]{0,31}`（≤32 字节）；`name` 同样限制。
15. 服务端 `[[server.tunnel]]` 配置包含 `client_id + user + name + proto + remote_port`；`remote_port` 仍全局唯一，端口权威在服务端。`client_id` 来自 token，不再使用独立的 `allow_client` 白名单。
16. token 的 `users[]` 是授权上限；`Register` 中出现的 `(client_id, user, name)` 必须同时存在于服务端 tunnel 配置和 token 的 `users` 允许集合中。

### 握手绑定

17. `Hello` 携带 `key_id` 与 `token_id`；服务端按 `key_id` 选身份、按 `token_id` 选 token，并校验 `token.identity` 解析出的 `key_id` 与 `Hello.key_id` 一致。
18. 服务端用身份私钥对握手转录签名（`sig_s`），客户端用对应公钥验签；客户端用 token 计算 `mac_c`，服务端用 token 校验。两者共同覆盖 `key_id`、`token_id`、nonce、套件、`caps`，防止替换与降级。隧道注册与 `user` 在握手之后的会话内传输，由 AEAD/TLS 保护，并受 token 的 `users[]` 与服务端 tunnel 配置授权。
19. `client_id` 不出现于任何握手帧；服务端从 token 得到它，并把它绑定到本次会话。

## 理由

- 身份密钥与 token 分离：token 泄露只能冒充客户端，不能冒充服务端；私钥泄露只能冒充服务端，不能冒充客户端。两者同时泄露才是完整冒充。
- 身份密钥不参与 KDF：私钥泄露不能解密历史流量；token 也不参与 KDF：token 泄露不能解密历史流量。前向保密由 ADR-0011 的临时 X25519 提供。
- `(client_id, user, name)` 与密钥解耦：轮换密钥/token 不会造成隧道改名或端口迁移，运维上可以把“身份”“凭据”“命名空间”分别管理。
- 多 token 使单客户端吊销和灰度轮换成为可能，弥补全局 PSK 的缺陷。
- 客户端只依赖公钥 + token，符合自托管、无 CA、无 ACME 的部署前提。

## 后果

- 服务端配置从单一 PSK 变成多身份 + 多 token；需要明确私钥和 token 文件的权限、备份与轮换流程。
- 客户端多一个必填项公钥/公钥集；QUIC 的 `server_name` 可选（单 identity 端口用地址，共享端口用 `<key_id_hex>.srcp`）；证书只校验 SPKI pin + 有效期，不校验 SAN/hostname（ADR-0016）。
- 同一 `client_id` 的 token 轮换必须保持 `client_id` 不变；否则隧道命名空间会变化。
- `user` 是命名空间标签，不是操作系统用户；服务端授权同时依赖 token 的 `users[]` 和 `[[server.tunnel]]` 配置。
- 若私钥与 token 同时泄露，攻击者可完整冒充该客户端与服务端；轮换与吊销是唯一补救。
- 仍然没有“客户端私钥”：客户端持有共享 token，token 泄露即可冒充该客户端，直到被禁用。

## 备选方案

- **继续用全局 PSK**：实现最简单，但无法按客户端吊销，且 PSK 泄露影响所有客户端；否决。
- **只用 token、不保留服务端身份密钥**：token 同时成为服务端与客户端的信任根；token 泄露即可双向冒充，QUIC 也无法稳定 pin；否决。
- **客户端证书代替 token**：客户端需要私钥，违背“客户端只需要公钥 + token”；否决。
- **每个 user 一个 token**：隔离更细，但一个客户端多 user 时要管理多个 token；选择“一个 token 允许一组 user”，需要更细隔离时可拆成多个 token。
