//! 服务端 TOML 配置加载与校验。
//!
//! P0 只启用 TCP；`listen_kcp` / `listen_quic` 若出现会明确报错，避免静默忽略
//! 用户以为已启用的传输。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ring::rand::SystemRandom;
use serde::Deserialize;
use srcp_core::crypto::{IdentityKey, MAX_MAX_FRAME, PublicKey, TokenSecret, hex_lower};
use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, FlowLimits, STREAM_WINDOW};
use srcp_core::session::validate_identifier;
use srcp_core::wire::Proto;

#[derive(Debug, Deserialize)]
struct RawConfig {
    server: RawServer,
}

#[derive(Debug, Deserialize)]
struct RawServer {
    #[serde(default = "default_public_listen")]
    public_listen: String,
    #[serde(default)]
    identity: Vec<RawIdentity>,
    #[serde(default)]
    token: Vec<RawToken>,
    #[serde(default)]
    tunnel: Vec<RawTunnel>,
    #[serde(default)]
    pool: RawPool,
    #[serde(default = "default_stream_window")]
    stream_window_bytes: u32,
    #[serde(default = "default_connection_window")]
    connection_window_bytes: u32,
    #[serde(default = "default_buffer_bytes")]
    max_client_buffer_bytes: u32,
}

fn default_stream_window() -> u32 {
    STREAM_WINDOW
}

fn default_connection_window() -> u32 {
    CONNECTION_WINDOW
}

fn default_buffer_bytes() -> u32 {
    DEFAULT_BUFFER_BYTES
}

#[derive(Debug, Deserialize)]
struct RawPool {
    #[serde(default = "default_max_data_connections")]
    max_data_connections_per_client: u16,
}

impl Default for RawPool {
    fn default() -> Self {
        Self {
            max_data_connections_per_client: default_max_data_connections(),
        }
    }
}

fn default_public_listen() -> String {
    "0.0.0.0".to_owned()
}

fn default_max_data_connections() -> u16 {
    16
}

#[derive(Debug, Deserialize)]
struct RawIdentity {
    id: String,
    key: PathBuf,
    #[serde(default)]
    cert: Option<PathBuf>,
    #[serde(default)]
    listen_tcp: Option<String>,
    #[serde(default)]
    listen_kcp: Option<String>,
    #[serde(default)]
    listen_quic: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawToken {
    secret: String,
    identity: String,
    client_id: String,
    #[serde(default)]
    users: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct RawTunnel {
    client_id: String,
    #[serde(default = "default_user")]
    user: String,
    name: String,
    proto: String,
    remote_port: u16,
    #[serde(default)]
    bind: Option<String>,
}

fn default_user() -> String {
    "default".to_owned()
}

/// 已加载的身份。
pub struct Identity {
    /// 本地别名。
    pub id: String,
    /// 私钥。
    pub key: IdentityKey,
    /// 公钥。
    pub public: PublicKey,
    /// 该身份暴露的 TCP 控制端口。
    pub listen_tcp: Option<SocketAddr>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .field("key_id", &hex_lower(&self.public.key_id()))
            .field("listen_tcp", &self.listen_tcp)
            .finish_non_exhaustive()
    }
}

/// 已加载的 token。
pub struct Token {
    /// 服务端配置的稳定客户端标识。
    pub client_id: String,
    /// 该 token 绑定的身份别名。
    pub identity: String,
    /// 共享秘密。
    pub secret: TokenSecret,
    /// 允许的 `user` 集合。
    pub users: Vec<String>,
    /// 是否启用。
    pub enabled: bool,
    /// 公开指纹。
    pub token_id: [u8; 16],
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("client_id", &self.client_id)
            .field("identity", &self.identity)
            .field("token_id", &hex_lower(&self.token_id))
            .field("users", &self.users)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// 已校验的隧道。
#[derive(Debug, Clone)]
pub struct Tunnel {
    /// 命名空间。
    pub client_id: String,
    /// 命名空间。
    pub user: String,
    /// 隧道名。
    pub name: String,
    /// 协议；P0 只允许 TCP。
    pub proto: Proto,
    /// 服务端权威端口。
    pub remote_port: u16,
    /// 公网绑定地址。
    pub bind: IpAddr,
}

/// 加载后的服务端配置。
pub struct Config {
    /// 公网入口默认绑定地址。
    pub public_listen: IpAddr,
    /// 身份；同一 `listen_tcp` 允许出现多次并由监听器分组。
    pub identities: Vec<Arc<Identity>>,
    /// token。
    pub tokens: Vec<Arc<Token>>,
    /// 隧道。
    pub tunnels: Vec<Tunnel>,
    /// 每客户端数据连接上限。
    pub max_data_connections_per_client: u16,
    /// 每流初始接收窗口。
    pub stream_window: u32,
    /// 每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 每客户端本地准入上限。
    pub max_client_buffer_bytes: u32,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("public_listen", &self.public_listen)
            .field("identities", &self.identities)
            .field("tokens", &self.tokens)
            .field("tunnels", &self.tunnels)
            .finish()
    }
}

impl Config {
    /// 从文件加载并校验。
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("读取服务端配置 {} 失败", path.display()))?;
        let raw: RawConfig = toml::from_str(&text)
            .with_context(|| format!("解析服务端配置 {} 失败", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        Self::from_raw(raw.server, base)
    }

    fn from_raw(raw: RawServer, base: &Path) -> Result<Self> {
        if raw.identity.is_empty() {
            bail!("至少需要一个 [[server.identity]]");
        }
        if raw.token.is_empty() {
            bail!("至少需要一个 [[server.token]]");
        }
        if raw.tunnel.is_empty() {
            bail!("至少需要一个 [[server.tunnel]]");
        }

        let public_listen: IpAddr = raw
            .public_listen
            .parse()
            .with_context(|| format!("server.public_listen 不是 IP：{}", raw.public_listen))?;

        FlowLimits::new(
            MAX_MAX_FRAME,
            raw.stream_window_bytes,
            raw.connection_window_bytes,
            raw.max_client_buffer_bytes,
        )
        .context("server 三层容量配置非法")?;

        let rng = SystemRandom::new();
        let mut identities = Vec::with_capacity(raw.identity.len());
        let mut aliases = HashSet::new();
        let mut key_ids = HashSet::new();
        let mut has_listener = false;

        for identity in raw.identity {
            if !aliases.insert(identity.id.clone()) {
                bail!("重复的 identity id：{}", identity.id);
            }
            if identity.listen_kcp.is_some() || identity.listen_quic.is_some() {
                bail!(
                    "identity {} 配置了 KCP/QUIC；P0 只实现 TCP，请先移除 listen_kcp/listen_quic",
                    identity.id
                );
            }
            let key_path = resolve(base, &identity.key);
            let key_bytes = std::fs::read(&key_path)
                .with_context(|| format!("读取身份私钥 {} 失败", key_path.display()))?;
            let key = IdentityKey::from_bytes(&key_bytes, &rng)
                .with_context(|| format!("加载身份私钥 {} 失败", key_path.display()))?;
            let public = *key.public();
            if !key_ids.insert(public.key_id()) {
                bail!(
                    "重复的服务端身份公钥（key_id 冲突）：{}",
                    hex_lower(&public.key_id())
                );
            }
            let listen_tcp = match identity.listen_tcp {
                Some(address) => {
                    has_listener = true;
                    Some(address.parse().with_context(|| {
                        format!("identity {} 的 listen_tcp 非法：{address}", identity.id)
                    })?)
                }
                None => None,
            };
            if identity.cert.is_some() {
                // P0 不启动 QUIC；证书字段保留到 P3，不因它失败。
            }
            identities.push(Arc::new(Identity {
                id: identity.id,
                key,
                public,
                listen_tcp,
            }));
        }
        if !has_listener {
            bail!("至少一个 [[server.identity]] 必须配置 listen_tcp");
        }

        let identity_aliases: HashSet<String> = identities
            .iter()
            .map(|identity| identity.id.clone())
            .collect();

        let mut tokens = Vec::with_capacity(raw.token.len());
        let mut token_ids = HashSet::new();
        for token in raw.token {
            if !identity_aliases.contains(&token.identity) {
                bail!(
                    "token 引用了不存在的 identity：{}（client_id={}）",
                    token.identity,
                    token.client_id
                );
            }
            if token.client_id.is_empty() || token.client_id.len() > 64 {
                bail!("token.client_id 长度必须是 1..=64");
            }
            for user in &token.users {
                validate_identifier(user)
                    .with_context(|| format!("token.users 含非法 user：{user}"))?;
            }
            let secret_bytes = decode_secret(&token.secret).with_context(|| {
                format!("token secret 解析失败（client_id={}）", token.client_id)
            })?;
            let secret = TokenSecret::new(secret_bytes)?;
            let token_id = secret.token_id();
            if !token_ids.insert(token_id) {
                bail!("重复的 token_id：{}", hex_lower(&token_id));
            }
            tokens.push(Arc::new(Token {
                client_id: token.client_id,
                identity: token.identity,
                secret,
                users: token.users,
                enabled: token.enabled,
                token_id,
            }));
        }

        let allowed_users = allowed_users_by_client(&tokens);
        let mut tunnels = Vec::with_capacity(raw.tunnel.len());
        let mut tunnel_keys = HashSet::new();
        let mut ports = HashSet::new();

        for tunnel in raw.tunnel {
            if tunnel.proto != "tcp" {
                bail!(
                    "隧道 {}/{} 的 proto={}；P0 只实现 TCP",
                    tunnel.user,
                    tunnel.name,
                    tunnel.proto
                );
            }
            validate_identifier(&tunnel.user)
                .with_context(|| format!("server.tunnel.user 非法：{}", tunnel.user))?;
            validate_identifier(&tunnel.name)
                .with_context(|| format!("server.tunnel.name 非法：{}", tunnel.name))?;
            if tunnel.remote_port == 0 {
                bail!(
                    "隧道 {}/{} 的 remote_port 不能为 0",
                    tunnel.user,
                    tunnel.name
                );
            }
            let key = (
                tunnel.client_id.clone(),
                tunnel.user.clone(),
                tunnel.name.clone(),
            );
            if !tunnel_keys.insert(key) {
                bail!(
                    "重复的隧道：client_id={} user={} name={}",
                    tunnel.client_id,
                    tunnel.user,
                    tunnel.name
                );
            }
            if !ports.insert(tunnel.remote_port) {
                bail!("remote_port {} 被多个隧道占用", tunnel.remote_port);
            }
            let users = allowed_users.get(&tunnel.client_id).with_context(|| {
                format!("隧道引用了没有 token 的 client_id：{}", tunnel.client_id)
            })?;
            if !users.contains(tunnel.user.as_str()) {
                bail!(
                    "client_id={} 的 token 未授权 user={}",
                    tunnel.client_id,
                    tunnel.user
                );
            }
            let bind = match tunnel.bind {
                Some(address) => address
                    .parse()
                    .with_context(|| format!("隧道 bind 不是 IP：{address}"))?,
                None => public_listen,
            };
            tunnels.push(Tunnel {
                client_id: tunnel.client_id,
                user: tunnel.user,
                name: tunnel.name,
                proto: Proto::Tcp,
                remote_port: tunnel.remote_port,
                bind,
            });
        }

        if !(1..=64).contains(&raw.pool.max_data_connections_per_client) {
            bail!("server.pool.max_data_connections_per_client 必须在 1..=64");
        }

        Ok(Self {
            public_listen,
            identities,
            tokens,
            tunnels,
            max_data_connections_per_client: raw.pool.max_data_connections_per_client,
            stream_window: raw.stream_window_bytes,
            connection_window: raw.connection_window_bytes,
            max_client_buffer_bytes: raw.max_client_buffer_bytes,
        })
    }

    /// 按 `key_id` 查找身份。
    pub fn identity_by_key_id(&self, key_id: &[u8; 16]) -> Option<&Arc<Identity>> {
        self.identities
            .iter()
            .find(|identity| &identity.public.key_id() == key_id)
    }

    /// 按 `token_id` 查找 token。
    pub fn token_by_id(&self, token_id: &[u8; 16]) -> Option<&Arc<Token>> {
        self.tokens.iter().find(|token| &token.token_id == token_id)
    }

    /// 按 `(client_id, user, name)` 查找隧道。
    pub fn tunnel(&self, client_id: &str, user: &str, name: &str) -> Option<&Tunnel> {
        self.tunnels.iter().find(|tunnel| {
            tunnel.client_id == client_id && tunnel.user == user && tunnel.name == name
        })
    }
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn decode_secret(value: &str) -> Result<Vec<u8>> {
    if let Some(encoded) = value.strip_prefix("base64:") {
        return base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .context("base64 解码失败");
    }
    if let Some(encoded) = value.strip_prefix("hex:") {
        return decode_hex(encoded.trim()).context("hex 解码失败");
    }
    Ok(value.as_bytes().to_vec())
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex 长度必须是偶数");
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().chunks(2) {
        let text = std::str::from_utf8(chunk)?;
        out.push(u8::from_str_radix(text, 16)?);
    }
    Ok(out)
}

fn allowed_users_by_client(tokens: &[Arc<Token>]) -> HashMap<String, HashSet<String>> {
    let mut out: HashMap<String, HashSet<String>> = HashMap::new();
    for token in tokens.iter().filter(|token| token.enabled) {
        out.entry(token.client_id.clone())
            .or_default()
            .extend(token.users.iter().cloned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_support_base64_hex_and_plain() {
        let raw = [0x11u8; 32];
        let b64 = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        );
        assert_eq!(decode_secret(&b64).expect("base64"), raw);

        let hex = format!("hex:{}", hex_lower(&raw));
        assert_eq!(decode_secret(&hex).expect("hex"), raw);

        let plain = "01234567890123456789012345678901";
        assert_eq!(decode_secret(plain).expect("plain"), plain.as_bytes());
    }

    #[test]
    fn short_token_is_rejected() {
        let secret = decode_secret("base64:AAAA").expect("解码");
        assert!(TokenSecret::new(secret).is_err());
    }
}
