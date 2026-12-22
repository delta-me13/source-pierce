//! 服务端 TOML 配置加载与校验。
//!
//! P4 启用 TCP、KCP 与 QUIC；三种传输可以同时监听不同地址。
//! Compio 后端已接入 TCP/QUIC 控制监听，KCP 尚未接入并由启动前的
//! `validate_compio` 门禁 fail-closed 拒绝。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ring::rand::SystemRandom;
use serde::Deserialize;
use srcp_core::crypto::{IdentityKey, MAX_MAX_FRAME, PublicKey, TokenSecret, hex_lower};
use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, FlowLimits, STREAM_WINDOW};
use srcp_core::session::validate_identifier;
use srcp_core::wire::Proto;
use srcp_proxy::ProxyProtocol;
use srcp_transport::KcpOptions;

use crate::trust::TrustedProxies;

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
    trusted_proxies: Vec<String>,
    #[serde(default)]
    pool: RawPool,
    #[serde(default)]
    kcp: RawKcp,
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

/// KCP 参数；字段缺省时使用 `KcpOptions::default()`。
#[derive(Debug, Default, Deserialize)]
struct RawKcp {
    mtu: Option<usize>,
    nodelay: Option<bool>,
    interval: Option<i32>,
    resend: Option<i32>,
    no_congestion: Option<bool>,
    send_window: Option<u16>,
    receive_window: Option<u16>,
    session_timeout_secs: Option<u64>,
    close_timeout_secs: Option<u64>,
    /// 无状态 cookie 可达性预认证（ADR-0021）；缺省开启。
    cookie: Option<bool>,
    /// cookie 有效期（秒）；缺省 30，1..=600（不超过 cookie 密钥保留窗口）。
    cookie_ttl_secs: Option<u64>,
}

impl RawKcp {
    fn into_options(self) -> Result<KcpOptions> {
        let mut options = KcpOptions::default();
        if let Some(value) = self.mtu {
            options.mtu = value;
        }
        if let Some(value) = self.nodelay {
            options.nodelay = value;
        }
        if let Some(value) = self.interval {
            options.interval = value;
        }
        if let Some(value) = self.resend {
            options.resend = value;
        }
        if let Some(value) = self.no_congestion {
            options.no_congestion = value;
        }
        if let Some(value) = self.send_window {
            options.send_window = value;
        }
        if let Some(value) = self.receive_window {
            options.receive_window = value;
        }
        if let Some(value) = self.session_timeout_secs {
            options.session_timeout = Duration::from_secs(value);
        }
        if let Some(value) = self.close_timeout_secs {
            options.close_timeout = Duration::from_secs(value);
        }
        options
            .validate()
            .context("server.kcp 参数非法")
            .map(|()| options)
    }
}

/// 两个 UDP 监听地址是否可能冲突。通配地址与同端口的任意具体地址视为冲突。
fn udp_addresses_conflict(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port()
        && (left.ip() == right.ip() || left.ip().is_unspecified() || right.ip().is_unspecified())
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
    #[serde(default = "default_proxy_protocol")]
    proxy_protocol: String,
    #[serde(default)]
    proxy_protocol_port: Option<u16>,
    #[serde(default = "default_udp_idle_secs")]
    udp_idle_timeout: u64,
    #[serde(default = "default_udp_max_flows")]
    udp_max_flows: usize,
    #[serde(default = "default_udp_max_datagram")]
    udp_max_datagram: usize,
    #[serde(default = "default_udp_queue_depth")]
    udp_queue_depth: usize,
    #[serde(default = "default_udp_queue_bytes")]
    udp_queue_bytes: u64,
    #[serde(default)]
    udp_rate_limit_pps: u32,
}

fn default_user() -> String {
    "default".to_owned()
}

fn default_proxy_protocol() -> String {
    "off".to_owned()
}

fn default_udp_idle_secs() -> u64 {
    60
}

fn default_udp_max_flows() -> usize {
    4096
}

fn default_udp_max_datagram() -> usize {
    srcp_core::udp::MAX_DATAGRAM
}

fn default_udp_queue_depth() -> usize {
    256
}

fn default_udp_queue_bytes() -> u64 {
    1024 * 1024
}

/// UDP 隧道的队列、映射与超时参数。
#[derive(Debug, Clone, Copy)]
pub struct UdpConfig {
    /// 无双向数据报后的空闲关闭时间。
    pub idle_timeout: Duration,
    /// 每隧道最大并发访客映射。
    pub max_flows: usize,
    /// 单个业务数据报上限（不含 PP header）。
    pub max_datagram: usize,
    /// 每条流最多排队的数据报数量。
    pub queue_depth: usize,
    /// 每条流最多排队的字节数。
    pub queue_bytes: u64,
    /// 每条流的入站包速率上限；0 表示不限制。
    pub rate_limit_pps: u32,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(default_udp_idle_secs()),
            max_flows: default_udp_max_flows(),
            max_datagram: default_udp_max_datagram(),
            queue_depth: default_udp_queue_depth(),
            queue_bytes: default_udp_queue_bytes(),
            rate_limit_pps: 0,
        }
    }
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
    /// 该身份暴露的 KCP 控制端口。
    pub listen_kcp: Option<SocketAddr>,
    /// 该身份暴露的 QUIC 控制端口。
    pub listen_quic: Option<SocketAddr>,
    /// 可选的 QUIC 证书 PEM；为空时启动期用私钥自签。
    pub cert: Option<PathBuf>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .field("key_id", &hex_lower(&self.public.key_id()))
            .field("listen_tcp", &self.listen_tcp)
            .field("listen_kcp", &self.listen_kcp)
            .field("listen_quic", &self.listen_quic)
            .field("cert", &self.cert)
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
    /// 协议：TCP 或 UDP。
    pub proto: Proto,
    /// 服务端权威端口。
    pub remote_port: u16,
    /// 公网绑定地址。
    pub bind: IpAddr,
    /// 入口 PROXY protocol；TCP 在监听端口解析，UDP 按每个数据报解析。
    pub proxy_protocol: ProxyProtocol,
    /// 独立的入口 PP 端口；为空时 `remote_port` 本身要求 PP。
    pub proxy_protocol_port: Option<u16>,
    /// UDP 参数；TCP 隧道忽略。
    pub udp: UdpConfig,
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
    /// 入口 PP 可信源网段。
    pub trusted_proxies: TrustedProxies,
    /// KCP 参数。
    pub kcp: KcpOptions,
    /// KCP 无状态 cookie 可达性预认证开关（ADR-0021）；默认开启。
    pub kcp_cookie: bool,
    /// cookie 有效期。
    pub kcp_cookie_ttl: Duration,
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
        let trusted_proxies = TrustedProxies::parse(&raw.trusted_proxies)
            .context("server.trusted_proxies 含非法 CIDR")?;
        let kcp_cookie = raw.kcp.cookie.unwrap_or(true);
        let kcp_cookie_ttl_secs = raw.kcp.cookie_ttl_secs.unwrap_or(30);
        if !(1..=600).contains(&kcp_cookie_ttl_secs) {
            bail!(
                "server.kcp.cookie_ttl_secs 必须在 1..=600 之间（不超过 cookie 密钥保留窗口：轮换周期 × 2）"
            );
        }
        let kcp_cookie_ttl = Duration::from_secs(kcp_cookie_ttl_secs);
        let kcp = raw.kcp.into_options()?;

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
            let listen_kcp = match identity.listen_kcp {
                Some(address) => {
                    has_listener = true;
                    Some(address.parse().with_context(|| {
                        format!("identity {} 的 listen_kcp 非法：{address}", identity.id)
                    })?)
                }
                None => None,
            };
            let listen_quic = match identity.listen_quic {
                Some(address) => {
                    has_listener = true;
                    Some(address.parse().with_context(|| {
                        format!("identity {} 的 listen_quic 非法：{address}", identity.id)
                    })?)
                }
                None => None,
            };
            let cert = identity.cert.map(|path| resolve(base, &path));
            identities.push(Arc::new(Identity {
                id: identity.id,
                key,
                public,
                listen_tcp,
                listen_kcp,
                listen_quic,
                cert,
            }));
        }
        if !has_listener {
            bail!("至少一个 [[server.identity]] 必须配置 listen_tcp、listen_kcp 或 listen_quic");
        }

        // KCP 与 QUIC 都是 UDP，不能在同一地址上同时监听。即使地址字符串
        // 不完全相同，通配地址与具体地址在端口相同时也可能冲突，这里提前报错。
        for kcp_identity in &identities {
            let Some(kcp_address) = kcp_identity.listen_kcp else {
                continue;
            };
            for quic_identity in &identities {
                let Some(quic_address) = quic_identity.listen_quic else {
                    continue;
                };
                if udp_addresses_conflict(kcp_address, quic_address) {
                    bail!(
                        "identity {} 的 listen_kcp={kcp_address} 与 identity {} 的 listen_quic={quic_address} 冲突（同为 UDP）",
                        kcp_identity.id,
                        quic_identity.id
                    );
                }
            }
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
        let mut ingress_proxy_enabled = false;

        for tunnel in raw.tunnel {
            let proto = match tunnel.proto.as_str() {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                other => bail!(
                    "隧道 {}/{} 的 proto={other}；只支持 tcp / udp",
                    tunnel.user,
                    tunnel.name
                ),
            };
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
            if !ports.insert((proto, tunnel.remote_port)) {
                bail!(
                    "{} remote_port {} 被多个隧道占用",
                    tunnel.proto,
                    tunnel.remote_port
                );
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
            let proxy_protocol = match tunnel.proxy_protocol.as_str() {
                "off" => ProxyProtocol::Off,
                "v1" if proto == Proto::Tcp => ProxyProtocol::V1,
                "v1" => bail!(
                    "隧道 {}/{} 是 UDP，入口 proxy_protocol 只允许 v2",
                    tunnel.user,
                    tunnel.name
                ),
                "v2" => ProxyProtocol::V2,
                other => bail!(
                    "隧道 {}/{} 的 proxy_protocol={other} 非法（off / v1 / v2）",
                    tunnel.user,
                    tunnel.name
                ),
            };
            if proxy_protocol == ProxyProtocol::Off && tunnel.proxy_protocol_port.is_some() {
                bail!(
                    "隧道 {}/{} 配置了 proxy_protocol_port 但 proxy_protocol=off",
                    tunnel.user,
                    tunnel.name
                );
            }
            if proxy_protocol != ProxyProtocol::Off {
                ingress_proxy_enabled = true;
                if let Some(port) = tunnel.proxy_protocol_port {
                    if port == 0 {
                        bail!(
                            "隧道 {}/{} 的 proxy_protocol_port 不能为 0",
                            tunnel.user,
                            tunnel.name
                        );
                    }
                    if !ports.insert((proto, port)) {
                        bail!("{} proxy_protocol_port {port} 被多个隧道占用", tunnel.proto);
                    }
                }
            }
            let udp = UdpConfig {
                idle_timeout: Duration::from_secs(tunnel.udp_idle_timeout),
                max_flows: tunnel.udp_max_flows,
                max_datagram: tunnel.udp_max_datagram,
                queue_depth: tunnel.udp_queue_depth,
                queue_bytes: tunnel.udp_queue_bytes,
                rate_limit_pps: tunnel.udp_rate_limit_pps,
            };
            if proto == Proto::Udp {
                validate_udp_config(&tunnel.user, &tunnel.name, &udp)?;
            }
            tunnels.push(Tunnel {
                client_id: tunnel.client_id,
                user: tunnel.user,
                name: tunnel.name,
                proto,
                remote_port: tunnel.remote_port,
                bind,
                proxy_protocol,
                proxy_protocol_port: tunnel.proxy_protocol_port,
                udp,
            });
        }

        if ingress_proxy_enabled && trusted_proxies.is_empty() {
            bail!("启用入口 PROXY protocol 时必须配置非空 server.trusted_proxies");
        }

        if !(1..=64).contains(&raw.pool.max_data_connections_per_client) {
            bail!("server.pool.max_data_connections_per_client 必须在 1..=64");
        }

        Ok(Self {
            public_listen,
            kcp,
            kcp_cookie,
            kcp_cookie_ttl,
            identities,
            tokens,
            tunnels,
            max_data_connections_per_client: raw.pool.max_data_connections_per_client,
            stream_window: raw.stream_window_bytes,
            connection_window: raw.connection_window_bytes,
            max_client_buffer_bytes: raw.max_client_buffer_bytes,
            trusted_proxies,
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

    /// Compio 后端的能力门禁（TCP/QUIC）。
    ///
    /// - 控制监听：允许 TCP 与 QUIC；若任何 identity 配置了 `listen_kcp`，
    ///   fail-closed 并提示改用 Tokio 后端（Compio 尚未接入 KCP）。
    /// - 入口 PROXY protocol（v1/v2、独立 `proxy_protocol_port`、`trusted_proxies`）
    ///   已实现，配置加载阶段完成的校验（`proxy_protocol_port` 不能为 0 /
    ///   端口冲突 / 启用 PP 时必须非空 `trusted_proxies`）同样适用于 Compio，
    ///   不再额外拒绝。
    /// - UDP 隧道尚未接入：不在此拒绝，由运行时显式跳过并提示，不阻塞
    ///   TCP/QUIC 控制监听启动（保持既有语义）。
    /// - 后续未实现能力应继续在此 fail-closed。
    #[cfg(feature = "compio-backend")]
    pub fn validate_compio(&self) -> Result<()> {
        for identity in &self.identities {
            if let Some(address) = identity.listen_kcp {
                bail!(
                    "Compio 后端不支持 KCP，请使用 Tokio 后端（identity {} 配置了 listen_kcp={address}）",
                    identity.id
                );
            }
        }
        Ok(())
    }
}

fn validate_udp_config(user: &str, name: &str, udp: &UdpConfig) -> Result<()> {
    if !(1..=3600).contains(&udp.idle_timeout.as_secs()) {
        bail!("隧道 {user}/{name} 的 udp_idle_timeout 必须在 1..=3600 秒");
    }
    if !(1..=65_535).contains(&udp.max_flows) {
        bail!("隧道 {user}/{name} 的 udp_max_flows 必须在 1..=65535");
    }
    if !(1..=srcp_core::udp::MAX_DATAGRAM).contains(&udp.max_datagram) {
        bail!("隧道 {user}/{name} 的 udp_max_datagram 必须在 1..=65507");
    }
    if !(1..=65_535).contains(&udp.queue_depth) {
        bail!("隧道 {user}/{name} 的 udp_queue_depth 必须在 1..=65535");
    }
    if udp.queue_bytes < udp.max_datagram as u64 || udp.queue_bytes > 1024 * 1024 * 1024 {
        bail!("隧道 {user}/{name} 的 udp_queue_bytes 必须在 udp_max_datagram..=1 GiB");
    }
    if udp.rate_limit_pps > 1_000_000 {
        bail!("隧道 {user}/{name} 的 udp_rate_limit_pps 不能超过 1000000");
    }
    Ok(())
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
    fn kcp_defaults_and_bounds() {
        let options = RawKcp::default().into_options().expect("默认 KCP 参数");
        assert_eq!(options.mtu, 1400);
        assert!(options.nodelay);

        let invalid = RawKcp {
            mtu: Some(128),
            ..RawKcp::default()
        };
        assert!(invalid.into_options().is_err());
    }

    #[test]
    fn udp_wildcard_conflicts_with_specific_address() {
        let wildcard: SocketAddr = "0.0.0.0:7000".parse().unwrap();
        let specific: SocketAddr = "127.0.0.1:7000".parse().unwrap();
        let other_port: SocketAddr = "127.0.0.1:7001".parse().unwrap();
        assert!(udp_addresses_conflict(wildcard, specific));
        assert!(!udp_addresses_conflict(specific, other_port));
    }

    #[test]
    fn short_token_is_rejected() {
        let secret = decode_secret("base64:AAAA").expect("解码");
        assert!(TokenSecret::new(secret).is_err());
    }

    /// 构造一份最小的（无隧道）服务端配置，用于验证 Compio 配置门禁。
    #[cfg(feature = "compio-backend")]
    fn compio_config_fixture() -> Config {
        let rng = SystemRandom::new();
        let (key, _) = IdentityKey::generate(&rng).expect("生成身份");
        let public = *key.public();
        let secret = TokenSecret::new(vec![0x5au8; 32]).expect("生成 token 秘密");
        let identity = Arc::new(Identity {
            id: "k1".to_owned(),
            key,
            public,
            listen_tcp: Some("127.0.0.1:7000".parse().expect("地址")),
            listen_kcp: None,
            listen_quic: None,
            cert: None,
        });
        let token = Arc::new(Token {
            client_id: "office-a".to_owned(),
            identity: "k1".to_owned(),
            secret: secret.clone(),
            users: vec!["alice".to_owned()],
            enabled: true,
            token_id: secret.token_id(),
        });
        Config {
            public_listen: "127.0.0.1".parse().expect("回环地址"),
            identities: vec![identity],
            tokens: vec![token],
            tunnels: Vec::new(),
            max_data_connections_per_client: 4,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            max_client_buffer_bytes: DEFAULT_BUFFER_BYTES,
            trusted_proxies: TrustedProxies::default(),
            kcp: KcpOptions::default(),
            kcp_cookie: true,
            kcp_cookie_ttl: Duration::from_secs(30),
        }
    }

    #[cfg(feature = "compio-backend")]
    fn compio_tcp_tunnel(name: &str) -> Tunnel {
        Tunnel {
            client_id: "office-a".to_owned(),
            user: "alice".to_owned(),
            name: name.to_owned(),
            proto: Proto::Tcp,
            remote_port: 18080,
            bind: "127.0.0.1".parse().expect("地址"),
            proxy_protocol: ProxyProtocol::Off,
            proxy_protocol_port: None,
            udp: UdpConfig::default(),
        }
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_accepts_tcp_ingress_proxy_protocol_configs() {
        // 纯 TCP 直连配置应通过 Compio 门禁。
        let mut config = compio_config_fixture();
        config.tunnels = vec![compio_tcp_tunnel("echo")];
        config.validate_compio().expect("纯 TCP 应放行");

        // 入口 PP v1/v2 与独立 proxy_protocol_port 已在 Compio 实现。
        for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
            config.tunnels[0].proxy_protocol = version;
            config.validate_compio().expect("入口 PP 应放行");
        }
        config.tunnels[0].proxy_protocol_port = Some(18081);
        config.validate_compio().expect("独立 PP 端口应放行");

        // trusted_proxies 本身不再被拒绝；启用 PP 时必须非空由配置加载校验。
        config.trusted_proxies = TrustedProxies::parse(&["10.0.0.0/8".to_owned()]).expect("CIDR");
        config.validate_compio().expect("trusted_proxies 应放行");
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_accepts_quic_control_listeners() {
        // 仅 QUIC 控制监听应放行（Compio 已接入 QUIC 控制面）。
        let mut config = compio_config_fixture();
        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_tcp = None;
            identity.listen_quic = Some("127.0.0.1:7443".parse().expect("地址"));
        }
        config.validate_compio().expect("纯 QUIC 控制监听应放行");

        // TCP 与 QUIC 同时监听（不同地址、共用同一 identity）同样应放行。
        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_tcp = Some("127.0.0.1:7000".parse().expect("地址"));
        }
        config.validate_compio().expect("TCP + QUIC 混合监听应放行");
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_rejects_kcp_control_listener() {
        // KCP 尚未接入 Compio：任何 identity 配置 listen_kcp 都必须 fail-closed，
        // 并提示改用 Tokio 后端；即使同时配置了可用的 TCP/QUIC 监听也不能放过。
        let mut config = compio_config_fixture();
        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_kcp = Some("127.0.0.1:7001".parse().expect("地址"));
        }
        let error = config
            .validate_compio()
            .expect_err("listen_kcp 必须被 Compio 门禁拒绝");
        assert!(
            error
                .to_string()
                .contains("Compio 后端不支持 KCP，请使用 Tokio 后端"),
            "{error}"
        );
        assert!(
            error.to_string().contains("k1"),
            "错误应指出 identity：{error}"
        );

        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_quic = Some("127.0.0.1:7443".parse().expect("地址"));
        }
        assert!(
            config.validate_compio().is_err(),
            "KCP 与 QUIC/TCP 并存时仍必须拒绝 KCP 配置"
        );

        // 移除 listen_kcp 后恢复放行。
        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_kcp = None;
        }
        config.validate_compio().expect("移除 KCP 后应放行");
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn ingress_proxy_protocol_requires_trusted_proxies_at_load() {
        // 配置加载层仍强制：启用入口 PP 但 trusted_proxies 为空必须失败，
        // 对 Tokio 与 Compio 两种构建一致。
        let dir = std::env::temp_dir().join(format!("srcp-pp-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let key_path = dir.join("k1.key");
        crate::keygen::generate(&key_path).expect("生成身份");
        let key_text = key_path.to_string_lossy().replace('\\', "/");
        let config_text = format!(
            r#"
[server]
public_listen = "127.0.0.1"

[[server.identity]]
id = "k1"
key = "{key_text}"
listen_tcp = "127.0.0.1:28080"

[[server.token]]
secret = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
identity = "k1"
client_id = "office-a"
users = ["alice"]

[[server.tunnel]]
client_id = "office-a"
user = "alice"
name = "pp-in"
proto = "tcp"
remote_port = 28081
proxy_protocol = "v2"
proxy_protocol_port = 28082
"#
        );
        let config_path = dir.join("server.toml");
        std::fs::write(&config_path, config_text).expect("写配置");
        let error = Config::load(&config_path).expect_err("启用入口 PP 必须有 trusted_proxies");
        assert!(error.to_string().contains("trusted_proxies"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_udp_tunnel_does_not_block_gate() {
        // UDP 隧道由 Compio 运行时显式跳过并打印提示；门禁不因此拒绝启动。
        let mut config = compio_config_fixture();
        let mut udp = compio_tcp_tunnel("dns");
        udp.proto = Proto::Udp;
        config.tunnels = vec![udp];
        config.validate_compio().expect("UDP 由启动时跳过并告警");

        // 仅 QUIC 控制面 + UDP 隧道：UDP 隧道仍不阻塞门禁。
        {
            let identity = Arc::get_mut(&mut config.identities[0]).expect("独占 identity");
            identity.listen_tcp = None;
            identity.listen_quic = Some("127.0.0.1:7443".parse().expect("地址"));
        }
        config
            .validate_compio()
            .expect("QUIC 控制监听 + UDP 隧道由启动时跳过");
    }
}
