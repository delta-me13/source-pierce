//! 客户端 TOML 配置加载与校验。
//!
//! P4 支持固定 `N` / `auto` 数据连接池、TCP/UDP 目标与 TCP/KCP/QUIC 传输。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::Deserialize;
use srcp_core::crypto::{PublicKey, TokenSecret};
use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, FlowLimits, STREAM_WINDOW};
use srcp_core::frame::Transport;
use srcp_core::session::validate_identifier;
use srcp_core::wire::Proto;
use srcp_proxy::ProxyProtocol;
use srcp_transport::KcpOptions;

#[derive(Debug, Deserialize)]
struct RawConfig {
    client: RawClient,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawPublicKeys {
    One(PathBuf),
    Many(Vec<PathBuf>),
}

#[derive(Debug, Deserialize)]
struct RawClient {
    server: String,
    #[serde(default = "default_transport")]
    transport: String,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    insecure: bool,
    server_public_key: RawPublicKeys,
    token: String,
    #[serde(default)]
    data_connections: Option<toml::Value>,
    #[serde(default = "default_max_frame")]
    max_frame: u32,
    #[serde(default = "default_stream_window")]
    stream_window_bytes: u32,
    #[serde(default = "default_connection_window")]
    connection_window_bytes: u32,
    #[serde(default = "default_buffer_bytes")]
    max_buffer_bytes: u32,
    #[serde(default = "default_true")]
    zstd: bool,
    #[serde(default)]
    tunnel: Vec<RawTunnel>,
    #[serde(default)]
    pool: RawPool,
    #[serde(default)]
    kcp: RawKcp,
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
            .context("client.kcp 参数非法")
            .map(|()| options)
    }
}

#[derive(Debug, Deserialize)]
struct RawPool {
    #[serde(default = "default_pool_min")]
    min: u16,
    #[serde(default = "default_pool_max")]
    max: u16,
    #[serde(default = "default_scale_up_streams")]
    scale_up_streams: u32,
    #[serde(default = "default_scale_up_queue_bytes")]
    scale_up_queue_bytes: u64,
    #[serde(default = "default_scale_down_streams")]
    scale_down_streams: u32,
    #[serde(default = "default_scale_down_idle_secs")]
    scale_down_idle_secs: u64,
    #[serde(default = "default_scale_cooldown_secs")]
    scale_cooldown_secs: u64,
}

impl Default for RawPool {
    fn default() -> Self {
        Self {
            min: default_pool_min(),
            max: default_pool_max(),
            scale_up_streams: default_scale_up_streams(),
            scale_up_queue_bytes: default_scale_up_queue_bytes(),
            scale_down_streams: default_scale_down_streams(),
            scale_down_idle_secs: default_scale_down_idle_secs(),
            scale_cooldown_secs: default_scale_cooldown_secs(),
        }
    }
}

fn default_pool_min() -> u16 {
    1
}

fn default_pool_max() -> u16 {
    8
}

fn default_scale_up_streams() -> u32 {
    64
}

fn default_scale_up_queue_bytes() -> u64 {
    4 * 1024 * 1024
}

fn default_scale_down_streams() -> u32 {
    16
}

fn default_scale_down_idle_secs() -> u64 {
    60
}

fn default_scale_cooldown_secs() -> u64 {
    10
}

fn default_transport() -> String {
    "tcp".to_owned()
}

fn default_max_frame() -> u32 {
    16 * 1024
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

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct RawTunnel {
    #[serde(default = "default_user")]
    user: String,
    name: String,
    target: String,
    #[serde(default = "default_proxy_protocol")]
    proxy_protocol: String,
    #[serde(default = "default_udp_idle_secs")]
    udp_idle_timeout: u64,
    #[serde(default = "default_udp_max_datagram")]
    udp_max_datagram: usize,
}

fn default_udp_idle_secs() -> u64 {
    60
}

fn default_udp_max_datagram() -> usize {
    srcp_core::udp::MAX_DATAGRAM
}

fn default_proxy_protocol() -> String {
    "off".to_owned()
}

fn default_user() -> String {
    "default".to_owned()
}

/// 客户端 UDP 超时与报文上限。
#[derive(Debug, Clone, Copy)]
pub struct UdpConfig {
    /// 无双向数据报后的空闲关闭时间。
    pub idle_timeout: Duration,
    /// 单个业务数据报上限（不含出口 PP header）。
    pub max_datagram: usize,
}

/// 已校验的客户端隧道。
#[derive(Debug, Clone)]
pub struct Tunnel {
    /// 命名空间。
    pub user: String,
    /// 隧道名。
    pub name: String,
    /// 内网目标地址。
    pub target: SocketAddr,
    /// 隧道协议；由 `target` 的 scheme 决定。
    pub proto: Proto,
    /// 出口 PROXY protocol 版本。
    pub proxy_protocol: ProxyProtocol,
    /// UDP 参数；TCP 隧道忽略。
    pub udp: UdpConfig,
}

/// 数据连接数量策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataConnections {
    /// 固定 N 条。
    Fixed(u16),
    /// 按负载在 `[min, max]` 内扩缩。
    Auto,
}

/// 自动扩缩参数。
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    /// 池下限。
    pub min: u16,
    /// 池上限。
    pub max: u16,
    /// 单连接活跃流达到该值触发扩容。
    pub scale_up_streams: u32,
    /// 单连接待发送字节达到该值触发扩容。
    pub scale_up_queue_bytes: u64,
    /// 单连接活跃流低于该值触发缩容。
    pub scale_down_streams: u32,
    /// 缩容空闲持续时间。
    pub scale_down_idle: Duration,
    /// 两次扩缩之间的冷却。
    pub scale_cooldown: Duration,
}

/// 加载后的客户端配置。
pub struct Config {
    /// 服务端控制地址。
    pub server: SocketAddr,
    /// 控制/数据连接使用的传输。
    pub transport: Transport,
    /// QUIC SNI；TCP 忽略。
    pub server_name: String,
    /// QUIC 开发模式：跳过 pin 与有效期校验。
    pub insecure: bool,
    /// 服务端身份公钥；多把时第一把用于握手身份。
    pub public_key: PublicKey,
    /// 允许的服务端公钥集合（轮换用）。
    pub public_keys: Vec<PublicKey>,
    /// 客户端 token。
    pub token: TokenSecret,
    /// 隧道。
    pub tunnels: Vec<Tunnel>,
    /// 数据连接数量策略。
    pub data_connections: DataConnections,
    /// 自动扩缩参数。
    pub pool: PoolConfig,
    /// 业务帧上限。
    pub max_frame: u32,
    /// 每流初始接收窗口。
    pub stream_window: u32,
    /// 每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 每客户端本地准入上限。
    pub max_buffer_bytes: u32,
    /// 是否启用 zstd。
    pub zstd: bool,
    /// KCP 参数。
    pub kcp: KcpOptions,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("transport", &self.transport)
            .field("server_name", &self.server_name)
            .field("insecure", &self.insecure)
            .field("public_key", &self.public_key)
            .field("public_key_count", &self.public_keys.len())
            .field("token", &self.token)
            .field("tunnels", &self.tunnels)
            .field("data_connections", &self.data_connections)
            .field("max_frame", &self.max_frame)
            .field("zstd", &self.zstd)
            .finish()
    }
}

impl Config {
    /// 从文件加载并校验。
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("读取客户端配置 {} 失败", path.display()))?;
        let raw: RawConfig = toml::from_str(&text)
            .with_context(|| format!("解析客户端配置 {} 失败", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        Self::from_raw(raw.client, base)
    }

    fn from_raw(raw: RawClient, base: &Path) -> Result<Self> {
        let server: SocketAddr = raw
            .server
            .parse()
            .with_context(|| format!("client.server 不是有效地址：{}", raw.server))?;

        let transport = match raw.transport.as_str() {
            "tcp" => Transport::Tcp,
            "kcp" => Transport::Kcp,
            "quic" => Transport::Quic,
            other => bail!("client.transport={other} 非法（tcp / kcp / quic）"),
        };
        let kcp = raw.kcp.into_options()?;
        if raw.insecure && transport != Transport::Quic {
            bail!("client.insecure 只对 transport=quic 生效");
        }
        if raw.insecure {
            eprintln!("警告：client.insecure = true，已跳过 QUIC 的 SPKI pin 与有效期校验");
        }

        let key_paths = match raw.server_public_key {
            RawPublicKeys::One(path) => vec![path],
            RawPublicKeys::Many(paths) => paths,
        };
        if key_paths.is_empty() {
            bail!("client.server_public_key 至少需要一把公钥");
        }
        let mut public_keys = Vec::with_capacity(key_paths.len());
        for path in key_paths {
            let key_path = resolve(base, &path);
            let key_bytes = std::fs::read(&key_path)
                .with_context(|| format!("读取服务端公钥 {} 失败", key_path.display()))?;
            let public_key = PublicKey::from_bytes(&key_bytes)
                .with_context(|| format!("解析服务端公钥 {} 失败", key_path.display()))?;
            if public_keys.contains(&public_key) {
                bail!(
                    "client.server_public_key 含重复公钥：{}",
                    key_path.display()
                );
            }
            public_keys.push(public_key);
        }
        let public_key = public_keys[0];
        let server_name = raw
            .server_name
            .unwrap_or_else(|| format!("{}.srcp", public_key.key_id_hex()));

        let token = TokenSecret::new(decode_secret(&raw.token)?)?;

        if raw.tunnel.is_empty() {
            bail!("至少需要一个 [[client.tunnel]]");
        }
        if raw.tunnel.len() > 128 {
            bail!("客户端隧道总数不能超过 128");
        }

        let mut tunnels = Vec::with_capacity(raw.tunnel.len());
        let mut seen = HashSet::new();
        for tunnel in raw.tunnel {
            validate_identifier(&tunnel.user)
                .with_context(|| format!("client.tunnel.user 非法：{}", tunnel.user))?;
            validate_identifier(&tunnel.name)
                .with_context(|| format!("client.tunnel.name 非法：{}", tunnel.name))?;
            if !seen.insert((tunnel.user.clone(), tunnel.name.clone())) {
                bail!(
                    "重复的客户端隧道：user={} name={}",
                    tunnel.user,
                    tunnel.name
                );
            }
            let (proto, target) = parse_target(&tunnel.target)
                .with_context(|| format!("解析 target 失败：{}", tunnel.target))?;
            let proxy_protocol = tunnel
                .proxy_protocol
                .parse::<ProxyProtocol>()
                .with_context(|| {
                    format!(
                        "client.tunnel.proxy_protocol 非法：{}（可选 off / v1 / v2）",
                        tunnel.proxy_protocol
                    )
                })?;
            let udp = UdpConfig {
                idle_timeout: Duration::from_secs(tunnel.udp_idle_timeout),
                max_datagram: tunnel.udp_max_datagram,
            };
            validate_udp_config(&tunnel.user, &tunnel.name, proto, &udp, proxy_protocol)?;
            tunnels.push(Tunnel {
                user: tunnel.user,
                name: tunnel.name,
                target,
                proto,
                proxy_protocol,
                udp,
            });
        }

        let mut data_connections = match raw.data_connections {
            None => DataConnections::Fixed(1),
            Some(toml::Value::Integer(value)) if (1i64..=64).contains(&value) => {
                DataConnections::Fixed(value as u16)
            }
            Some(toml::Value::Integer(value)) => {
                bail!("data_connections 必须是 1..=64（配置为 {value}）")
            }
            Some(toml::Value::String(value)) if value == "auto" => DataConnections::Auto,
            Some(_) => bail!("data_connections 必须是整数 1..=64 或 \"auto\""),
        };

        if raw.pool.min == 0 || raw.pool.max == 0 || raw.pool.min > raw.pool.max {
            bail!("client.pool 必须满足 1 ≤ min ≤ max");
        }
        if raw.pool.scale_down_streams >= raw.pool.scale_up_streams {
            bail!("client.pool.scale_down_streams 必须小于 scale_up_streams");
        }

        // ADR-0016：QUIC 下每条数据连接 = 1 条 QUIC 连接 + 1 次 TLS 握手，
        // 池上限截断到 16。
        let mut pool_min = raw.pool.min;
        let mut pool_max = raw.pool.max;
        if matches!(transport, Transport::Quic | Transport::Kcp) {
            const UDP_POOL_CAP: u16 = 16;
            let label = if transport == Transport::Quic {
                "QUIC"
            } else {
                "KCP"
            };
            if let DataConnections::Fixed(count) = data_connections
                && count > UDP_POOL_CAP
            {
                eprintln!("{label} 下 data_connections={count} 超过上限，截断到 {UDP_POOL_CAP}");
                data_connections = DataConnections::Fixed(UDP_POOL_CAP);
            }
            if pool_max > UDP_POOL_CAP {
                eprintln!("{label} 下 pool.max={pool_max} 超过上限，截断到 {UDP_POOL_CAP}");
                pool_max = UDP_POOL_CAP;
            }
            pool_min = pool_min.min(pool_max);
        }

        if !(1024..=64 * 1024).contains(&raw.max_frame) {
            bail!("client.max_frame 必须在 1 KiB–64 KiB");
        }
        FlowLimits::new(
            raw.max_frame,
            raw.stream_window_bytes,
            raw.connection_window_bytes,
            raw.max_buffer_bytes,
        )
        .context("client 三层容量配置非法")?;

        Ok(Self {
            server,
            transport,
            server_name,
            insecure: raw.insecure,
            public_key,
            public_keys,
            token,
            tunnels,
            data_connections,
            pool: PoolConfig {
                min: pool_min,
                max: pool_max,
                scale_up_streams: raw.pool.scale_up_streams,
                scale_up_queue_bytes: raw.pool.scale_up_queue_bytes,
                scale_down_streams: raw.pool.scale_down_streams,
                scale_down_idle: Duration::from_secs(raw.pool.scale_down_idle_secs),
                scale_cooldown: Duration::from_secs(raw.pool.scale_cooldown_secs),
            },
            max_frame: raw.max_frame,
            stream_window: raw.stream_window_bytes,
            connection_window: raw.connection_window_bytes,
            max_buffer_bytes: raw.max_buffer_bytes,
            zstd: raw.zstd,
            kcp,
        })
    }

    /// 按 `(user, name)` 查找隧道。
    pub fn tunnel(&self, user: &str, name: &str) -> Option<&Tunnel> {
        self.tunnels
            .iter()
            .find(|tunnel| tunnel.user == user && tunnel.name == name)
    }

    /// Compio 后端的能力门禁。
    ///
    /// TCP 与 QUIC 均已接入：出口 PROXY protocol v1/v2、`data_connections =
    /// "auto"` 扩缩、TCP 多公钥回退、QUIC 的 `server_name` / `insecure` /
    /// 多公钥 pin、`zstd` 等选项全部放行；配置加载阶段的合法性校验（含
    /// QUIC/KCP 的连接池截断）同样适用于 Compio。仅 KCP 尚未接入 Compio，
    /// 必须 fail-closed 拒绝。
    #[cfg(feature = "compio-backend")]
    pub fn validate_compio(&self) -> Result<()> {
        if self.transport == Transport::Kcp {
            bail!("Compio 后端只支持 TCP/QUIC 传输；KCP 请改用 Tokio 后端");
        }
        Ok(())
    }
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn validate_udp_config(
    user: &str,
    name: &str,
    proto: Proto,
    udp: &UdpConfig,
    proxy_protocol: ProxyProtocol,
) -> Result<()> {
    if proto != Proto::Udp {
        return Ok(());
    }
    if proxy_protocol == ProxyProtocol::V1 {
        bail!("隧道 {user}/{name} 是 UDP，proxy_protocol 只允许 off 或 v2");
    }
    if !(1..=3600).contains(&udp.idle_timeout.as_secs()) {
        bail!("隧道 {user}/{name} 的 udp_idle_timeout 必须在 1..=3600 秒");
    }
    if !(1..=srcp_core::udp::MAX_DATAGRAM).contains(&udp.max_datagram) {
        bail!("隧道 {user}/{name} 的 udp_max_datagram 必须在 1..=65507");
    }
    Ok(())
}

fn parse_target(value: &str) -> Result<(Proto, SocketAddr)> {
    let (proto, address) = if let Some(address) = value.strip_prefix("udp://") {
        (Proto::Udp, address)
    } else {
        (Proto::Tcp, value.strip_prefix("tcp://").unwrap_or(value))
    };
    let address = address
        .parse()
        .with_context(|| format!("目标必须是 host:port：{address}"))?;
    Ok((proto, address))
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
        out.push(u8::from_str_radix(std::str::from_utf8(chunk)?, 16)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_accept_optional_scheme() {
        assert_eq!(
            parse_target("127.0.0.1:3306").expect("裸地址"),
            (Proto::Tcp, "127.0.0.1:3306".parse().expect("地址"))
        );
        assert_eq!(
            parse_target("tcp://127.0.0.1:3306").expect("tcp 前缀"),
            (Proto::Tcp, "127.0.0.1:3306".parse().expect("地址"))
        );
        assert_eq!(
            parse_target("udp://127.0.0.1:53").expect("udp 前缀"),
            (Proto::Udp, "127.0.0.1:53".parse().expect("地址"))
        );
    }

    #[test]
    fn udp_config_rejects_proxy_v1_and_oversize() {
        let udp = UdpConfig {
            idle_timeout: Duration::from_secs(60),
            max_datagram: 65507,
        };
        assert!(
            validate_udp_config("default", "dns", Proto::Udp, &udp, ProxyProtocol::V1).is_err()
        );
        assert!(validate_udp_config("default", "dns", Proto::Udp, &udp, ProxyProtocol::V2).is_ok());
        assert!(validate_udp_config("default", "web", Proto::Tcp, &udp, ProxyProtocol::V1).is_ok());

        let oversize = UdpConfig {
            max_datagram: 65_508,
            ..udp
        };
        assert!(
            validate_udp_config("default", "dns", Proto::Udp, &oversize, ProxyProtocol::Off)
                .is_err()
        );
    }

    /// 构造一份最小的 Compio 客户端配置（TCP 传输、单把公钥、固定数据连接数）。
    #[cfg(feature = "compio-backend")]
    fn compio_client_fixture() -> Config {
        let rng = ring::rand::SystemRandom::new();
        let (key, _) = srcp_core::crypto::IdentityKey::generate(&rng).expect("生成身份");
        let public = *key.public();
        let token = TokenSecret::new(vec![0x5au8; 32]).expect("生成 token 秘密");
        let config = Config {
            server: "127.0.0.1:7000".parse().expect("地址"),
            transport: Transport::Tcp,
            server_name: "127.0.0.1:7000".to_owned(),
            insecure: false,
            public_key: public,
            public_keys: vec![public],
            token,
            tunnels: vec![Tunnel {
                user: "alice".to_owned(),
                name: "echo".to_owned(),
                target: "127.0.0.1:18080".parse().expect("地址"),
                proto: Proto::Tcp,
                proxy_protocol: ProxyProtocol::Off,
                udp: UdpConfig {
                    idle_timeout: Duration::from_secs(60),
                    max_datagram: 65507,
                },
            }],
            data_connections: DataConnections::Fixed(2),
            pool: PoolConfig {
                min: 1,
                max: 8,
                scale_up_streams: 64,
                scale_up_queue_bytes: 4 * 1024 * 1024,
                scale_down_streams: 16,
                scale_down_idle: Duration::from_secs(60),
                scale_cooldown: Duration::from_secs(10),
            },
            max_frame: 16 * 1024,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            max_buffer_bytes: DEFAULT_BUFFER_BYTES,
            zstd: true,
            kcp: KcpOptions::default(),
        };
        config.validate_compio().expect("纯 TCP 固定池应放行");
        config
    }

    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_accepts_tcp_proxy_pool_and_multi_key_options() {
        let mut config = compio_client_fixture();

        // 出口 PP v1/v2 已实现，必须放行（不能静默按 off 处理）。
        for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
            config.tunnels[0].proxy_protocol = version;
            config.validate_compio().expect("出口 PP 应放行");
        }
        config.tunnels[0].proxy_protocol = ProxyProtocol::Off;

        // auto 池扩缩已实现。
        config.data_connections = DataConnections::Auto;
        config.validate_compio().expect("auto 池应放行");
        config.data_connections = DataConnections::Fixed(2);

        // TCP 多公钥回退已实现。
        config.public_keys.push(config.public_key);
        config.validate_compio().expect("多公钥应放行");
        config.public_keys.truncate(1);

        // KCP 传输仍未接入 Compio，必须 fail-closed 拒绝。
        config.transport = Transport::Kcp;
        let error = config.validate_compio().expect_err("KCP 必须拒绝");
        assert!(error.to_string().contains("TCP/QUIC"), "{error}");
        assert!(error.to_string().contains("KCP"), "{error}");

        // QUIC 已接入 Compio，必须放行（详细选项见下一个测试）。
        config.transport = Transport::Quic;
        config.validate_compio().expect("QUIC 应放行");

        // 恢复为合法配置，确认门禁不是恒拒绝。
        config.transport = Transport::Tcp;
        config.validate_compio().expect("合法配置应放行");
    }

    /// QUIC 已接入 Compio：`server_name`/`insecure`/多公钥 pin、`auto` 池、
    /// 出口 PP 与 zstd 均放行；多公钥在 QUIC 下只作 pin，不做握手回退，但
    /// 门禁不得因此拒绝。
    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_accepts_quic_with_insecure_sni_multi_key_pin_and_auto_pool() {
        let mut config = compio_client_fixture();
        config.transport = Transport::Quic;
        config.validate_compio().expect("QUIC 固定池应放行");

        // 开发模式（跳过 pin 与有效期校验）必须放行，不能静默忽略。
        config.insecure = true;
        config.validate_compio().expect("QUIC insecure 应放行");
        config.insecure = false;

        // 自定义 SNI 必须放行。
        config.server_name = "client.example.test".to_owned();
        config.validate_compio().expect("QUIC 自定义 SNI 应放行");

        // 多公钥：第一把用于握手身份，其余只作为证书 SPKI pin。
        config.public_keys.push(config.public_key);
        config.validate_compio().expect("QUIC 多公钥 pin 应放行");

        // auto 池与固定池都应放行。
        config.data_connections = DataConnections::Auto;
        config.validate_compio().expect("QUIC auto 池应放行");

        // 出口 PP v1/v2 与 zstd 在 QUIC 下同样放行。
        for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
            config.tunnels[0].proxy_protocol = version;
            config.validate_compio().expect("QUIC 出口 PP 应放行");
        }
        config.tunnels[0].proxy_protocol = ProxyProtocol::Off;
        config.zstd = false;
        config.validate_compio().expect("QUIC 关闭 zstd 应放行");
        config.zstd = true;
        config.data_connections = DataConnections::Fixed(2);

        // 同一份 QUIC 配置里 KCP 仍必须拒绝，且错误提示指向 Tokio。
        config.transport = Transport::Kcp;
        let error = config.validate_compio().expect_err("KCP 必须拒绝");
        let message = error.to_string();
        assert!(message.contains("TCP/QUIC"), "{message}");
        assert!(message.contains("KCP"), "{message}");
        assert!(message.contains("Tokio"), "{message}");
    }

    /// KCP 在 Compio 后端没有任何已接入路径，门禁必须始终 fail-closed；
    /// 放行与否不能受 QUIC 相关选项影响。
    #[cfg(feature = "compio-backend")]
    #[test]
    fn compio_rejects_kcp_regardless_of_other_options() {
        let mut config = compio_client_fixture();
        config.transport = Transport::Kcp;
        for insecure in [false, true] {
            config.insecure = insecure;
            let error = config.validate_compio().expect_err("KCP 必须拒绝");
            assert!(error.to_string().contains("KCP"), "{error}");
        }
        config.insecure = false;
        config.public_keys.push(config.public_key);
        config.data_connections = DataConnections::Auto;
        let error = config.validate_compio().expect_err("KCP 必须拒绝");
        assert!(error.to_string().contains("Tokio"), "{error}");
    }
}
