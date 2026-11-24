//! 客户端 TOML 配置加载与校验。
//!
//! P1 支持固定 `N` / `auto` 数据连接池与 TCP 目标。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::Deserialize;
use srcp_core::crypto::{PublicKey, TokenSecret};
use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, FlowLimits, STREAM_WINDOW};
use srcp_core::session::validate_identifier;
use srcp_core::wire::Proto;
use srcp_proxy::ProxyProtocol;

#[derive(Debug, Deserialize)]
struct RawConfig {
    client: RawClient,
}

#[derive(Debug, Deserialize)]
struct RawClient {
    server: String,
    server_public_key: PathBuf,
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
    /// 服务端身份公钥。
    pub public_key: PublicKey,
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
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("public_key", &self.public_key)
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

        let key_path = resolve(base, &raw.server_public_key);
        let key_bytes = std::fs::read(&key_path)
            .with_context(|| format!("读取服务端公钥 {} 失败", key_path.display()))?;
        let public_key = PublicKey::from_bytes(&key_bytes)
            .with_context(|| format!("解析服务端公钥 {} 失败", key_path.display()))?;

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

        let data_connections = match raw.data_connections {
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
            public_key,
            token,
            tunnels,
            data_connections,
            pool: PoolConfig {
                min: raw.pool.min,
                max: raw.pool.max,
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
        })
    }

    /// 按 `(user, name)` 查找隧道。
    pub fn tunnel(&self, user: &str, name: &str) -> Option<&Tunnel> {
        self.tunnels
            .iter()
            .find(|tunnel| tunnel.user == user && tunnel.name == name)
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
}
