//! 客户端 TOML 配置加载与校验。
//!
//! P0 只支持 `data_connections = 1` 与 TCP 目标；池化在 P1 接入。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::Deserialize;
use srcp_core::crypto::{PublicKey, TokenSecret};
use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, FlowLimits, STREAM_WINDOW};
use srcp_core::session::validate_identifier;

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
}

fn default_user() -> String {
    "default".to_owned()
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
    /// 数据连接数；P0 固定 1。
    pub data_connections: u16,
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
            let target = parse_target(&tunnel.target)
                .with_context(|| format!("解析 target 失败：{}", tunnel.target))?;
            tunnels.push(Tunnel {
                user: tunnel.user,
                name: tunnel.name,
                target,
            });
        }

        let data_connections = match raw.data_connections {
            None => 1,
            Some(toml::Value::Integer(1)) => 1,
            Some(toml::Value::Integer(value)) => {
                bail!("P0 只支持 data_connections = 1（配置为 {value}），连接池在 P1 接入")
            }
            Some(toml::Value::String(value)) if value == "auto" => {
                bail!("P0 不支持 data_connections = \"auto\"，连接池在 P1 接入")
            }
            Some(_) => bail!("data_connections 必须是整数 1"),
        };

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

fn parse_target(value: &str) -> Result<SocketAddr> {
    let value = value.strip_prefix("tcp://").unwrap_or(value);
    value
        .parse()
        .with_context(|| format!("目标必须是 host:port：{value}"))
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
            "127.0.0.1:3306".parse().expect("地址")
        );
        assert_eq!(
            parse_target("tcp://127.0.0.1:3306").expect("tcp 前缀"),
            "127.0.0.1:3306".parse().expect("地址")
        );
        assert!(parse_target("udp://127.0.0.1:53").is_err());
    }
}
