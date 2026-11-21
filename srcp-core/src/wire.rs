//! 线格式基础类型：状态码、能力位、地址、字符串与定长整数读写。
//!
//! 这里只处理字节，不做 I/O；所有整数均为大端序。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{Error, Result};

/// 统一状态码（`AuthAck`、`RegisterAck`、`OpenAck`、`Close` 共用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum Status {
    /// 成功。
    Ok = 0,
    /// 版本不支持。
    BadVersion = 1,
    /// 客户端 MAC 校验失败。
    BadMac = 2,
    /// 没有共同密码套件。
    NoSuite = 3,
    /// 能力不满足。
    UnsupportedCaps = 4,
    /// 帧或握手格式错误。
    Malformed = 5,
    /// 隧道不存在。
    UnknownTunnel = 6,
    /// 端口冲突。
    PortConflict = 7,
    /// 未授权。
    Unauthorized = 8,
    /// 协议类型不符。
    BadProto = 9,
    /// 目标不可达。
    TargetUnreachable = 10,
    /// 目标连接超时。
    TargetTimeout = 11,
    /// 流数量超限。
    TooManyStreams = 12,
    /// 隧道数量超限。
    TooManyTunnels = 13,
    /// 协议错误。
    ProtocolError = 14,
    /// 内部错误。
    Internal = 15,
    /// 已取消。
    Canceled = 16,
    /// 空闲超时。
    IdleTimeout = 17,
    /// 报文过大。
    MessageTooLarge = 18,
    /// 认证失败。
    AuthFailed = 19,
}

impl Status {
    /// 从线上字节解析。
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::BadVersion),
            2 => Some(Self::BadMac),
            3 => Some(Self::NoSuite),
            4 => Some(Self::UnsupportedCaps),
            5 => Some(Self::Malformed),
            6 => Some(Self::UnknownTunnel),
            7 => Some(Self::PortConflict),
            8 => Some(Self::Unauthorized),
            9 => Some(Self::BadProto),
            10 => Some(Self::TargetUnreachable),
            11 => Some(Self::TargetTimeout),
            12 => Some(Self::TooManyStreams),
            13 => Some(Self::TooManyTunnels),
            14 => Some(Self::ProtocolError),
            15 => Some(Self::Internal),
            16 => Some(Self::Canceled),
            17 => Some(Self::IdleTimeout),
            18 => Some(Self::MessageTooLarge),
            19 => Some(Self::AuthFailed),
            _ => None,
        }
    }

    /// 线上字节。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// 是否成功。
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// `GoAway.code` 的独立枚举，不与 [`Status`] 混用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum GoAwayCode {
    /// 正常关闭。
    Normal = 0,
    /// 缩容，停止分配新流。
    ScaleDown = 1,
    /// 协议错误。
    ProtocolError = 2,
    /// 过载。
    Overload = 3,
    /// 认证失败。
    AuthFailed = 4,
}

impl GoAwayCode {
    /// 从线上字节解析。
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Normal),
            1 => Some(Self::ScaleDown),
            2 => Some(Self::ProtocolError),
            3 => Some(Self::Overload),
            4 => Some(Self::AuthFailed),
            _ => None,
        }
    }

    /// 线上字节。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 能力位图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Caps(pub u32);

/// 能力位定义（ADR-0011）。
pub mod caps {
    /// 数据连接池。
    pub const POOL: u32 = 1 << 0;
    /// UDP 目标。
    pub const UDP: u32 = 1 << 1;
    /// zstd 压缩。
    pub const ZSTD: u32 = 1 << 2;
    /// PROXY protocol TCP。
    pub const PP_TCP: u32 = 1 << 3;

    /// v1 已定义的全部能力。
    pub const KNOWN: u32 = POOL | UDP | ZSTD | PP_TCP;
}

impl Caps {
    /// 空能力集。
    pub const NONE: Self = Self(0);

    /// 由原始位图构造；未知位会被保留，以便未来协商，但当前实现不应使用。
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// 原始位图。
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// 是否包含全部给定能力。
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// 是否为 `other` 的子集。
    pub const fn is_subset(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// 交集。
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// 并集。
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// 是否包含 zstd。
    pub const fn has_zstd(self) -> bool {
        self.0 & caps::ZSTD != 0
    }

    /// 是否包含 UDP。
    pub const fn has_udp(self) -> bool {
        self.0 & caps::UDP != 0
    }
}

/// 隧道协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Proto {
    /// TCP。
    Tcp = 0,
    /// UDP。
    Udp = 1,
}

impl Proto {
    /// 从线上字节解析。
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Tcp),
            1 => Some(Self::Udp),
            _ => None,
        }
    }

    /// 线上字节。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 线格式地址：family + 4/16 字节 + 端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addr {
    /// IPv4。
    V4 {
        /// 地址字节。
        ip: [u8; 4],
        /// 端口。
        port: u16,
    },
    /// IPv6。
    V6 {
        /// 地址字节。
        ip: [u8; 16],
        /// 端口。
        port: u16,
    },
}

impl Addr {
    /// 编码到 writer。
    pub fn encode(self, out: &mut Writer) {
        match self {
            Self::V4 { ip, port } => {
                out.put_u8(4);
                out.put_slice(&ip);
                out.put_u16(port);
            }
            Self::V6 { ip, port } => {
                out.put_u8(6);
                out.put_slice(&ip);
                out.put_u16(port);
            }
        }
    }

    /// 从 reader 解码。
    pub fn decode(input: &mut Reader<'_>) -> Result<Self> {
        match input.u8()? {
            4 => Ok(Self::V4 {
                ip: input.array()?,
                port: input.u16()?,
            }),
            6 => Ok(Self::V6 {
                ip: input.array()?,
                port: input.u16()?,
            }),
            _ => Err(Error::Malformed("地址族必须是 4 或 6")),
        }
    }

    /// 转成 `SocketAddr`。
    pub fn to_socket_addr(self) -> SocketAddr {
        match self {
            Self::V4 { ip, port } => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
            Self::V6 { ip, port } => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port),
        }
    }
}

impl From<SocketAddr> for Addr {
    fn from(value: SocketAddr) -> Self {
        match value {
            SocketAddr::V4(addr) => Self::V4 {
                ip: addr.ip().octets(),
                port: addr.port(),
            },
            SocketAddr::V6(addr) => Self::V6 {
                ip: addr.ip().octets(),
                port: addr.port(),
            },
        }
    }
}

/// 带边界检查的读取器。
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// 新建读取器。
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// 剩余字节数。
    pub const fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }

    /// 是否已读完。
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// 已消费的字节数。
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// 读取一个字节。
    pub fn u8(&mut self) -> Result<u8> {
        let value = *self.input.get(self.pos).ok_or(Error::BufferTooShort {
            need: self.pos + 1,
            got: self.input.len(),
        })?;
        self.pos += 1;
        Ok(value)
    }

    /// 读取大端 `u16`。
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// 读取大端 `u32`。
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// 读取大端 `u64`。
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// 读取定长数组。
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// 读取 `len` 字节。
    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::Malformed("长度溢出"))?;
        if end > self.input.len() {
            return Err(Error::BufferTooShort {
                need: end,
                got: self.input.len(),
            });
        }
        let bytes = &self.input[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    /// 读取 `u16` 长度前缀的 UTF-8 字符串，长度上限 `max` 字节。
    pub fn string(&mut self, max: usize) -> Result<String> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(Error::StringTooLong { len, max });
        }
        let bytes = self.bytes(len)?;
        let value = std::str::from_utf8(bytes).map_err(|_| Error::Malformed("字符串不是 UTF-8"))?;
        Ok(value.to_owned())
    }

    /// 确认没有尾随字节。
    pub fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes {
                len: self.remaining(),
            })
        }
    }
}

/// 追加写入器。
#[derive(Debug, Clone, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// 新建空 writer。
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// 已写入长度。
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// 追加一个字节。
    pub fn put_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// 追加 `u16`。
    pub fn put_u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// 追加 `u32`。
    pub fn put_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// 追加 `u64`。
    pub fn put_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// 追加原始字节。
    pub fn put_slice(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// 追加 `u16` 长度前缀字符串。
    pub fn put_string(&mut self, value: &str, max: usize) -> Result<()> {
        let len = value.len();
        if len > max || len > usize::from(u16::MAX) {
            return Err(Error::StringTooLong { len, max });
        }
        self.put_u16(len as u16);
        self.put_slice(value.as_bytes());
        Ok(())
    }

    /// 追加 `u32` 长度前缀字节串。
    pub fn put_bytes(&mut self, value: &[u8]) -> Result<()> {
        let len = u32::try_from(value.len()).map_err(|_| Error::Malformed("字节串过长"))?;
        self.put_u32(len);
        self.put_slice(value);
        Ok(())
    }

    /// 取出内部缓冲区。
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip() {
        for value in 0..=19 {
            let status = Status::from_u8(value).expect("已定义状态");
            assert_eq!(status.as_u8(), value);
        }
        assert_eq!(Status::from_u8(20), None);
    }

    #[test]
    fn caps_subset() {
        let all = Caps::from_bits(caps::KNOWN);
        assert!(Caps::from_bits(caps::ZSTD).is_subset(all));
        assert!(!Caps::from_bits(1 << 31).is_subset(all));
        assert_eq!(
            Caps::from_bits(caps::ZSTD | caps::UDP).intersection(Caps::from_bits(caps::ZSTD)),
            Caps::from_bits(caps::ZSTD)
        );
    }

    #[test]
    fn addr_roundtrip() {
        for addr in [
            Addr::V4 {
                ip: [127, 0, 0, 1],
                port: 8080,
            },
            Addr::V6 {
                ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                port: 443,
            },
        ] {
            let mut out = Writer::new();
            addr.encode(&mut out);
            let bytes = out.into_vec();
            let mut input = Reader::new(&bytes);
            assert_eq!(Addr::decode(&mut input).expect("合法地址"), addr);
            input.finish().expect("无尾随字节");
        }
    }

    #[test]
    fn string_respects_limit() {
        let mut out = Writer::new();
        out.put_string("hello", 32).expect("可写入");
        let bytes = out.into_vec();
        let mut input = Reader::new(&bytes);
        assert_eq!(input.string(32).expect("可读取"), "hello");
        input.finish().expect("无尾随字节");

        let mut input = Reader::new(&bytes);
        assert_eq!(
            input.string(4),
            Err(Error::StringTooLong { len: 5, max: 4 })
        );
    }

    #[test]
    fn reader_rejects_truncated() {
        let mut input = Reader::new(&[0, 1]);
        assert!(input.u32().is_err());
    }

    #[test]
    fn invalid_address_family() {
        let mut input = Reader::new(&[5, 0, 0, 0, 0]);
        assert!(Addr::decode(&mut input).is_err());
    }
}
