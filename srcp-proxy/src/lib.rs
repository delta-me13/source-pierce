//! PROXY protocol v1/v2 解析与构造。
//!
//! 本 crate 不依赖任何异步运行时，供入口解析与出口注入共用。
//! 入口侧的信任校验（`trusted_proxies`）在服务端完成，本 crate 只回答
//! “这段字节是不是合法的 PROXY 头、里面写了什么”。

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::str::FromStr;

pub use proxy_header::{Protocol, ProxiedAddress};

pub mod error;
pub mod v1;
pub mod v2;

pub use error::{Error, Result};

/// 读取 PROXY 头时的统一上限（v2 的 536 字节大于 v1 的 107 字节）。
pub const MAX_HEADER_LEN: usize = 536;

/// 解析出的 PROXY 头信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyInfo {
    /// TCP 或 UDP。
    pub protocol: Protocol,
    /// 真实客户端地址。
    pub source: SocketAddr,
    /// 代理/入口地址。
    pub destination: SocketAddr,
    /// 头部实际字节数，不含 UDP payload。
    pub header_len: usize,
}

/// PROXY protocol 版本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProxyProtocol {
    /// 不解析、不注入。
    #[default]
    Off,
    /// 文本格式。
    V1,
    /// 二进制格式。
    V2,
}

impl ProxyProtocol {
    /// 是否启用。
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl FromStr for ProxyProtocol {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "off" => Ok(Self::Off),
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            other => Err(Error::UnknownVersion(other.to_owned())),
        }
    }
}

/// 构造一个 PROXY 头，追加到 `out`。
///
/// `protocol` 在 v1 下必须是 [`Protocol::Stream`]；UDP 只能使用 v2。
pub fn encode(
    version: ProxyProtocol,
    protocol: Protocol,
    source: SocketAddr,
    destination: SocketAddr,
    out: &mut Vec<u8>,
) -> Result<()> {
    match version {
        ProxyProtocol::Off => Err(Error::Disabled),
        ProxyProtocol::V1 => {
            if protocol != Protocol::Stream {
                return Err(Error::Malformed("PROXY v1 不支持 UDP"));
            }
            encode_v1(source, destination, out)
        }
        ProxyProtocol::V2 => encode_v2(protocol, source, destination, out),
    }
}

/// 构造 v1 头（仅 TCP）。
pub fn encode_v1(source: SocketAddr, destination: SocketAddr, out: &mut Vec<u8>) -> Result<()> {
    let start = out.len();
    let header =
        proxy_header::ProxyHeader::with_address(ProxiedAddress::stream(source, destination));
    if let Err(error) = header.encode_v1(out) {
        out.truncate(start);
        return Err(map_encode_error(error));
    }
    if out.len() - start > v1::MAX_LEN {
        out.truncate(start);
        return Err(Error::TooLong { limit: v1::MAX_LEN });
    }
    Ok(())
}

/// 构造 v2 头（TCP 或 UDP）。
pub fn encode_v2(
    protocol: Protocol,
    source: SocketAddr,
    destination: SocketAddr,
    out: &mut Vec<u8>,
) -> Result<()> {
    let start = out.len();
    let header = proxy_header::ProxyHeader::with_address(ProxiedAddress {
        protocol,
        source,
        destination,
    });
    if let Err(error) = header.encode_v2(out) {
        out.truncate(start);
        return Err(map_encode_error(error));
    }
    if out.len() - start > MAX_HEADER_LEN {
        out.truncate(start);
        return Err(Error::TooLong {
            limit: MAX_HEADER_LEN,
        });
    }
    Ok(())
}

/// 解析 `buf` 开头的 PROXY 头。
///
/// `version` 只允许对应版本；`Off` 直接返回 [`Error::Disabled`]。
/// 返回的 `header_len` 是头部长度；UDP 的 payload 从 `buf[header_len..]` 开始。
pub fn parse(buf: &[u8], version: ProxyProtocol) -> Result<ProxyInfo> {
    let config = match version {
        ProxyProtocol::Off => return Err(Error::Disabled),
        ProxyProtocol::V1 => proxy_header::ParseConfig {
            include_tlvs: false,
            allow_v1: true,
            allow_v2: false,
        },
        ProxyProtocol::V2 => proxy_header::ParseConfig {
            include_tlvs: false,
            allow_v1: false,
            allow_v2: true,
        },
    };

    let (header, header_len) =
        proxy_header::ProxyHeader::parse(buf, config).map_err(map_parse_error)?;
    if header_len > MAX_HEADER_LEN {
        return Err(Error::TooLong {
            limit: MAX_HEADER_LEN,
        });
    }
    let address = header
        .proxied_address()
        .ok_or(Error::Malformed("PROXY LOCAL 头没有地址"))?;
    Ok(ProxyInfo {
        protocol: address.protocol,
        source: address.source,
        destination: address.destination,
        header_len,
    })
}

/// v2 固定 header 长度：IPv4 28 B，IPv6 52 B。
pub const fn v2_header_len(source_is_ipv4: bool) -> usize {
    if source_is_ipv4 { 28 } else { 52 }
}

/// 在开启 v2 UDP PP 时，单个数据报可承载的最大业务 payload。
pub fn v2_udp_max_payload(source_is_ipv4: bool, udp_max_datagram: usize) -> usize {
    udp_max_datagram.min(65507usize.saturating_sub(v2_header_len(source_is_ipv4)))
}

fn map_encode_error(error: proxy_header::Error) -> Error {
    match error {
        proxy_header::Error::V1UnsupportedProtocol => Error::Malformed("PROXY v1 不支持 UDP"),
        proxy_header::Error::AddressFamilyMismatch => Error::Malformed("PROXY 源/目的地址族不一致"),
        proxy_header::Error::HeaderTooBig => Error::TooLong {
            limit: MAX_HEADER_LEN,
        },
        proxy_header::Error::BufferTooShort => Error::Truncated {
            need: MAX_HEADER_LEN,
            got: 0,
        },
        proxy_header::Error::V1UnsupportedTlv | proxy_header::Error::Invalid => {
            Error::Malformed("无法构造 PROXY 头")
        }
    }
}

fn map_parse_error(error: proxy_header::Error) -> Error {
    match error {
        proxy_header::Error::BufferTooShort => Error::Truncated {
            need: MAX_HEADER_LEN,
            got: 0,
        },
        proxy_header::Error::AddressFamilyMismatch => Error::Malformed("PROXY 源/目的地址族不一致"),
        proxy_header::Error::HeaderTooBig => Error::TooLong {
            limit: MAX_HEADER_LEN,
        },
        proxy_header::Error::V1UnsupportedProtocol => Error::Malformed("PROXY v1 不支持 UDP"),
        proxy_header::Error::V1UnsupportedTlv | proxy_header::Error::Invalid => {
            Error::Malformed("PROXY 头格式非法")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::from(ip), port))
    }

    fn v6(ip: [u8; 16], port: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::from(ip), port))
    }

    #[test]
    fn parses_versions() {
        assert_eq!("off".parse::<ProxyProtocol>(), Ok(ProxyProtocol::Off));
        assert_eq!("v1".parse::<ProxyProtocol>(), Ok(ProxyProtocol::V1));
        assert_eq!("v2".parse::<ProxyProtocol>(), Ok(ProxyProtocol::V2));
        assert!("V2".parse::<ProxyProtocol>().is_err());
    }

    #[test]
    fn v1_tcp_roundtrip() {
        let source = v4([192, 0, 2, 1], 56324);
        let destination = v4([198, 51, 100, 7], 443);
        let mut buf = Vec::new();
        encode_v1(source, destination, &mut buf).expect("编码");
        assert!(buf.starts_with(b"PROXY TCP4 "));
        assert!(buf.ends_with(b"\r\n"));
        let parsed = parse(&buf, ProxyProtocol::V1).expect("解析");
        assert_eq!(parsed.protocol, Protocol::Stream);
        assert_eq!(parsed.source, source);
        assert_eq!(parsed.destination, destination);
        assert_eq!(parsed.header_len, buf.len());
    }

    #[test]
    fn v2_tcp_and_udp_roundtrip() {
        for (source, destination) in [
            (v4([192, 0, 2, 1], 56324), v4([198, 51, 100, 7], 443)),
            (
                v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    56324,
                ),
                v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    443,
                ),
            ),
        ] {
            for protocol in [Protocol::Stream, Protocol::Datagram] {
                let mut buf = Vec::new();
                encode_v2(protocol, source, destination, &mut buf).expect("编码");
                assert_eq!(buf.len(), v2_header_len(source.is_ipv4()));
                let parsed = parse(&buf, ProxyProtocol::V2).expect("解析");
                assert_eq!(parsed.protocol, protocol);
                assert_eq!(parsed.source, source);
                assert_eq!(parsed.destination, destination);
                assert_eq!(parsed.header_len, buf.len());
            }
        }
    }

    #[test]
    fn v2_udp_appends_payload_after_header() {
        let source = v4([192, 0, 2, 1], 56324);
        let destination = v4([198, 51, 100, 7], 5353);
        let mut datagram = Vec::new();
        encode_v2(Protocol::Datagram, source, destination, &mut datagram).expect("编码");
        let header_len = datagram.len();
        datagram.extend_from_slice(b"dns");
        let parsed = parse(&datagram, ProxyProtocol::V2).expect("解析");
        assert_eq!(parsed.header_len, header_len);
        assert_eq!(&datagram[parsed.header_len..], b"dns");
        assert_eq!(v2_udp_max_payload(true, 65507), 65479);
        assert_eq!(v2_udp_max_payload(false, 65507), 65455);
    }

    #[test]
    fn v1_rejects_udp() {
        let source = v4([192, 0, 2, 1], 1);
        let destination = v4([198, 51, 100, 7], 2);
        let mut buf = Vec::new();
        assert!(
            encode(
                ProxyProtocol::V1,
                Protocol::Datagram,
                source,
                destination,
                &mut buf
            )
            .is_err()
        );
    }

    #[test]
    fn family_mismatch_is_rejected() {
        let mut buf = Vec::new();
        assert!(
            encode_v2(
                Protocol::Stream,
                v4([192, 0, 2, 1], 1),
                v6([0; 16], 2),
                &mut buf
            )
            .is_err()
        );
    }

    #[test]
    fn truncated_header_reports_truncated() {
        assert!(matches!(
            parse(b"PROXY TCP4 192.0.2.1", ProxyProtocol::V1),
            Err(Error::Truncated { .. })
        ));
    }
}
