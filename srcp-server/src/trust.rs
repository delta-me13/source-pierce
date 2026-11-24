//! 入口 PROXY protocol 的信任边界：CIDR 解析与匹配。
//!
//! ADR-0015 要求入口 PP 必须显式配置 `trusted_proxies`。本模块只做地址
//! 匹配，不依赖运行时，也不做 I/O。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use anyhow::{Context, Result, bail};

/// 一个 CIDR 网段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// 解析 `10.0.0.0/8`、`2001:db8::/32` 或裸 IP（视为单主机）。
    pub fn parse(value: &str) -> Result<Self> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .with_context(|| format!("CIDR 前缀非法：{value}"))?;
                (address, Some(prefix))
            }
            None => (value, None),
        };
        let network =
            IpAddr::from_str(address).with_context(|| format!("CIDR 地址非法：{value}"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            bail!("CIDR 前缀 {prefix} 超过 {max}：{value}");
        }
        let network = mask(network, prefix);
        Ok(Self { network, prefix })
    }

    /// 地址是否属于该网段；IPv4-mapped IPv6 先归一化为 IPv4。
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = normalize_ip(address);
        if address.is_ipv4() != self.network.is_ipv4() {
            return false;
        }
        mask(address, self.prefix) == self.network
    }
}

/// 可信反代网段集合。
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    networks: Vec<Cidr>,
}

impl TrustedProxies {
    /// 从配置字符串解析。
    pub fn parse(values: &[String]) -> Result<Self> {
        let mut networks = Vec::with_capacity(values.len());
        for value in values {
            networks.push(Cidr::parse(value)?);
        }
        Ok(Self { networks })
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    /// 是否信任该源地址。
    pub fn contains(&self, address: IpAddr) -> bool {
        self.networks.iter().any(|cidr| cidr.contains(address))
    }

    /// 网段列表。
    pub fn networks(&self) -> &[Cidr] {
        &self.networks
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(value) => value.to_ipv4_mapped().map_or(IpAddr::V6(value), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn mask(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(value) => {
            let bits = u32::from(value);
            let shift = 32 - prefix;
            let mask = if shift == 32 { 0 } else { u32::MAX << shift };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(value) => {
            let bits = u128::from(value);
            let shift = 128 - prefix;
            let mask = if shift == 128 { 0 } else { u128::MAX << shift };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("IP")
    }

    #[test]
    fn ipv4_cidr_matches_range() {
        let cidr = Cidr::parse("10.0.0.0/8").expect("CIDR");
        assert!(cidr.contains(ip("10.1.2.3")));
        assert!(!cidr.contains(ip("11.1.2.3")));
    }

    #[test]
    fn ipv6_cidr_matches_range() {
        let cidr = Cidr::parse("2001:db8::/32").expect("CIDR");
        assert!(cidr.contains(ip("2001:db8::1")));
        assert!(!cidr.contains(ip("2001:db9::1")));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_normalized() {
        let cidr = Cidr::parse("192.168.0.0/16").expect("CIDR");
        assert!(cidr.contains(ip("::ffff:192.168.1.9")));
    }

    #[test]
    fn bare_address_is_single_host() {
        let cidr = Cidr::parse("198.51.100.7").expect("CIDR");
        assert!(cidr.contains(ip("198.51.100.7")));
        assert!(!cidr.contains(ip("198.51.100.8")));
    }

    #[test]
    fn invalid_prefix_is_rejected() {
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("[2001:db8::]/129").is_err());
        assert!(Cidr::parse("not-an-ip/8").is_err());
    }

    #[test]
    fn trusted_list_requires_any_match() {
        let trusted =
            TrustedProxies::parse(&["10.0.0.0/8".to_owned(), "192.168.0.0/16".to_owned()])
                .expect("列表");
        assert!(trusted.contains(ip("10.9.8.7")));
        assert!(trusted.contains(ip("192.168.1.1")));
        assert!(!trusted.contains(ip("127.0.0.1")));
        assert!(!trusted.is_empty());
    }
}
