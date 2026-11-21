//! PROXY protocol v1/v2 解析与构造。
//!
//! 本 crate 不依赖任何异步运行时，供入口解析与出口注入共用。
//! 入口侧的信任校验（`trusted_proxies`）在服务端完成，本 crate 只回答
//! “这段字节是不是合法的 PROXY 头、里面写了什么”。
//!
//! 当前为骨架：版本枚举与长度常量已定，解析/构造在 P2 实现。

#![forbid(unsafe_code)]

use std::str::FromStr;

pub mod error;
pub mod v1;
pub mod v2;

pub use error::{Error, Result};

/// 读取 PROXY 头时的统一上限（v2 的 536 字节大于 v1 的 107 字节）。
pub const MAX_HEADER_LEN: usize = 536;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!("off".parse::<ProxyProtocol>(), Ok(ProxyProtocol::Off));
        assert_eq!("v1".parse::<ProxyProtocol>(), Ok(ProxyProtocol::V1));
        assert_eq!("v2".parse::<ProxyProtocol>(), Ok(ProxyProtocol::V2));
        assert!("V2".parse::<ProxyProtocol>().is_err());
    }
}
