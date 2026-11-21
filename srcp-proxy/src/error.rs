//! PROXY protocol 错误。

/// 解析或构造 PROXY 头时的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// 配置里的版本字符串不是 `off` / `v1` / `v2`。
    #[error("未知的 PROXY protocol 版本：{0}（可选 off / v1 / v2）")]
    UnknownVersion(String),

    /// 版本为 `off`，没有可编解码的 PROXY 头。
    #[error("PROXY protocol 未启用")]
    Disabled,

    /// 数据不以对应版本的魔数开头。
    #[error("不是 PROXY protocol 头")]
    InvalidPrefix,

    /// 头部被截断。
    #[error("PROXY 头被截断：需要 {need} 字节，实际 {got} 字节")]
    Truncated {
        /// 需要的字节数。
        need: usize,
        /// 实际字节数。
        got: usize,
    },

    /// 头部结构非法（字段越界、地址族不支持等）。
    #[error("PROXY 头格式非法：{0}")]
    Malformed(&'static str),

    /// 超过读取上限。
    #[error("PROXY 头超过 {limit} 字节上限")]
    TooLong {
        /// 上限。
        limit: usize,
    },
}

/// 本 crate 的 `Result` 别名。
pub type Result<T> = std::result::Result<T, Error>;
