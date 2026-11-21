//! PROXY protocol v1（文本格式）。
//!
//! ```text
//! PROXY TCP4 192.0.2.1 198.51.100.7 56324 443\r\n
//! ```
//!
//! 解析在 P2 实现；常量先固定下来供读取上限与测试使用。

/// 文本行前缀。
pub const PREFIX: &[u8] = b"PROXY ";

/// v1 规范允许的最大长度（含 `\r\n`）。
pub const MAX_LEN: usize = 107;
