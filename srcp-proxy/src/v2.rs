//! PROXY protocol v2（二进制格式）。
//!
//! ```text
//! \r\n\r\n\0\r\nQUIT\n | ver/cmd | fam/proto | len(u16be) | 地址字段
//! ```
//!
//! 解析在 P2 实现；常量先固定下来供读取上限与测试使用。

/// 12 字节魔数。
pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// 固定头长度：魔数 + ver/cmd + fam/proto + len。
pub const PREFIX_LEN: usize = 16;

/// 读取上限（含地址字段），与入口侧 `536` 字节缓冲一致。
pub const MAX_LEN: usize = 536;
