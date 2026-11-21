//! AEAD 与密钥参数。
//!
//! 策略（ADR-0011 / ADR-0016）：
//!
//! - TCP / KCP：PSK 经 HKDF 派生方向密钥，业务帧强制应用层 AEAD；
//! - QUIC：只依赖 TLS 1.3 提供的包保护，不叠应用层 AEAD。
//!
//! 本模块只定义常量与算法枚举，具体封装在 P0 内实现。

/// 对称密钥长度（AES-256-GCM / ChaCha20-Poly1305）。
pub const KEY_LEN: usize = 32;

/// 显式 nonce 长度：`epoch:u32be || counter:u64be`。
pub const NONCE_LEN: usize = 12;

/// AEAD 认证标签长度。
pub const TAG_LEN: usize = 16;

/// PSK 最小长度。
pub const MIN_PSK_LEN: usize = 32;

/// 单帧 payload 上限：握手期与协商前的硬上限。
pub const MAX_FRAME_LEN: u32 = 64 * 1024;

/// 允许的 AEAD 算法。
///
/// 选型在握手 `HelloAck` 中协商；两端必须选择同一算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// AES-256-GCM，有 AES-NI 时优先。
    Aes256Gcm,
    /// ChaCha20-Poly1305，无 AES 加速时使用。
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// 密钥长度，两种算法均为 32 字节。
    pub const fn key_len(self) -> usize {
        KEY_LEN
    }

    /// nonce 长度，两种算法均为 12 字节。
    pub const fn nonce_len(self) -> usize {
        NONCE_LEN
    }

    /// 认证标签长度，两种算法均为 16 字节。
    pub const fn tag_len(self) -> usize {
        TAG_LEN
    }
}
