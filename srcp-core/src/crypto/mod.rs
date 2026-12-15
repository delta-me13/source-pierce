//! 密码学原语与帧加密。
//!
//! 策略（ADR-0011 / ADR-0016）：
//!
//! - TCP / KCP：临时 X25519 + token 认证，业务帧强制应用层 AEAD；
//! - QUIC：只依赖 TLS 1.3 提供的包保护，不叠应用层 AEAD。
//!
//! 本模块不依赖任何异步运行时。身份私钥、临时私钥与 token 只在本模块内
//! 以最小生命周期存在；所有密钥比较走常量时间实现。

mod aead;
mod cookie;
mod identity;
mod kdf;
mod token;

pub use aead::DirectionalCipher;
pub use cookie::{COOKIE_BLOB_LEN, COOKIE_KEY_LEN, COOKIE_NONCE_LEN, COOKIE_TAG_LEN, CookieSealer};
pub use identity::{IdentityKey, PublicKey, hex_lower, verify_signature};
pub use kdf::{
    EphemeralKey, SessionKeys, auth_key, constant_time_eq, derive_session_keys,
    handshake_transcript_hash, hmac_sha256, verify_hmac_sha256,
};
pub use token::TokenSecret;

/// 对称密钥长度（AES-256-GCM / ChaCha20-Poly1305）。
pub const KEY_LEN: usize = 32;

/// 显式 nonce 长度：`epoch:u32be || counter:u64be`。
pub const NONCE_LEN: usize = 12;

/// AEAD 认证标签长度。
pub const TAG_LEN: usize = 16;

/// 加密帧相对明文的固定开销：nonce + tag。
pub const AEAD_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// 握手帧 payload 上限（四个握手帧统一 4 KiB）。
pub const MAX_HANDSHAKE_FRAME: u32 = 4 * 1024;

/// `HandshakeError` payload 上限。
pub const MAX_HANDSHAKE_ERROR_FRAME: u32 = 1024;

/// 握手超时（由运行时执行）。
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 业务帧默认上限。
pub const DEFAULT_MAX_FRAME: u32 = 16 * 1024;

/// 业务帧下限。
pub const MIN_MAX_FRAME: u32 = 1024;

/// 业务帧上限。
pub const MAX_MAX_FRAME: u32 = 64 * 1024;

/// 单方向重密钥阈值：帧数。
pub const REKEY_FRAMES: u64 = 1 << 31;

/// 单方向重密钥阈值：字节数（32 GiB）。
pub const REKEY_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// 允许的 AEAD 算法。
///
/// 选型在握手 `HelloAck` 中协商；两端必须选择同一算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AeadAlgorithm {
    /// AES-256-GCM，有 AES 加速时优先。
    Aes256Gcm,
    /// ChaCha20-Poly1305，无 AES 加速时使用。
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// 线上套件编号。
    pub const fn suite_id(self) -> u16 {
        match self {
            Self::Aes256Gcm => 1,
            Self::ChaCha20Poly1305 => 2,
        }
    }

    /// 从线上套件编号解析。
    pub const fn from_suite_id(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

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

    /// 当前 CPU 偏好的套件。
    pub fn preferred() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
                return Self::Aes256Gcm;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull")
            {
                return Self::Aes256Gcm;
            }
        }
        Self::ChaCha20Poly1305
    }

    pub(crate) fn ring_algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &ring::aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_ids_roundtrip() {
        for suite in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            assert_eq!(AeadAlgorithm::from_suite_id(suite.suite_id()), Some(suite));
        }
        assert_eq!(AeadAlgorithm::from_suite_id(0), None);
        assert_eq!(AeadAlgorithm::from_suite_id(3), None);
    }

    #[test]
    fn preferred_suite_is_supported() {
        let suite = AeadAlgorithm::preferred();
        assert!(matches!(
            suite,
            AeadAlgorithm::Aes256Gcm | AeadAlgorithm::ChaCha20Poly1305
        ));
    }
}
