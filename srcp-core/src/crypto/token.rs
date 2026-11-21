//! 客户端 token：指纹、认证密钥与脱敏表示。

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// 客户端共享秘密。
///
/// `token_id = SHA-256(token_secret)[0..16]`，是公开指纹；secret 本身只用于
/// `mac_c/mac_s2`，绝不进入会话密钥 KDF。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TokenSecret(Vec<u8>);

impl std::fmt::Debug for TokenSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSecret")
            .field("len", &self.0.len())
            .field("token_id", &hex_lower(&self.token_id()))
            .finish()
    }
}

impl TokenSecret {
    /// 从原始字节构造；要求至少 32 字节。
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 32 {
            return Err(Error::InvalidKey("token secret 至少 32 字节"));
        }
        Ok(Self(bytes))
    }

    /// 原始字节。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// 16 字节公开指纹。
    pub fn token_id(&self) -> [u8; 16] {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.0);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_ref()[..16]);
        out
    }

    /// 公开指纹的小写十六进制。
    pub fn token_id_hex(&self) -> String {
        hex_lower(&self.token_id())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_id_is_stable_and_domain_separated() {
        let a = TokenSecret::new(vec![1u8; 32]).expect("token");
        let a2 = TokenSecret::new(vec![1u8; 32]).expect("token");
        let b = TokenSecret::new(vec![2u8; 32]).expect("token");
        assert_eq!(a.token_id(), a2.token_id());
        assert_ne!(a.token_id(), b.token_id());
        assert_eq!(a.token_id_hex().len(), 32);
    }

    #[test]
    fn token_requires_entropy_length() {
        assert!(TokenSecret::new(vec![0u8; 31]).is_err());
        assert!(TokenSecret::new(vec![0u8; 32]).is_ok());
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let token = TokenSecret::new(vec![0xAB; 32]).expect("token");
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("ababab"));
        assert!(rendered.contains("token_id"));
    }
}
