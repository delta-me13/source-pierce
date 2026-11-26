//! 服务端身份密钥：ECDSA P-256、SPKI 指纹与固定长度签名。

use ring::rand::SecureRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

use crate::{Error, Result};

/// P-256 SubjectPublicKeyInfo 的固定 DER 前缀。
const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// SPKI DER 总长度。
pub const SPKI_LEN: usize = SPKI_PREFIX.len() + 65;

/// 未压缩 P-256 点长度。
pub const POINT_LEN: usize = 65;

/// 服务端身份公钥。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    point: [u8; POINT_LEN],
    spki: [u8; SPKI_LEN],
    key_id: [u8; 16],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("key_id", &self.key_id_hex())
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// 从 SPKI DER 或未压缩点解析。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if let Ok(pem) = pem::parse(bytes) {
            if pem.tag() != "PUBLIC KEY" {
                return Err(Error::InvalidKey("PEM 标签必须是 PUBLIC KEY"));
            }
            return Self::from_spki_der(pem.contents());
        }
        Self::from_spki_der(bytes)
    }

    /// 从 SPKI DER 解析；也接受 65 字节未压缩点。
    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        let point = if der.len() == SPKI_LEN {
            if der[..SPKI_PREFIX.len()] != SPKI_PREFIX {
                return Err(Error::InvalidKey("不是 P-256 SPKI"));
            }
            let mut point = [0u8; POINT_LEN];
            point.copy_from_slice(&der[SPKI_PREFIX.len()..]);
            point
        } else if der.len() == POINT_LEN {
            let mut point = [0u8; POINT_LEN];
            point.copy_from_slice(der);
            point
        } else {
            return Err(Error::InvalidKey("公钥必须是 91 字节 SPKI 或 65 字节点"));
        };

        if point[0] != 0x04 {
            return Err(Error::InvalidKey("公钥不是未压缩 P-256 点"));
        }

        let mut spki = [0u8; SPKI_LEN];
        spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
        spki[SPKI_PREFIX.len()..].copy_from_slice(&point);

        let digest = ring::digest::digest(&ring::digest::SHA256, &spki);
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&digest.as_ref()[..16]);

        Ok(Self {
            point,
            spki,
            key_id,
        })
    }

    /// 16 字节 `key_id`。
    pub const fn key_id(&self) -> [u8; 16] {
        self.key_id
    }

    /// `key_id` 的小写十六进制。
    pub fn key_id_hex(&self) -> String {
        hex_lower(&self.key_id)
    }

    /// SPKI DER。
    pub const fn spki(&self) -> &[u8; SPKI_LEN] {
        &self.spki
    }

    /// 未压缩点。
    pub const fn point(&self) -> &[u8; POINT_LEN] {
        &self.point
    }

    /// PEM 编码。
    pub fn to_pem(&self) -> String {
        pem::encode(&pem::Pem::new("PUBLIC KEY", self.spki.to_vec()))
    }

    /// 校验服务端签名。
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() != 64 {
            return Err(Error::InvalidKey("ECDSA 签名必须是 64 字节 r||s"));
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, self.point)
            .verify(message, signature)
            .map_err(|_| Error::BadSignature)
    }
}

/// 服务端身份私钥。
///
/// 私钥只用于握手签名与 QUIC 证书签发；不参与任何 KDF。
pub struct IdentityKey {
    key_pair: EcdsaKeyPair,
    public: PublicKey,
    /// 原始 PKCS#8 DER；QUIC 自签证书需要同一把私钥，避免重复读盘。
    pkcs8: Vec<u8>,
}

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKey")
            .field("key_id", &self.public.key_id_hex())
            .finish_non_exhaustive()
    }
}

impl IdentityKey {
    /// 从 PKCS#8 DER 或 PEM 加载。
    pub fn from_bytes(bytes: &[u8], rng: &dyn SecureRandom) -> Result<Self> {
        let der = if let Ok(pem) = pem::parse(bytes) {
            if pem.tag() != "PRIVATE KEY" {
                return Err(Error::InvalidKey("PEM 标签必须是 PRIVATE KEY"));
            }
            pem.contents().to_vec()
        } else {
            bytes.to_vec()
        };
        Self::from_pkcs8_der(&der, rng)
    }

    /// 从 PKCS#8 DER 加载。
    pub fn from_pkcs8_der(der: &[u8], rng: &dyn SecureRandom) -> Result<Self> {
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, rng)
            .map_err(|_| Error::InvalidKey("PKCS#8 不是有效的 P-256 ECDSA 私钥"))?;
        let point = key_pair.public_key().as_ref();
        let public = PublicKey::from_spki_der(point)?;
        Ok(Self {
            key_pair,
            public,
            pkcs8: der.to_vec(),
        })
    }

    /// 生成新身份，并返回 PKCS#8 DER 供落盘。
    pub fn generate(rng: &dyn SecureRandom) -> Result<(Self, Vec<u8>)> {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
            .map_err(|_| Error::Crypto("ECDSA 密钥生成失败"))?;
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), rng)
                .map_err(|_| Error::Crypto("ECDSA 密钥加载失败"))?;
        let point = key_pair.public_key().as_ref();
        let public = PublicKey::from_spki_der(point)?;
        let der = pkcs8.as_ref().to_vec();
        Ok((
            Self {
                key_pair,
                public,
                pkcs8: der.clone(),
            },
            der,
        ))
    }

    /// 原始 PKCS#8 DER。
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    /// 对应公钥。
    pub const fn public(&self) -> &PublicKey {
        &self.public
    }

    /// 签名，返回 64 字节 `r||s`。
    pub fn sign(&self, message: &[u8], rng: &dyn SecureRandom) -> Result<[u8; 64]> {
        let signature = self
            .key_pair
            .sign(rng, message)
            .map_err(|_| Error::Crypto("ECDSA 签名失败"))?;
        let bytes = signature.as_ref();
        if bytes.len() != 64 {
            return Err(Error::Crypto("ECDSA 签名长度不是 64"));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(bytes);
        Ok(out)
    }
}

/// 独立验签函数，便于客户端只持有公钥。
pub fn verify_signature(public: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
    public.verify(message, signature)
}

/// 小写十六进制编码。
pub fn hex_lower(bytes: &[u8]) -> String {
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
    use ring::rand::SystemRandom;

    #[test]
    fn generate_sign_verify_and_roundtrip() {
        let rng = SystemRandom::new();
        let (key, pkcs8) = IdentityKey::generate(&rng).expect("生成身份");
        let public = *key.public();

        let sig = key.sign(b"hello", &rng).expect("签名");
        public.verify(b"hello", &sig).expect("验签");
        assert!(public.verify(b"hell0", &sig).is_err());

        let loaded = IdentityKey::from_pkcs8_der(&pkcs8, &rng).expect("加载私钥");
        assert_eq!(loaded.public().key_id(), public.key_id());

        let spki_pem = public.to_pem();
        let parsed = PublicKey::from_bytes(spki_pem.as_bytes()).expect("解析公钥 PEM");
        assert_eq!(parsed, public);

        let der = public.spki().to_vec();
        assert_eq!(
            PublicKey::from_spki_der(&der).expect("解析 SPKI").key_id(),
            public.key_id()
        );
    }

    #[test]
    fn rejects_bad_public_key() {
        assert!(PublicKey::from_spki_der(&[0u8; 91]).is_err());
        assert!(PublicKey::from_spki_der(&[0u8; 64]).is_err());
    }

    #[test]
    fn hex_encoding() {
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }
}
