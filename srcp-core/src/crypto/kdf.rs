//! HKDF / HMAC / X25519 与会话密钥派生。

use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use ring::rand::SecureRandom;

use crate::{Error, Result};

const HANDSHAKE_INFO: &[u8] = b"srcp/1 handshake";
const C2S_INFO: &[u8] = b"srcp/1 c2s";
const S2C_INFO: &[u8] = b"srcp/1 s2c";
const EPOCH_INFO: &[u8] = b"srcp/1 epoch";

struct Key32;

impl KeyType for Key32 {
    fn len(&self) -> usize {
        32
    }
}

fn extract(salt: &[u8], ikm: &[u8]) -> Prk {
    Salt::new(HKDF_SHA256, salt).extract(ikm)
}

fn expand32(prk: &Prk, info: &[u8]) -> Result<[u8; 32]> {
    let info = [info];
    let okm = prk
        .expand(&info, Key32)
        .map_err(|_| Error::Crypto("HKDF-Expand 失败"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| Error::Crypto("HKDF 输出长度错误"))?;
    Ok(out)
}

/// 由 token 与 `client_nonce` 派生握手认证密钥。
pub fn auth_key(token_secret: &[u8], client_nonce: &[u8; 32]) -> Result<[u8; 32]> {
    let prk = extract(client_nonce, token_secret);
    expand32(&prk, HANDSHAKE_INFO)
}

/// 计算握手转录哈希 `th = SHA-256(CH || SH || sig_s || AU || mac_c)`。
pub fn handshake_transcript_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// TCP/KCP 的会话方向密钥。
pub struct SessionKeys {
    c2s: [u8; 32],
    s2c: [u8; 32],
}

impl SessionKeys {
    /// 客户端到服务端方向的密钥。
    pub const fn c2s(&self) -> &[u8; 32] {
        &self.c2s
    }

    /// 服务端到客户端方向的密钥。
    pub const fn s2c(&self) -> &[u8; 32] {
        &self.s2c
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.c2s.zeroize();
        self.s2c.zeroize();
    }
}

/// 由 X25519 共享秘密与握手转录派生方向密钥。
///
/// `token` 与身份私钥不进入这里。
pub fn derive_session_keys(
    shared_secret: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<SessionKeys> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_nonce);
    salt[32..].copy_from_slice(server_nonce);

    let prk = extract(&salt, shared_secret);

    let mut c2s_info = Vec::with_capacity(C2S_INFO.len() + transcript_hash.len());
    c2s_info.extend_from_slice(C2S_INFO);
    c2s_info.extend_from_slice(transcript_hash);

    let mut s2c_info = Vec::with_capacity(S2C_INFO.len() + transcript_hash.len());
    s2c_info.extend_from_slice(S2C_INFO);
    s2c_info.extend_from_slice(transcript_hash);

    Ok(SessionKeys {
        c2s: expand32(&prk, &c2s_info)?,
        s2c: expand32(&prk, &s2c_info)?,
    })
}

/// 为 `epoch` 从方向基密钥派生新密钥；epoch 0 直接返回基密钥。
pub(crate) fn derive_epoch_key(base: &[u8; 32], epoch: u32) -> Result<[u8; 32]> {
    if epoch == 0 {
        return Ok(*base);
    }
    // ADR-0011 要求 k_epoch = HKDF-Expand(k_dir, info, 32)，不是 Extract。
    let prk = Prk::new_less_safe(HKDF_SHA256, base);
    let mut info = Vec::with_capacity(EPOCH_INFO.len() + 4);
    info.extend_from_slice(EPOCH_INFO);
    info.extend_from_slice(&epoch.to_be_bytes());
    expand32(&prk, &info)
}

/// 临时 X25519 密钥。
///
/// 私钥在 [`Self::agree`] 消费后由 `ring` 清理；不能克隆或 `Debug`。
pub struct EphemeralKey {
    private: EphemeralPrivateKey,
}

impl EphemeralKey {
    /// 生成临时密钥并返回公钥。
    pub fn generate(rng: &dyn SecureRandom) -> Result<(Self, [u8; 32])> {
        let private = EphemeralPrivateKey::generate(&X25519, rng)
            .map_err(|_| Error::Crypto("X25519 密钥生成失败"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| Error::Crypto("X25519 公钥计算失败"))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(public.as_ref());
        Ok((Self { private }, out))
    }

    /// 与对端公钥做 ECDH，消费临时私钥。
    pub fn agree(self, peer_public: &[u8]) -> Result<[u8; 32]> {
        if peer_public.len() != 32 {
            return Err(Error::BadEcdhKey(peer_public.len()));
        }
        if peer_public.iter().all(|byte| *byte == 0) {
            return Err(Error::BadEcdhKey(peer_public.len()));
        }

        let peer = UnparsedPublicKey::new(&X25519, peer_public);
        let out = agree_ephemeral(self.private, &peer, |secret| {
            if secret.len() != 32 {
                return Err(Error::Crypto("X25519 共享秘密长度错误"));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(secret);
            Ok(out)
        })
        .map_err(|_| Error::Crypto("X25519 协商失败"))??;
        Ok(out)
    }
}

/// 计算 HMAC-SHA256。
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&key, &parts.concat());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// 常量时间校验 HMAC-SHA256。
pub fn verify_hmac_sha256(key: &[u8], parts: &[&[u8]], expected: &[u8]) -> Result<()> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::verify(&key, &parts.concat(), expected).map_err(|_| Error::BadMac)
}

/// 常量时间比较两段字节。
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    #[test]
    fn ecdh_is_symmetric_and_rejects_bad_public_key() {
        let rng = SystemRandom::new();
        let (alice, alice_pk) = EphemeralKey::generate(&rng).expect("生成 alice");
        let (bob, bob_pk) = EphemeralKey::generate(&rng).expect("生成 bob");
        let a = alice.agree(&bob_pk).expect("alice 协商");
        let b = bob.agree(&alice_pk).expect("bob 协商");
        assert_eq!(a, b);

        let rng = SystemRandom::new();
        let (key, _) = EphemeralKey::generate(&rng).expect("生成");
        assert!(key.agree(&[0u8; 32]).is_err());
    }

    #[test]
    fn hkdf_is_deterministic_and_domain_separated() {
        let token = [7u8; 32];
        let nonce = [9u8; 32];
        let a = auth_key(&token, &nonce).expect("派生");
        let b = auth_key(&token, &nonce).expect("派生");
        assert_eq!(a, b);

        let c = auth_key(&[8u8; 32], &nonce).expect("派生");
        assert_ne!(a, c);
    }

    #[test]
    fn session_keys_differ_by_direction() {
        let keys = derive_session_keys(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32])
            .expect("派生会话密钥");
        assert_ne!(keys.c2s(), keys.s2c());
    }

    #[test]
    fn hmac_verify_detects_tamper() {
        let key = [5u8; 32];
        let tag = hmac_sha256(&key, &[b"a", b"b"]);
        verify_hmac_sha256(&key, &[b"a", b"b"], &tag).expect("校验通过");
        assert!(verify_hmac_sha256(&key, &[b"a", b"c"], &tag).is_err());
    }

    #[test]
    fn epoch_keys_are_distinct_and_reproducible() {
        let base = [3u8; 32];
        let epoch1 = derive_epoch_key(&base, 1).expect("派生");
        let epoch1_again = derive_epoch_key(&base, 1).expect("派生");
        let epoch2 = derive_epoch_key(&base, 2).expect("派生");
        assert_eq!(epoch1, epoch1_again);
        assert_ne!(epoch1, epoch2);
        assert_eq!(derive_epoch_key(&base, 0).expect("epoch 0"), base);

        // HKDF-Expand 单块：HMAC(PRK, info || 0x01)。
        let mut info = EPOCH_INFO.to_vec();
        info.extend_from_slice(&1u32.to_be_bytes());
        let expected = hmac_sha256(&base, &[&info, &[1u8]]);
        assert_eq!(epoch1, expected);
    }
}
