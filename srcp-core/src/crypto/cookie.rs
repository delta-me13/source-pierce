//! KCP 无状态 cookie 的密封与验证（ADR-0021）。
//!
//! 服务端在分配 `KcpSession` 之前，先向声称的源回一个**不带服务端状态**的
//! cookie：用服务端对称密钥对 `binding ‖ conv ‖ issued_at ‖ nonce` 做
//! HMAC-SHA256，客户端原样回显，服务端重算 HMAC 并校验地址绑定与有效期。
//! 服务端零存储、验证 O(1)；伪造源因收不到、也无法回显 cookie 而拿不到会话。
//!
//! 密钥与身份私钥、token、握手会话密钥**分离**；轮换时同时持有「当前 + 上一把」
//! 覆盖轮换窗口内签发的 cookie。秘密字节用 [`zeroize`] 清理。
//!
//! `binding` 是不透明字节（由传输层把 `SocketAddr` 序列化后传入），本模块不
//! 依赖 `std::net`，保持 sans-IO（对齐 ADR-0017）。

use std::sync::Mutex;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

use crate::{Error, Result};

use super::kdf::{hmac_sha256, verify_hmac_sha256};

/// cookie 密封密钥长度。
pub const COOKIE_KEY_LEN: usize = 32;
/// cookie 随机 nonce 长度。
pub const COOKIE_NONCE_LEN: usize = 16;
/// cookie HMAC 标签长度。
pub const COOKIE_TAG_LEN: usize = 32;
/// cookie 线上字节数：`issued_at:u64be ‖ nonce ‖ tag`。
pub const COOKIE_BLOB_LEN: usize = 8 + COOKIE_NONCE_LEN + COOKIE_TAG_LEN;

struct Keys {
    current: [u8; COOKIE_KEY_LEN],
    previous: Option<[u8; COOKIE_KEY_LEN]>,
    /// 轮换基准时间；`None` 表示尚未锚定（首次 `seal` 时锚定，审计项 ④）。
    last_rotation_ms: Option<u64>,
}

/// 无状态 cookie 密封器。
///
/// [`Self::seal`] 用当前密钥签发；[`Self::verify`] 依次尝试当前与上一把密钥，
/// 覆盖轮换窗口。内部用 [`Mutex`] 支持共享引用下的惰性轮换：`seal` 时检查
/// 轮换周期是否到期，到期则把当前密钥降为上一把并换新密钥。轮换基准在首次
/// `seal` 时锚定：初始密钥至少完整服务一个轮换周期（审计项 ④）。
pub struct CookieSealer {
    keys: Mutex<Keys>,
    ttl: Duration,
    rotation: Duration,
}

impl CookieSealer {
    /// 用给定密钥构造；`rotation` 为 `Duration::ZERO` 时禁用轮换。
    pub fn new(key: [u8; COOKIE_KEY_LEN], ttl: Duration, rotation: Duration) -> Self {
        Self {
            keys: Mutex::new(Keys {
                current: key,
                previous: None,
                last_rotation_ms: None,
            }),
            ttl,
            rotation,
        }
    }

    /// 生成随机密钥并构造（生产路径）。
    ///
    /// CSPRNG 失败时返回 `Err` 而非静默回退全零密钥（审计 L-2）：全零密钥会让
    /// cookie 门控形同虚设且无从察觉，调用方必须 fail-closed（如拒绝启动监听）。
    pub fn generate(ttl: Duration, rotation: Duration) -> Result<Self> {
        let mut key = [0u8; COOKIE_KEY_LEN];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| Error::Crypto("cookie 密钥生成失败：CSPRNG 不可用"))?;
        Ok(Self::new(key, ttl, rotation))
    }

    /// 签发绑定 `binding` 与 `conv` 的 cookie；`issued_at_ms` 由调用方提供以便测试。
    ///
    /// nonce 随机生成，保证同 `binding`/`conv` 多次签发的 cookie 互不相同。
    /// 轮换判定与签名在同一临界区内完成（审核建议）：签名所用密钥与轮换后的
    /// 状态原子一致，消除旧实现两段加锁之间被其他线程轮换的竞态。
    pub fn seal(&self, binding: &[u8], conv: u32, issued_at_ms: u64) -> [u8; COOKIE_BLOB_LEN] {
        let mut nonce = [0u8; COOKIE_NONCE_LEN];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            nonce = [0u8; COOKIE_NONCE_LEN];
        }
        let mut keys = self.lock();
        self.rotate_if_due(&mut keys, issued_at_ms);
        let tag = hmac_sha256(
            &keys.current,
            &[
                binding,
                &conv.to_be_bytes(),
                &issued_at_ms.to_be_bytes(),
                &nonce,
            ],
        );
        drop(keys);
        let mut blob = [0u8; COOKIE_BLOB_LEN];
        blob[..8].copy_from_slice(&issued_at_ms.to_be_bytes());
        blob[8..8 + COOKIE_NONCE_LEN].copy_from_slice(&nonce);
        blob[8 + COOKIE_NONCE_LEN..].copy_from_slice(&tag);
        blob
    }

    /// 校验 cookie：HMAC（当前或上一把密钥）+ 有效期。任一不通过返回 `Err`。
    ///
    /// `binding`/`conv` 由调用方从回显包的来源地址与 conv 重建，无需存入 cookie。
    pub fn verify(
        &self,
        blob: &[u8; COOKIE_BLOB_LEN],
        binding: &[u8],
        conv: u32,
        now_ms: u64,
    ) -> Result<()> {
        let issued_at_ms = u64::from_be_bytes(
            blob[..8]
                .try_into()
                .map_err(|_| Error::Malformed("cookie blob 长度不足"))?,
        );
        let nonce = &blob[8..8 + COOKIE_NONCE_LEN];
        let tag = &blob[8 + COOKIE_NONCE_LEN..];

        if now_ms.saturating_sub(issued_at_ms) > self.ttl.as_millis() as u64 {
            return Err(Error::BadMac);
        }

        let parts = [
            binding,
            &conv.to_be_bytes(),
            &issued_at_ms.to_be_bytes(),
            nonce,
        ];
        let keys = self.lock();
        if verify_hmac_sha256(&keys.current, &parts, tag).is_ok() {
            return Ok(());
        }
        if let Some(previous) = &keys.previous
            && verify_hmac_sha256(previous, &parts, tag).is_ok()
        {
            return Ok(());
        }
        Err(Error::BadMac)
    }

    /// 轮换判定：须持有 `keys` 锁调用（`seal` 的单一临界区内使用）。
    fn rotate_if_due(&self, keys: &mut std::sync::MutexGuard<'_, Keys>, now_ms: u64) {
        let interval = self.rotation.as_millis() as u64;
        if interval == 0 {
            return;
        }
        match keys.last_rotation_ms {
            // 首次签发：锚定轮换基线而不轮换（审计项 ④：修复前基线为 0，
            // 真实时间戳首签会立即轮换，初始密钥从不作为当前密钥）。
            None => {
                keys.last_rotation_ms = Some(now_ms);
                return;
            }
            Some(last) if now_ms.saturating_sub(last) < interval => return,
            Some(_) => {}
        }
        let mut next = [0u8; COOKIE_KEY_LEN];
        if SystemRandom::new().fill(&mut next).is_err() {
            return;
        }
        if let Some(mut stale) = keys.previous.take() {
            stale.zeroize();
        }
        let outgoing = std::mem::replace(&mut keys.current, next);
        keys.previous = Some(outgoing);
        keys.last_rotation_ms = Some(now_ms);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Keys> {
        self.keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 测试观测：是否已持有上一把密钥（轮换状态验证用，审计项 ④）。
    #[cfg(test)]
    pub(crate) fn has_previous_key(&self) -> bool {
        self.lock().previous.is_some()
    }
}

impl Drop for CookieSealer {
    fn drop(&mut self) {
        // 尽力清理秘密字节；锁不可得时跳过（进程即将销毁，影响有限）。
        if let Ok(mut keys) = self.keys.lock() {
            keys.current.zeroize();
            if let Some(mut previous) = keys.previous.take() {
                previous.zeroize();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealer(key: u8, ttl: Duration, rotation: Duration) -> CookieSealer {
        CookieSealer::new([key; COOKIE_KEY_LEN], ttl, rotation)
    }

    #[test]
    fn seal_then_verify_roundtrips() {
        let sealer = sealer(7, Duration::from_secs(30), Duration::ZERO);
        let binding = b"127.0.0.1:1234";
        let blob = sealer.seal(binding, 4242, 1_000);
        sealer.verify(&blob, binding, 4242, 1_000).expect("应通过");
    }

    #[test]
    fn verify_rejects_expired_cookie() {
        let sealer = sealer(7, Duration::from_secs(30), Duration::ZERO);
        let binding = b"binding";
        let blob = sealer.seal(binding, 1, 1_000);
        // 有效期 30 s；超过后拒绝。
        assert!(sealer.verify(&blob, binding, 1, 1_000 + 30_001).is_err());
        // 有效期内仍通过。
        sealer
            .verify(&blob, binding, 1, 1_000 + 30_000)
            .expect("有效期内应通过");
    }

    #[test]
    fn verify_rejects_wrong_binding_or_conv() {
        let sealer = sealer(7, Duration::from_secs(30), Duration::ZERO);
        let blob = sealer.seal(b"addr-a", 100, 500);
        assert!(
            sealer.verify(&blob, b"addr-b", 100, 500).is_err(),
            "跨地址应拒绝"
        );
        assert!(
            sealer.verify(&blob, b"addr-a", 101, 500).is_err(),
            "跨 conv 应拒绝"
        );
        sealer
            .verify(&blob, b"addr-a", 100, 500)
            .expect("正确绑定应通过");
    }

    #[test]
    fn verify_rejects_tampered_blob() {
        let sealer = sealer(7, Duration::from_secs(30), Duration::ZERO);
        let binding = b"binding";
        let mut blob = sealer.seal(binding, 1, 500);
        // 篡改标签首字节。
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(sealer.verify(&blob, binding, 1, 500).is_err());
    }

    #[test]
    fn rotation_window_keeps_previous_key_verifiable() {
        // 轮换周期 100 ms；初始密钥 7。
        let sealer = sealer(7, Duration::from_secs(30), Duration::from_millis(100));
        let binding = b"binding";
        let old = sealer.seal(binding, 1, 0); // 首次签发锚定基线（t=0），用密钥 7。

        // 时间推进到 150 ms，触发轮换：当前换新密钥，旧密钥 7 降为上一把。
        let fresh = sealer.seal(binding, 2, 150);
        sealer
            .verify(&fresh, binding, 2, 150)
            .expect("新密钥签发的 cookie 应通过");
        // 轮换窗口内，旧 cookie 仍可用上一把密钥验证。
        sealer
            .verify(&old, binding, 1, 150)
            .expect("轮换窗口内旧 cookie 应通过");
    }

    #[test]
    fn rotation_drops_key_after_two_rotations() {
        let sealer = sealer(7, Duration::from_secs(3600), Duration::from_millis(100));
        let binding = b"binding";
        let first = sealer.seal(binding, 1, 0); // 首次签发锚定基线（t=0），密钥 7。
        sealer.seal(binding, 2, 150); // 轮换一次：7 → previous。
        sealer.seal(binding, 3, 300); // 轮换两次：previous(7) 被丢弃。
        // 第一次的 cookie 用密钥 7，已被丢弃，应拒绝。
        assert!(sealer.verify(&first, binding, 1, 300).is_err());
    }

    /// 审计项 ④：首次签发只锚定轮换基线，不立即轮换。
    ///
    /// 修复前 `last_rotation_ms` 初始为 0：以真实墙钟时间戳（远大于轮换周期）
    /// 首签会立即轮换，初始密钥从不作为当前密钥，轮换窗口实际从 epoch 起算。
    /// 未来 cookie 密钥持久化后，这会导致启动后首次签发即轮换掉持久化密钥。
    #[test]
    fn first_seal_anchors_rotation_baseline_without_rotating() {
        let sealer = sealer(7, Duration::from_secs(3600), Duration::from_millis(100));
        let binding = b"binding";
        let now = 1_700_000_000_000u64; // 近似真实墙钟毫秒。
        let blob = sealer.seal(binding, 1, now);
        assert!(
            !sealer.has_previous_key(),
            "首次签发应只锚定轮换基线而不轮换（审计项 ④）"
        );
        sealer.verify(&blob, binding, 1, now).expect("应通过");

        // 锚定后的一个轮换周期内：仍不轮换。
        sealer.seal(binding, 2, now + 99);
        assert!(!sealer.has_previous_key(), "轮换周期未到期不应轮换");

        // 周期到期后轮换：新密钥为当前、初始密钥降为上一把，窗口内仍可验证。
        let rotated = sealer.seal(binding, 3, now + 100);
        assert!(sealer.has_previous_key(), "轮换周期到期应轮换");
        sealer
            .verify(&rotated, binding, 3, now + 100)
            .expect("新密钥签发的 cookie 应通过");
        sealer
            .verify(&blob, binding, 1, now + 100)
            .expect("轮换窗口内旧 cookie 应通过");
    }

    #[test]
    fn generated_sealer_produces_distinct_cookies() {
        let sealer =
            CookieSealer::generate(Duration::from_secs(30), Duration::ZERO).expect("CSPRNG 应可用");
        let binding = b"binding";
        let a = sealer.seal(binding, 1, 100);
        let b = sealer.seal(binding, 1, 100);
        assert_ne!(a, b, "同参数两次签发应因随机 nonce 而不同");
        sealer.verify(&a, binding, 1, 100).expect("a 应通过");
        sealer.verify(&b, binding, 1, 100).expect("b 应通过");
    }
}
