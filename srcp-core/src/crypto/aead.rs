//! 应用层 AEAD 与每方向 nonce 状态。

use bytes::Bytes;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize;

use super::{
    AEAD_OVERHEAD, AeadAlgorithm, KEY_LEN, NONCE_LEN, REKEY_BYTES, REKEY_FRAMES,
    kdf::derive_epoch_key,
};
use crate::frame::{Frame, FrameHeader, FrameType, flags};
use crate::{Error, Result};

/// 单个方向的应用层 AEAD 状态。
///
/// 发送方向持有 `epoch/counter/bytes`，接收方向也持有同样的状态以拒绝回退。
/// 每个方向一个实例；TCP/KCP 每连接两个。
pub struct DirectionalCipher {
    base_key: [u8; KEY_LEN],
    key: LessSafeKey,
    suite: AeadAlgorithm,
    epoch: u32,
    counter: u64,
    last_counter: Option<u64>,
    bytes: u64,
}

impl std::fmt::Debug for DirectionalCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectionalCipher")
            .field("epoch", &self.epoch)
            .field("counter", &self.counter)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl DirectionalCipher {
    /// 用方向基密钥初始化 epoch 0。
    pub fn new(base_key: [u8; KEY_LEN], suite: AeadAlgorithm) -> Result<Self> {
        let key = make_key(&base_key, suite)?;
        Ok(Self {
            base_key,
            key,
            suite,
            epoch: 0,
            counter: 0,
            last_counter: None,
            bytes: 0,
        })
    }

    /// 当前发送 epoch。
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// 当前方向已发送 / 已接收的明文字节数。
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// 加密一个业务帧。
    ///
    /// `flags` 中的 `AEAD` 位由本函数强制置位；调用方只需给出压缩等位。
    pub fn seal(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        plaintext: &[u8],
    ) -> Result<Frame> {
        self.maybe_rekey(plaintext.len() as u64)?;

        let flags = flags | flags::AEAD;
        let payload_len = plaintext
            .len()
            .checked_add(AEAD_OVERHEAD)
            .and_then(|len| u32::try_from(len).ok())
            .ok_or(Error::LimitExceeded("加密帧长度超过 u32"))?;
        let header = FrameHeader::new(frame_type, flags, stream_id, payload_len)?;
        let aad = header.to_bytes();
        let nonce_bytes = self.next_nonce();

        let mut in_out = Vec::with_capacity(plaintext.len() + super::TAG_LEN);
        in_out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| Error::AeadSeal)?;

        let mut payload = Vec::with_capacity(NONCE_LEN + in_out.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&in_out);

        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(Error::LimitExceeded("AEAD counter 溢出"))?;
        self.bytes = self
            .bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(Error::LimitExceeded("AEAD 字节计数溢出"))?;

        Frame::new(header, Bytes::from(payload))
    }

    /// 解密一个业务帧，返回明文 payload。
    ///
    /// 长度先检查后分配；认证失败不会返回任何明文。
    pub fn open(&mut self, frame: &Frame, max_plaintext: u32) -> Result<Bytes> {
        let header = frame.header();
        if !header.is_aead() {
            return Err(Error::InvalidFrameFlags {
                frame_type: header.frame_type(),
                flags: header.flags(),
                reason: "加密传输的业务帧必须置 AEAD 位",
            });
        }

        let payload = frame.payload();
        if payload.len() < AEAD_OVERHEAD {
            return Err(Error::Malformed("加密帧 payload 小于 nonce+tag"));
        }
        let plaintext_len = payload.len() - AEAD_OVERHEAD;
        if plaintext_len > max_plaintext as usize {
            return Err(Error::FrameTooLarge {
                len: plaintext_len as u32,
                max: max_plaintext,
            });
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&payload[..NONCE_LEN]);
        let epoch = u32::from_be_bytes(nonce_bytes[..4].try_into().expect("4 字节 epoch"));
        let counter = u64::from_be_bytes(nonce_bytes[4..].try_into().expect("8 字节 counter"));

        // 先校验 nonce 形状，但只有认证成功后才提交 epoch/counter；
        // 否则伪造的 epoch+1 帧可以推进接收状态，造成拒绝服务。
        let next_key = self.prepare_recv(epoch, counter)?;

        let aad = header.to_bytes();
        let mut in_out = payload[NONCE_LEN..].to_vec();
        let key = next_key.as_ref().unwrap_or(&self.key);
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| Error::AeadOpen)?;

        if let Some(key) = next_key {
            self.key = key;
            self.epoch = epoch;
        }
        self.last_counter = Some(counter);
        self.bytes = self
            .bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(Error::LimitExceeded("AEAD 字节计数溢出"))?;

        Ok(Bytes::copy_from_slice(plaintext))
    }

    fn maybe_rekey(&mut self, next_len: u64) -> Result<()> {
        let frames_exhausted = self.counter >= REKEY_FRAMES;
        let bytes_exhausted = self
            .bytes
            .checked_add(next_len)
            .is_none_or(|bytes| bytes > REKEY_BYTES);
        if frames_exhausted || bytes_exhausted {
            self.advance_epoch()?;
        }
        Ok(())
    }

    fn advance_epoch(&mut self) -> Result<()> {
        let next = self
            .epoch
            .checked_add(1)
            .ok_or(Error::LimitExceeded("AEAD epoch 溢出"))?;
        let key = derive_epoch_key(&self.base_key, next)?;
        self.key = make_key(&key, self.suite)?;
        self.epoch = next;
        self.counter = 0;
        self.bytes = 0;
        Ok(())
    }

    fn next_nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.epoch.to_be_bytes());
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        nonce
    }

    fn prepare_recv(&self, epoch: u32, counter: u64) -> Result<Option<LessSafeKey>> {
        if epoch < self.epoch {
            return Err(Error::BadNonce { epoch, counter });
        }

        if epoch == self.epoch {
            if let Some(last) = self.last_counter
                && counter <= last
            {
                return Err(Error::BadNonce { epoch, counter });
            }
            return Ok(None);
        }

        // 只允许前进一个 epoch：发送方每次重密钥只 +1。
        if epoch != self.epoch + 1 {
            return Err(Error::BadNonce { epoch, counter });
        }

        let key = derive_epoch_key(&self.base_key, epoch)?;
        Ok(Some(make_key(&key, self.suite)?))
    }
}

impl Drop for DirectionalCipher {
    fn drop(&mut self) {
        self.base_key.zeroize();
    }
}

fn make_key(key: &[u8; KEY_LEN], suite: AeadAlgorithm) -> Result<LessSafeKey> {
    let unbound = UnboundKey::new(suite.ring_algorithm(), key)
        .map_err(|_| Error::Crypto("AEAD 密钥初始化失败"))?;
    Ok(LessSafeKey::new(unbound))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(suite: AeadAlgorithm) -> DirectionalCipher {
        DirectionalCipher::new([7u8; 32], suite).expect("初始化")
    }

    #[test]
    fn seal_open_roundtrip() {
        for suite in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            let mut sender = cipher(suite);
            let mut receiver = cipher(suite);
            let frame = sender.seal(FrameType::Data, 0, 1, b"hello").expect("加密");
            assert!(frame.header().is_aead());
            let plaintext = receiver.open(&frame, 1024).expect("解密");
            assert_eq!(&plaintext[..], b"hello");
        }
    }

    #[test]
    fn tamper_is_rejected() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let mut receiver = cipher(AeadAlgorithm::Aes256Gcm);
        let frame = sender.seal(FrameType::Data, 0, 1, b"hello").expect("加密");
        let mut bytes = frame.encode();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let decoded = Frame::new(
            FrameHeader::decode(&bytes).expect("帧头"),
            Bytes::copy_from_slice(&bytes[crate::frame::HEADER_LEN..]),
        )
        .expect("帧");
        assert_eq!(receiver.open(&decoded, 1024), Err(Error::AeadOpen));
    }

    #[test]
    fn replay_is_rejected() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let mut receiver = cipher(AeadAlgorithm::Aes256Gcm);
        let frame = sender.seal(FrameType::Data, 0, 1, b"hello").expect("加密");
        receiver.open(&frame, 1024).expect("首次");
        assert_eq!(
            receiver.open(&frame, 1024),
            Err(Error::BadNonce {
                epoch: 0,
                counter: 0
            })
        );
    }

    #[test]
    fn oversized_plaintext_is_rejected_before_open() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let mut receiver = cipher(AeadAlgorithm::Aes256Gcm);
        let frame = sender
            .seal(FrameType::Data, 0, 1, &[0u8; 100])
            .expect("加密");
        assert_eq!(
            receiver.open(&frame, 10),
            Err(Error::FrameTooLarge { len: 100, max: 10 })
        );
    }

    #[test]
    fn forged_epoch_does_not_advance_receiver_state() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let mut receiver = cipher(AeadAlgorithm::Aes256Gcm);
        let first = sender.seal(FrameType::Data, 0, 1, b"one").expect("加密");
        receiver.open(&first, 1024).expect("首帧");

        let second = sender.seal(FrameType::Data, 0, 1, b"two").expect("加密");
        let mut forged = second.encode();
        let nonce_epoch = crate::frame::HEADER_LEN;
        forged[nonce_epoch..nonce_epoch + 4].copy_from_slice(&1u32.to_be_bytes());
        let forged = Frame::new(
            FrameHeader::decode(&forged).expect("帧头"),
            Bytes::copy_from_slice(&forged[crate::frame::HEADER_LEN..]),
        )
        .expect("帧");

        assert_eq!(receiver.open(&forged, 1024), Err(Error::AeadOpen));
        // 伪造帧不能推进 epoch；原始 counter=1 仍应被接受。
        let plaintext = receiver.open(&second, 1024).expect("原帧仍可解密");
        assert_eq!(&plaintext[..], b"two");
    }

    #[test]
    fn sender_rekeys_at_byte_threshold() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let mut receiver = cipher(AeadAlgorithm::Aes256Gcm);
        sender.bytes = REKEY_BYTES - 1;
        let frame = sender.seal(FrameType::Data, 0, 1, b"xy").expect("加密");
        assert_eq!(sender.epoch(), 1);
        let plaintext = receiver.open(&frame, 1024).expect("接收方推进 epoch");
        assert_eq!(&plaintext[..], b"xy");
        assert_eq!(receiver.epoch(), 1);
    }

    #[test]
    fn aead_flag_is_forced() {
        let mut sender = cipher(AeadAlgorithm::Aes256Gcm);
        let frame = sender
            .seal(FrameType::Data, flags::COMPRESSED, 1, b"x")
            .expect("加密");
        assert!(frame.header().is_aead());
        assert!(frame.header().is_compressed());
    }
}
