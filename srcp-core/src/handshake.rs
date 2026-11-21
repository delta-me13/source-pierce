//! 应用层握手：Hello / HelloAck / Auth / AuthAck 与 HandshakeError。
//!
//! 握手与传输无关；TCP/KCP 额外携带临时 X25519 公钥并派生应用层方向密钥，
//! QUIC 只做身份与 token 绑定（TLS 1.3 已提供 ECDHE 与包保护）。

use bytes::Bytes;
use ring::rand::SecureRandom;

use crate::crypto::{
    AeadAlgorithm, EphemeralKey, IdentityKey, PublicKey, SessionKeys, TokenSecret, auth_key,
    derive_session_keys, handshake_transcript_hash, hmac_sha256, verify_hmac_sha256,
};
use crate::flow::FlowLimits;
use crate::frame::{Frame, FrameHeader, FrameType, Phase, Transport};
use crate::wire::{Caps, Reader, Status, Writer};
use crate::{Error, Result};

/// 协议主版本。
pub const PROTOCOL_VERSION: u16 = 1;
/// 本端支持的版本列表。
pub const SUPPORTED_VERSIONS: [u16; 1] = [PROTOCOL_VERSION];
/// 握手帧 payload 上限。
pub const MAX_HANDSHAKE_PAYLOAD: usize = 4096;
/// HandshakeError payload 上限。
pub const MAX_HANDSHAKE_ERROR_PAYLOAD: usize = 1024;
/// 握手字符串字段上限。
pub const MAX_HANDSHAKE_STRING: usize = 256;

const LABEL_SERVER: &[u8] = b"srcp/1 server";
const LABEL_CLIENT: &[u8] = b"srcp/1 client";
const LABEL_ACK: &[u8] = b"srcp/1 ack";

fn ensure_frame(frame: &Frame, expected: FrameType) -> Result<()> {
    if frame.frame_type() != expected {
        return Err(Error::UnexpectedFrame {
            expected,
            actual: frame.frame_type(),
        });
    }
    frame
        .header()
        .validate_semantics(Transport::Tcp, Phase::Handshake)?;
    Ok(())
}

/// `Hello` 消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// 协议版本。
    pub version: u16,
    /// 客户端支持的能力。
    pub caps: Caps,
    /// 客户端要求服务端支持的能力。
    pub required_caps: Caps,
    /// 服务端身份公钥指纹。
    pub key_id: [u8; 16],
    /// 客户端 token 指纹。
    pub token_id: [u8; 16],
    /// 32 字节随机数。
    pub client_nonce: [u8; 32],
    /// 临时 X25519 公钥；QUIC 为 `None`。
    pub ecdh_pk: Option<[u8; 32]>,
    /// 客户端支持的套件，按偏好排序。
    pub suites: Vec<AeadAlgorithm>,
    /// 客户端业务帧上限。
    pub max_frame: u32,
    /// 每流初始接收窗口。
    pub stream_window: u32,
    /// 每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 每客户端本地准入上限。
    pub buffer_bytes: u32,
}

impl Hello {
    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Writer::new();
        out.put_u16(self.version);
        out.put_u32(self.caps.bits());
        out.put_u32(self.required_caps.bits());
        out.put_slice(&self.key_id);
        out.put_slice(&self.token_id);
        out.put_slice(&self.client_nonce);
        match self.ecdh_pk {
            Some(public) => {
                out.put_u8(32);
                out.put_slice(&public);
            }
            None => out.put_u8(0),
        }
        if self.suites.is_empty() || self.suites.len() > 8 {
            return Err(Error::Malformed("Hello.suites 数量必须是 1..=8"));
        }
        out.put_u8(self.suites.len() as u8);
        for suite in &self.suites {
            out.put_u16(suite.suite_id());
        }
        out.put_u32(self.max_frame);
        out.put_u32(self.stream_window);
        out.put_u32(self.connection_window);
        out.put_u32(self.buffer_bytes);
        Ok(out.into_vec())
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut input = Reader::new(payload);
        let version = input.u16()?;
        let caps = Caps::from_bits(input.u32()?);
        let required_caps = Caps::from_bits(input.u32()?);
        let key_id = input.array()?;
        let token_id = input.array()?;
        let client_nonce = input.array()?;

        let ecdh_len = usize::from(input.u8()?);
        let ecdh_pk = match ecdh_len {
            0 => None,
            32 => Some(input.array()?),
            other => return Err(Error::BadEcdhKey(other)),
        };

        let count = usize::from(input.u8()?);
        if count == 0 || count > 8 {
            return Err(Error::Malformed("Hello.suites 数量必须是 1..=8"));
        }
        let mut suites = Vec::with_capacity(count);
        for _ in 0..count {
            let suite_id = input.u16()?;
            if let Some(suite) = AeadAlgorithm::from_suite_id(suite_id) {
                suites.push(suite);
            }
        }
        let max_frame = input.u32()?;
        let stream_window = input.u32()?;
        let connection_window = input.u32()?;
        let buffer_bytes = input.u32()?;
        input.finish()?;

        Ok(Self {
            version,
            caps,
            required_caps,
            key_id,
            token_id,
            client_nonce,
            ecdh_pk,
            suites,
            max_frame,
            stream_window,
            connection_window,
            buffer_bytes,
        })
    }
}

/// `HelloAck` 消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAck {
    /// 协商版本。
    pub version: u16,
    /// 协商结果 `caps_client & caps_server`。
    pub caps: Caps,
    /// 服务端要求客户端支持的能力。
    pub required_caps: Caps,
    /// 服务端身份公钥指纹，必须等于 `Hello.key_id`。
    pub key_id: [u8; 16],
    /// 32 字节随机数。
    pub server_nonce: [u8; 32],
    /// 临时 X25519 公钥；QUIC 为 `None`。
    pub ecdh_pk: Option<[u8; 32]>,
    /// 选定套件。
    pub suite: AeadAlgorithm,
    /// 协商后的业务帧上限。
    pub max_frame: u32,
    /// 协商后的每流初始接收窗口。
    pub stream_window: u32,
    /// 协商后的每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 协商后的每客户端本地准入上限。
    pub buffer_bytes: u32,
    /// 服务端签名。
    pub sig_s: [u8; 64],
}

impl HelloAck {
    /// 编码不含签名的 body（签名对象）。
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        let mut out = Writer::new();
        out.put_u16(self.version);
        out.put_u32(self.caps.bits());
        out.put_u32(self.required_caps.bits());
        out.put_slice(&self.key_id);
        out.put_slice(&self.server_nonce);
        match self.ecdh_pk {
            Some(public) => {
                out.put_u8(32);
                out.put_slice(&public);
            }
            None => out.put_u8(0),
        }
        out.put_u16(self.suite.suite_id());
        out.put_u32(self.max_frame);
        out.put_u32(self.stream_window);
        out.put_u32(self.connection_window);
        out.put_u32(self.buffer_bytes);
        Ok(out.into_vec())
    }

    /// 编码完整 payload（body || sig_s）。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.encode_body()?;
        out.extend_from_slice(&self.sig_s);
        Ok(out)
    }

    /// 解码完整 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() < 64 {
            return Err(Error::BufferTooShort {
                need: 64,
                got: payload.len(),
            });
        }
        let (body, sig) = payload.split_at(payload.len() - 64);

        let mut input = Reader::new(body);
        let version = input.u16()?;
        let caps = Caps::from_bits(input.u32()?);
        let required_caps = Caps::from_bits(input.u32()?);
        let key_id = input.array()?;
        let server_nonce = input.array()?;

        let ecdh_len = usize::from(input.u8()?);
        let ecdh_pk = match ecdh_len {
            0 => None,
            32 => Some(input.array()?),
            other => return Err(Error::BadEcdhKey(other)),
        };

        let suite_id = input.u16()?;
        let suite = AeadAlgorithm::from_suite_id(suite_id).ok_or(Error::NoCommonSuite)?;
        let max_frame = input.u32()?;
        let stream_window = input.u32()?;
        let connection_window = input.u32()?;
        let buffer_bytes = input.u32()?;
        input.finish()?;

        let sig_s: [u8; 64] = sig.try_into().expect("已校验为 64 字节");
        Ok(Self {
            version,
            caps,
            required_caps,
            key_id,
            server_nonce,
            ecdh_pk,
            suite,
            max_frame,
            stream_window,
            connection_window,
            buffer_bytes,
            sig_s,
        })
    }

    fn signature_message(hello_payload: &[u8], body: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(LABEL_SERVER.len() + hello_payload.len() + body.len());
        message.extend_from_slice(LABEL_SERVER);
        message.extend_from_slice(hello_payload);
        message.extend_from_slice(body);
        message
    }
}

/// `Auth` 消息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auth {
    /// 客户端 MAC。
    pub mac_c: [u8; 32],
}

impl Auth {
    /// 编码 payload。
    pub const fn encode(self) -> [u8; 32] {
        self.mac_c
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 32 {
            return Err(Error::Malformed("Auth payload 必须是 32 字节"));
        }
        let mut mac_c = [0u8; 32];
        mac_c.copy_from_slice(payload);
        Ok(Self { mac_c })
    }
}

/// `AuthAck` 成功消息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthAck {
    /// 状态；本实现只接受成功。
    pub status: Status,
    /// 服务端 MAC。
    pub mac_s2: [u8; 32],
}

impl AuthAck {
    /// 编码 payload。
    pub fn encode(self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = self.status.as_u8();
        out[1..].copy_from_slice(&self.mac_s2);
        out
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 33 {
            return Err(Error::Malformed("AuthAck payload 必须是 33 字节"));
        }
        let status = Status::from_u8(payload[0]).ok_or(Error::UnknownStatus(payload[0]))?;
        let mut mac_s2 = [0u8; 32];
        mac_s2.copy_from_slice(&payload[1..]);
        Ok(Self { status, mac_s2 })
    }
}

/// `HandshakeError` 诊断帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeError {
    /// 服务端当前版本。
    pub server_version: u16,
    /// 失败原因。
    pub status: Status,
    /// 服务端支持的版本。
    pub supported_versions: Vec<u16>,
    /// 可选诊断文本。
    pub reason: String,
}

impl HandshakeError {
    /// 构造诊断。
    pub fn new(status: Status, reason: impl Into<String>) -> Self {
        Self {
            server_version: PROTOCOL_VERSION,
            status,
            supported_versions: SUPPORTED_VERSIONS.to_vec(),
            reason: reason.into(),
        }
    }

    /// 由协议错误映射到诊断状态。
    pub fn from_error(error: &Error) -> Self {
        let status = match error {
            Error::UnsupportedVersion { .. } => Status::BadVersion,
            Error::BadMac => Status::BadMac,
            Error::NoCommonSuite => Status::NoSuite,
            Error::UnsupportedCaps { .. } | Error::UnsupportedLimits(_) => {
                Status::UnsupportedCaps
            }
            Error::UnknownIdentity | Error::UnknownToken | Error::IdentityMismatch => {
                Status::Unauthorized
            }
            Error::HandshakeRejected { status, .. } => *status,
            Error::BufferTooShort { .. }
            | Error::TrailingBytes { .. }
            | Error::Malformed(_)
            | Error::StringTooLong { .. }
            | Error::BadEcdhKey(_)
            | Error::UnknownStatus(_)
            | Error::UnknownProto(_)
            | Error::UnknownFrameType(_)
            | Error::ReservedFlags(_)
            | Error::InvalidStreamId { .. }
            | Error::StreamIdOutOfRange(_)
            | Error::FrameTooLarge { .. }
            | Error::PayloadLengthMismatch { .. }
            | Error::InvalidFrameFlags { .. }
            | Error::UnexpectedFrame { .. }
            | Error::FrameNotAllowed(_) => Status::Malformed,
            _ => Status::Internal,
        };
        let reason = truncate_utf8(&error.to_string(), MAX_HANDSHAKE_STRING);
        Self {
            server_version: PROTOCOL_VERSION,
            status,
            supported_versions: SUPPORTED_VERSIONS.to_vec(),
            reason,
        }
    }

    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.supported_versions.len() > 8 {
            return Err(Error::Malformed("supported_versions 最多 8 个"));
        }
        let reason = truncate_utf8(&self.reason, MAX_HANDSHAKE_STRING);
        let mut out = Writer::new();
        out.put_u16(self.server_version);
        out.put_u8(self.status.as_u8());
        out.put_u8(self.supported_versions.len() as u8);
        for version in &self.supported_versions {
            out.put_u16(*version);
        }
        out.put_string(&reason, MAX_HANDSHAKE_STRING)?;
        let payload = out.into_vec();
        if payload.len() > MAX_HANDSHAKE_ERROR_PAYLOAD {
            return Err(Error::FrameTooLarge {
                len: payload.len() as u32,
                max: MAX_HANDSHAKE_ERROR_PAYLOAD as u32,
            });
        }
        Ok(payload)
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_HANDSHAKE_ERROR_PAYLOAD {
            return Err(Error::FrameTooLarge {
                len: payload.len() as u32,
                max: MAX_HANDSHAKE_ERROR_PAYLOAD as u32,
            });
        }
        let mut input = Reader::new(payload);
        let server_version = input.u16()?;
        let status = Status::from_u8(input.u8()?).ok_or(Error::UnknownStatus(payload[2]))?;
        let count = usize::from(input.u8()?);
        if count > 8 {
            return Err(Error::Malformed("supported_versions 最多 8 个"));
        }
        let mut supported_versions = Vec::with_capacity(count);
        for _ in 0..count {
            supported_versions.push(input.u16()?);
        }
        let reason = input.string(MAX_HANDSHAKE_STRING)?;
        input.finish()?;
        Ok(Self {
            server_version,
            status,
            supported_versions,
            reason,
        })
    }

    /// 包装成握手帧。
    pub fn to_frame(&self) -> Result<Frame> {
        let payload = self.encode()?;
        let header = FrameHeader::new(
            FrameType::HandshakeError,
            0,
            0,
            u32::try_from(payload.len()).expect("payload 小于 1 KiB"),
        )?;
        Frame::new(header, Bytes::from(payload))
    }
}

fn truncate_utf8(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn validate_caps(hello: &Hello, config: &ServerConfig) -> Result<Caps> {
    if !hello.required_caps.is_subset(hello.caps) {
        return Err(Error::UnsupportedCaps {
            required: hello.required_caps.bits(),
            peer: hello.caps.bits(),
        });
    }
    if !config.required_caps.is_subset(config.caps) {
        return Err(Error::Malformed("本地 required_caps 不是 caps 的子集"));
    }
    if !hello.required_caps.is_subset(config.caps) {
        return Err(Error::UnsupportedCaps {
            required: hello.required_caps.bits(),
            peer: config.caps.bits(),
        });
    }
    if !config.required_caps.is_subset(hello.caps) {
        return Err(Error::UnsupportedCaps {
            required: config.required_caps.bits(),
            peer: hello.caps.bits(),
        });
    }
    Ok(hello.caps.intersection(config.caps))
}

fn validate_caps_client(hello: &Hello, ack: &HelloAck) -> Result<Caps> {
    if !ack.caps.is_subset(hello.caps) {
        return Err(Error::UnsupportedCaps {
            required: ack.caps.bits(),
            peer: hello.caps.bits(),
        });
    }
    if !ack.required_caps.is_subset(ack.caps) {
        return Err(Error::UnsupportedCaps {
            required: ack.required_caps.bits(),
            peer: ack.caps.bits(),
        });
    }
    if !hello.required_caps.is_subset(ack.caps) {
        return Err(Error::UnsupportedCaps {
            required: hello.required_caps.bits(),
            peer: ack.caps.bits(),
        });
    }
    Ok(ack.caps)
}

fn validate_ecdh(transport: Transport, value: Option<[u8; 32]>) -> Result<()> {
    match (transport.uses_app_aead(), value) {
        (true, Some(_)) | (false, None) => Ok(()),
        (true, None) => Err(Error::BadEcdhKey(0)),
        (false, Some(_)) => Err(Error::BadEcdhKey(32)),
    }
}

/// 客户端握手配置。
pub struct ClientConfig {
    /// 服务端身份公钥。
    pub public_key: PublicKey,
    /// 客户端 token。
    pub token: TokenSecret,
    /// 传输类型。
    pub transport: Transport,
    /// 客户端支持的能力。
    pub caps: Caps,
    /// 客户端要求服务端支持的能力。
    pub required_caps: Caps,
    /// 客户端支持的套件。
    pub suites: Vec<AeadAlgorithm>,
    /// 客户端业务帧上限。
    pub max_frame: u32,
    /// 客户端每流初始接收窗口。
    pub stream_window: u32,
    /// 客户端每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 客户端每客户端本地准入上限。
    pub buffer_bytes: u32,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("public_key", &self.public_key)
            .field("token", &self.token)
            .field("transport", &self.transport)
            .field("caps", &self.caps)
            .field("required_caps", &self.required_caps)
            .field("suites", &self.suites)
            .field("max_frame", &self.max_frame)
            .field("stream_window", &self.stream_window)
            .field("connection_window", &self.connection_window)
            .field("buffer_bytes", &self.buffer_bytes)
            .finish()
    }
}

/// 客户端握手完成后的结果。
pub struct ClientEstablished {
    /// 协商套件。
    pub suite: AeadAlgorithm,
    /// 协商能力。
    pub caps: Caps,
    /// 协商业务帧上限。
    pub max_frame: u32,
    /// 协商后的每流初始接收窗口。
    pub stream_window: u32,
    /// 协商后的每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 协商后的每客户端本地准入上限。
    pub buffer_bytes: u32,
    /// 服务端 nonce。
    pub server_nonce: [u8; 32],
    /// TCP/KCP 会话密钥；QUIC 为 `None`。
    pub session_keys: Option<SessionKeys>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    Start,
    WaitHelloAck,
    WaitAuthAck,
    Done,
}

/// 客户端握手状态机。
pub struct ClientHandshake {
    config: ClientConfig,
    state: ClientState,
    hello: Option<Hello>,
    hello_payload: Vec<u8>,
    ack_payload: Option<Vec<u8>>,
    negotiated: Option<Caps>,
    negotiated_limits: Option<FlowLimits>,
    ephemeral: Option<EphemeralKey>,
    suite: Option<AeadAlgorithm>,
    server_nonce: Option<[u8; 32]>,
    sig_s: Option<[u8; 64]>,
    k_auth: Option<[u8; 32]>,
    mac_c: Option<[u8; 32]>,
    session_keys: Option<SessionKeys>,
}

impl std::fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("state", &self.state)
            .field("transport", &self.config.transport)
            .finish_non_exhaustive()
    }
}

impl ClientHandshake {
    /// 新建客户端握手。
    pub fn new(config: ClientConfig) -> Result<Self> {
        if config.suites.is_empty() {
            return Err(Error::NoCommonSuite);
        }
        FlowLimits::new(
            config.max_frame,
            config.stream_window,
            config.connection_window,
            config.buffer_bytes,
        )?;
        if !config.required_caps.is_subset(config.caps) {
            return Err(Error::Malformed("本地 required_caps 不是 caps 的子集"));
        }
        Ok(Self {
            config,
            state: ClientState::Start,
            hello: None,
            hello_payload: Vec::new(),
            ack_payload: None,
            negotiated: None,
            negotiated_limits: None,
            ephemeral: None,
            suite: None,
            server_nonce: None,
            sig_s: None,
            k_auth: None,
            mac_c: None,
            session_keys: None,
        })
    }

    /// 生成并返回 `Hello` 帧。
    pub fn start(&mut self, rng: &dyn SecureRandom) -> Result<Frame> {
        if self.state != ClientState::Start {
            return Err(Error::InvalidStreamState("握手已开始"));
        }

        let mut client_nonce = [0u8; 32];
        rng.fill(&mut client_nonce)
            .map_err(|_| Error::Crypto("随机数生成失败"))?;

        let (ecdh_pk, ephemeral) = if self.config.transport.uses_app_aead() {
            let (key, public) = EphemeralKey::generate(rng)?;
            (Some(public), Some(key))
        } else {
            (None, None)
        };

        let hello = Hello {
            version: PROTOCOL_VERSION,
            caps: self.config.caps,
            required_caps: self.config.required_caps,
            key_id: self.config.public_key.key_id(),
            token_id: self.config.token.token_id(),
            client_nonce,
            ecdh_pk,
            suites: self.config.suites.clone(),
            max_frame: self.config.max_frame,
            stream_window: self.config.stream_window,
            connection_window: self.config.connection_window,
            buffer_bytes: self.config.buffer_bytes,
        };
        let payload = hello.encode()?;
        if payload.len() > MAX_HANDSHAKE_PAYLOAD {
            return Err(Error::FrameTooLarge {
                len: payload.len() as u32,
                max: MAX_HANDSHAKE_PAYLOAD as u32,
            });
        }

        let frame = handshake_frame(FrameType::Hello, payload.clone())?;
        self.hello = Some(hello);
        self.hello_payload = payload;
        self.ephemeral = ephemeral;
        self.state = ClientState::WaitHelloAck;
        Ok(frame)
    }

    /// 处理 `HelloAck`，返回 `Auth` 帧。
    pub fn on_hello_ack(&mut self, frame: &Frame) -> Result<Frame> {
        if self.state != ClientState::WaitHelloAck {
            return Err(Error::InvalidStreamState("当前不等待 HelloAck"));
        }
        if frame.frame_type() == FrameType::HandshakeError {
            return Err(self.rejected(frame));
        }
        ensure_frame(frame, FrameType::HelloAck)?;
        if frame.payload().len() > MAX_HANDSHAKE_PAYLOAD {
            return Err(Error::FrameTooLarge {
                len: frame.payload().len() as u32,
                max: MAX_HANDSHAKE_PAYLOAD as u32,
            });
        }

        let hello = self.hello.as_ref().expect("状态保证 Hello 已生成");
        let ack = HelloAck::decode(frame.payload())?;

        if ack.version != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion {
                got: ack.version,
                supported: PROTOCOL_VERSION,
            });
        }
        if ack.key_id != hello.key_id {
            return Err(Error::IdentityMismatch);
        }
        if !self.config.suites.contains(&ack.suite) {
            return Err(Error::NoCommonSuite);
        }
        if ack.max_frame > hello.max_frame
            || ack.stream_window > hello.stream_window
            || ack.connection_window > hello.connection_window
            || ack.buffer_bytes > hello.buffer_bytes
        {
            return Err(Error::Malformed("HelloAck 容量字段超过客户端上限"));
        }
        let limits = FlowLimits::new(
            ack.max_frame,
            ack.stream_window,
            ack.connection_window,
            ack.buffer_bytes,
        )?;
        validate_ecdh(self.config.transport, ack.ecdh_pk)?;
        let negotiated = validate_caps_client(hello, &ack)?;

        let body = ack.encode_body()?;
        let message = HelloAck::signature_message(&self.hello_payload, &body);
        self.config.public_key.verify(&message, &ack.sig_s)?;

        let k_auth = auth_key(self.config.token.as_bytes(), &hello.client_nonce)?;
        let mut th2 =
            Vec::with_capacity(self.hello_payload.len() + body.len() + ack.sig_s.len() + 32);
        th2.extend_from_slice(&self.hello_payload);
        th2.extend_from_slice(&body);
        th2.extend_from_slice(&ack.sig_s);
        let mac_c = hmac_sha256(&k_auth, &[LABEL_CLIENT, &th2]);
        th2.extend_from_slice(&mac_c);

        let session_keys = if self.config.transport.uses_app_aead() {
            let ephemeral = self.ephemeral.take().ok_or(Error::BadEcdhKey(0))?;
            let server_public = ack.ecdh_pk.ok_or(Error::BadEcdhKey(0))?;
            let shared = ephemeral.agree(&server_public)?;
            let transcript = handshake_transcript_hash(&[&th2]);
            Some(derive_session_keys(
                &shared,
                &hello.client_nonce,
                &ack.server_nonce,
                &transcript,
            )?)
        } else {
            None
        };

        let auth = Auth { mac_c };
        let auth_frame = handshake_frame(FrameType::Auth, auth.encode().to_vec())?;

        self.suite = Some(ack.suite);
        self.server_nonce = Some(ack.server_nonce);
        self.sig_s = Some(ack.sig_s);
        self.k_auth = Some(k_auth);
        self.mac_c = Some(mac_c);
        self.session_keys = session_keys;
        self.ack_payload = Some(frame.payload().to_vec());
        self.negotiated = Some(negotiated);
        self.negotiated_limits = Some(limits);
        self.state = ClientState::WaitAuthAck;
        Ok(auth_frame)
    }

    /// 处理 `AuthAck`，完成握手。
    pub fn on_auth_ack(&mut self, frame: &Frame) -> Result<ClientEstablished> {
        if self.state != ClientState::WaitAuthAck {
            return Err(Error::InvalidStreamState("当前不等待 AuthAck"));
        }
        if frame.frame_type() == FrameType::HandshakeError {
            return Err(self.rejected(frame));
        }
        ensure_frame(frame, FrameType::AuthAck)?;
        let ack = AuthAck::decode(frame.payload())?;
        if !ack.status.is_ok() {
            return Err(Error::HandshakeRejected {
                status: ack.status,
                reason: "服务端返回非成功 AuthAck".to_owned(),
            });
        }

        let k_auth = self.k_auth.as_ref().ok_or(Error::BadMac)?;
        let mac_c = self.mac_c.as_ref().ok_or(Error::BadMac)?;

        // th3 = CH || SH || sig_s || AU || mac_c || status(0)
        // `ack_payload` 已包含 body || sig_s，不能再追加一次签名。
        let mut th3 = Vec::new();
        th3.extend_from_slice(&self.hello_payload);
        let ack_payload = self.ack_payload.as_ref().ok_or(Error::BadMac)?;
        th3.extend_from_slice(ack_payload);
        th3.extend_from_slice(mac_c);
        th3.push(Status::Ok.as_u8());
        verify_hmac_sha256(k_auth, &[LABEL_ACK, &th3], &ack.mac_s2)?;

        self.state = ClientState::Done;
        let limits = self.negotiated_limits.expect("已保存容量");
        Ok(ClientEstablished {
            suite: self.suite.expect("已保存套件"),
            caps: self.negotiated.expect("已保存协商结果"),
            max_frame: limits.max_frame,
            stream_window: limits.stream_window,
            connection_window: limits.connection_window,
            buffer_bytes: limits.buffer_bytes,
            server_nonce: self.server_nonce.expect("已保存 server_nonce"),
            session_keys: self.session_keys.take(),
        })
    }

    fn rejected(&self, frame: &Frame) -> Error {
        match HandshakeError::decode(frame.payload()) {
            Ok(error) => Error::HandshakeRejected {
                status: error.status,
                reason: error.reason,
            },
            Err(error) => error,
        }
    }
}

fn handshake_frame(frame_type: FrameType, payload: Vec<u8>) -> Result<Frame> {
    let header = FrameHeader::new(
        frame_type,
        0,
        0,
        u32::try_from(payload.len()).map_err(|_| Error::Malformed("握手 payload 过长"))?,
    )?;
    Frame::new(header, Bytes::from(payload))
}

/// 服务端握手配置。
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// 传输类型。
    pub transport: Transport,
    /// 服务端支持的能力。
    pub caps: Caps,
    /// 服务端要求客户端支持的能力。
    pub required_caps: Caps,
    /// 服务端支持的套件，按偏好排序。
    pub suites: Vec<AeadAlgorithm>,
    /// 服务端业务帧上限。
    pub max_frame: u32,
    /// 服务端每流初始接收窗口。
    pub stream_window: u32,
    /// 服务端每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 服务端每客户端本地准入上限。
    pub buffer_bytes: u32,
}

/// 服务端握手完成后的结果。
pub struct ServerEstablished {
    /// 协商套件。
    pub suite: AeadAlgorithm,
    /// 协商能力。
    pub caps: Caps,
    /// 协商业务帧上限。
    pub max_frame: u32,
    /// 协商后的每流初始接收窗口。
    pub stream_window: u32,
    /// 协商后的每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 协商后的每客户端本地准入上限。
    pub buffer_bytes: u32,
    /// 客户端 nonce。
    pub client_nonce: [u8; 32],
    /// TCP/KCP 会话密钥；QUIC 为 `None`。
    pub session_keys: Option<SessionKeys>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    Start,
    WaitAuth,
    Done,
}

/// 服务端握手状态机。
pub struct ServerHandshake {
    config: ServerConfig,
    state: ServerState,
    hello_payload: Vec<u8>,
    ack_payload: Vec<u8>,
    sig_s: [u8; 64],
    suite: AeadAlgorithm,
    caps: Caps,
    limits: FlowLimits,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    k_auth: [u8; 32],
    expected_mac_c: [u8; 32],
    session_keys: Option<SessionKeys>,
}

impl std::fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("state", &self.state)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl ServerHandshake {
    /// 新建服务端握手。
    pub fn new(config: ServerConfig) -> Result<Self> {
        if config.suites.is_empty() {
            return Err(Error::NoCommonSuite);
        }
        FlowLimits::new(
            config.max_frame,
            config.stream_window,
            config.connection_window,
            config.buffer_bytes,
        )?;
        if !config.required_caps.is_subset(config.caps) {
            return Err(Error::Malformed("本地 required_caps 不是 caps 的子集"));
        }
        Ok(Self {
            config,
            state: ServerState::Start,
            hello_payload: Vec::new(),
            ack_payload: Vec::new(),
            sig_s: [0u8; 64],
            suite: AeadAlgorithm::preferred(),
            caps: Caps::NONE,
            limits: FlowLimits::defaults(crate::crypto::DEFAULT_MAX_FRAME),
            client_nonce: [0u8; 32],
            server_nonce: [0u8; 32],
            k_auth: [0u8; 32],
            expected_mac_c: [0u8; 32],
            session_keys: None,
        })
    }

    /// 处理客户端 `Hello`，返回 `HelloAck` 帧。
    ///
    /// 调用方必须先按 `Hello.key_id` / `Hello.token_id` 选择身份与 token，
    /// 并完成 token 的 `identity` / `users` / 吊销检查。
    pub fn accept(
        &mut self,
        frame: &Frame,
        identity: &IdentityKey,
        token: &TokenSecret,
        rng: &dyn SecureRandom,
    ) -> Result<Frame> {
        if self.state != ServerState::Start {
            return Err(Error::InvalidStreamState("握手已开始"));
        }
        ensure_frame(frame, FrameType::Hello)?;
        if frame.payload().len() > MAX_HANDSHAKE_PAYLOAD {
            return Err(Error::FrameTooLarge {
                len: frame.payload().len() as u32,
                max: MAX_HANDSHAKE_PAYLOAD as u32,
            });
        }

        let hello = Hello::decode(frame.payload())?;
        if hello.version != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion {
                got: hello.version,
                supported: PROTOCOL_VERSION,
            });
        }
        if hello.key_id != identity.public().key_id() {
            return Err(Error::UnknownIdentity);
        }
        if hello.token_id != token.token_id() {
            return Err(Error::UnknownToken);
        }
        validate_ecdh(self.config.transport, hello.ecdh_pk)?;
        let client_limits = FlowLimits::new(
            hello.max_frame,
            hello.stream_window,
            hello.connection_window,
            hello.buffer_bytes,
        )?;
        let server_limits = FlowLimits::new(
            self.config.max_frame,
            self.config.stream_window,
            self.config.connection_window,
            self.config.buffer_bytes,
        )?;
        let limits = FlowLimits::negotiate(client_limits, server_limits)?;
        let caps = validate_caps(&hello, &self.config)?;
        let suite = hello
            .suites
            .iter()
            .copied()
            .find(|suite| self.config.suites.contains(suite))
            .ok_or(Error::NoCommonSuite)?;

        let mut server_nonce = [0u8; 32];
        rng.fill(&mut server_nonce)
            .map_err(|_| Error::Crypto("随机数生成失败"))?;

        let (server_ecdh_pk, server_ephemeral) = if self.config.transport.uses_app_aead() {
            let (key, public) = EphemeralKey::generate(rng)?;
            (Some(public), Some(key))
        } else {
            (None, None)
        };

        let mut ack = HelloAck {
            version: PROTOCOL_VERSION,
            caps,
            required_caps: self.config.required_caps,
            key_id: hello.key_id,
            server_nonce,
            ecdh_pk: server_ecdh_pk,
            suite,
            max_frame: limits.max_frame,
            stream_window: limits.stream_window,
            connection_window: limits.connection_window,
            buffer_bytes: limits.buffer_bytes,
            sig_s: [0u8; 64],
        };
        let body = ack.encode_body()?;
        let message = HelloAck::signature_message(frame.payload(), &body);
        ack.sig_s = identity.sign(&message, rng)?;
        let ack_payload = ack.encode()?;

        let k_auth = auth_key(token.as_bytes(), &hello.client_nonce)?;
        let mut th2 = Vec::with_capacity(frame.payload().len() + body.len() + ack.sig_s.len() + 32);
        th2.extend_from_slice(frame.payload());
        th2.extend_from_slice(&body);
        th2.extend_from_slice(&ack.sig_s);
        let expected_mac_c = hmac_sha256(&k_auth, &[LABEL_CLIENT, &th2]);
        th2.extend_from_slice(&expected_mac_c);

        let session_keys = if self.config.transport.uses_app_aead() {
            let ephemeral = server_ephemeral.ok_or(Error::BadEcdhKey(0))?;
            let client_public = hello.ecdh_pk.ok_or(Error::BadEcdhKey(0))?;
            let shared = ephemeral.agree(&client_public)?;
            let transcript = handshake_transcript_hash(&[&th2]);
            Some(derive_session_keys(
                &shared,
                &hello.client_nonce,
                &server_nonce,
                &transcript,
            )?)
        } else {
            None
        };

        let ack_frame = handshake_frame(FrameType::HelloAck, ack_payload.clone())?;
        self.state = ServerState::WaitAuth;
        self.hello_payload = frame.payload().to_vec();
        self.ack_payload = ack_payload;
        self.sig_s = ack.sig_s;
        self.suite = suite;
        self.caps = caps;
        self.limits = limits;
        self.client_nonce = hello.client_nonce;
        self.server_nonce = server_nonce;
        self.k_auth = k_auth;
        self.expected_mac_c = expected_mac_c;
        self.session_keys = session_keys;
        Ok(ack_frame)
    }

    /// 处理 `Auth`，返回 `AuthAck` 帧与协商结果。
    pub fn finish(&mut self, frame: &Frame) -> Result<(Frame, ServerEstablished)> {
        if self.state != ServerState::WaitAuth {
            return Err(Error::InvalidStreamState("当前不等待 Auth"));
        }
        ensure_frame(frame, FrameType::Auth)?;
        let auth = Auth::decode(frame.payload())?;

        let mut th2 = Vec::new();
        th2.extend_from_slice(&self.hello_payload);
        // ack_payload 含签名，但 th2 需要 SH（不含签名）+ sig_s；两者拼接等价。
        th2.extend_from_slice(&self.ack_payload);
        // 此时 th2 = CH || SH || sig_s。
        verify_hmac_sha256(&self.k_auth, &[LABEL_CLIENT, &th2], &auth.mac_c)?;
        th2.extend_from_slice(&auth.mac_c);
        if !crate::crypto::constant_time_eq(&auth.mac_c, &self.expected_mac_c) {
            return Err(Error::BadMac);
        }

        let mut th3 = th2.clone();
        th3.push(Status::Ok.as_u8());
        let mac_s2 = hmac_sha256(&self.k_auth, &[LABEL_ACK, &th3]);
        let ack = AuthAck {
            status: Status::Ok,
            mac_s2,
        };
        let ack_frame = handshake_frame(FrameType::AuthAck, ack.encode().to_vec())?;

        self.state = ServerState::Done;
        Ok((
            ack_frame,
            ServerEstablished {
                suite: self.suite,
                caps: self.caps,
                max_frame: self.limits.max_frame,
                stream_window: self.limits.stream_window,
                connection_window: self.limits.connection_window,
                buffer_bytes: self.limits.buffer_bytes,
                client_nonce: self.client_nonce,
                session_keys: self.session_keys.take(),
            },
        ))
    }
}

/// 解码 `Hello` 帧。
pub fn decode_hello(frame: &Frame) -> Result<Hello> {
    ensure_frame(frame, FrameType::Hello)?;
    if frame.payload().len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(Error::FrameTooLarge {
            len: frame.payload().len() as u32,
            max: MAX_HANDSHAKE_PAYLOAD as u32,
        });
    }
    Hello::decode(frame.payload())
}

/// 解码 `HandshakeError` 帧。
pub fn decode_handshake_error(frame: &Frame) -> Result<HandshakeError> {
    ensure_frame(frame, FrameType::HandshakeError)?;
    HandshakeError::decode(frame.payload())
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;

    use super::*;
    use crate::crypto::AeadAlgorithm;

    fn setup() -> (IdentityKey, TokenSecret, SystemRandom) {
        let rng = SystemRandom::new();
        let (identity, _) = IdentityKey::generate(&rng).expect("身份");
        let token = TokenSecret::new(vec![0x42; 32]).expect("token");
        (identity, token, rng)
    }

    fn client_config(public_key: PublicKey, token: &TokenSecret) -> ClientConfig {
        ClientConfig {
            public_key,
            token: token.clone(),
            transport: Transport::Tcp,
            caps: Caps::from_bits(crate::wire::caps::ZSTD),
            required_caps: Caps::NONE,
            suites: vec![AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305],
            max_frame: 16 * 1024,
            stream_window: crate::flow::STREAM_WINDOW,
            connection_window: crate::flow::CONNECTION_WINDOW,
            buffer_bytes: crate::flow::DEFAULT_BUFFER_BYTES,
        }
    }

    fn server_config() -> ServerConfig {
        ServerConfig {
            transport: Transport::Tcp,
            caps: Caps::from_bits(crate::wire::caps::ZSTD),
            required_caps: Caps::NONE,
            suites: vec![AeadAlgorithm::Aes256Gcm],
            max_frame: 16 * 1024,
            stream_window: crate::flow::STREAM_WINDOW,
            connection_window: crate::flow::CONNECTION_WINDOW,
            buffer_bytes: crate::flow::DEFAULT_BUFFER_BYTES,
        }
    }

    #[test]
    fn full_handshake_derives_same_keys() {
        let (identity, token, rng) = setup();
        let mut client =
            ClientHandshake::new(client_config(*identity.public(), &token)).expect("客户端握手");
        let hello = client.start(&rng).expect("Hello");

        let mut server = ServerHandshake::new(server_config()).expect("服务端握手");
        let ack = server
            .accept(&hello, &identity, &token, &rng)
            .expect("HelloAck");
        let auth = client.on_hello_ack(&ack).expect("Auth");
        let (auth_ack, server_done) = server.finish(&auth).expect("AuthAck");
        let client_done = client.on_auth_ack(&auth_ack).expect("客户端完成");

        assert_eq!(client_done.suite, server_done.suite);
        assert_eq!(client_done.caps, server_done.caps);
        assert_eq!(client_done.max_frame, server_done.max_frame);
        let client_keys = client_done.session_keys.expect("客户端密钥");
        let server_keys = server_done.session_keys.expect("服务端密钥");
        assert_eq!(client_keys.c2s(), server_keys.c2s());
        assert_eq!(client_keys.s2c(), server_keys.s2c());
    }

    #[test]
    fn capacity_limits_are_negotiated_to_min() {
        let (identity, token, rng) = setup();
        let mut client =
            ClientHandshake::new(client_config(*identity.public(), &token)).expect("客户端");
        let hello = client.start(&rng).expect("Hello");

        let mut sc = server_config();
        sc.stream_window = 128 * 1024;
        sc.connection_window = 4 * 1024 * 1024;
        sc.buffer_bytes = 16 * 1024 * 1024;
        let mut server = ServerHandshake::new(sc).expect("服务端");
        let ack = server
            .accept(&hello, &identity, &token, &rng)
            .expect("HelloAck");
        let auth = client.on_hello_ack(&ack).expect("Auth");
        let (auth_ack, server_done) = server.finish(&auth).expect("AuthAck");
        let client_done = client.on_auth_ack(&auth_ack).expect("完成");

        assert_eq!(client_done.stream_window, 128 * 1024);
        assert_eq!(client_done.connection_window, 4 * 1024 * 1024);
        assert_eq!(client_done.buffer_bytes, 16 * 1024 * 1024);
        assert_eq!(server_done.stream_window, client_done.stream_window);
        assert_eq!(server_done.connection_window, client_done.connection_window);
        assert_eq!(server_done.buffer_bytes, client_done.buffer_bytes);
    }

    #[test]
    fn bad_mac_is_rejected() {
        let (identity, token, rng) = setup();
        let mut client =
            ClientHandshake::new(client_config(*identity.public(), &token)).expect("客户端握手");
        let hello = client.start(&rng).expect("Hello");
        let mut server = ServerHandshake::new(server_config()).expect("服务端握手");
        let ack = server
            .accept(&hello, &identity, &token, &rng)
            .expect("HelloAck");
        let mut auth = client.on_hello_ack(&ack).expect("Auth");
        let mut payload = auth.payload().to_vec();
        payload[0] ^= 1;
        auth = handshake_frame(FrameType::Auth, payload).expect("篡改 Auth");
        assert!(matches!(server.finish(&auth), Err(Error::BadMac)));
    }

    #[test]
    fn wrong_identity_is_rejected() {
        let (identity, token, rng) = setup();
        let (other, _) = IdentityKey::generate(&rng).expect("另一个身份");
        let mut client =
            ClientHandshake::new(client_config(*other.public(), &token)).expect("客户端握手");
        let hello = client.start(&rng).expect("Hello");
        let mut server = ServerHandshake::new(server_config()).expect("服务端握手");
        // 客户端选择了 other 的 key_id，但服务端用 identity 处理，必须拒绝。
        assert_eq!(
            server.accept(&hello, &identity, &token, &rng).unwrap_err(),
            Error::UnknownIdentity
        );
    }

    #[test]
    fn handshake_error_maps_auth_failures() {
        assert_eq!(
            HandshakeError::from_error(&Error::BadMac).status,
            Status::BadMac
        );
        assert_eq!(
            HandshakeError::from_error(&Error::UnknownToken).status,
            Status::Unauthorized
        );
        assert_eq!(
            HandshakeError::from_error(&Error::NoCommonSuite).status,
            Status::NoSuite
        );
    }

    #[test]
    fn handshake_error_roundtrip() {
        let error = HandshakeError::new(Status::BadVersion, "版本不匹配");
        let frame = error.to_frame().expect("帧");
        let decoded = decode_handshake_error(&frame).expect("解码");
        assert_eq!(decoded, error);
        assert!(
            frame
                .header()
                .validate_semantics(Transport::Tcp, Phase::Handshake)
                .is_ok()
        );
    }

    #[test]
    fn hello_wire_roundtrip() {
        let hello = Hello {
            version: 1,
            caps: Caps::from_bits(0b1011),
            required_caps: Caps::from_bits(0b0010),
            key_id: [1u8; 16],
            token_id: [2u8; 16],
            client_nonce: [3u8; 32],
            ecdh_pk: Some([4u8; 32]),
            suites: vec![AeadAlgorithm::Aes256Gcm],
            max_frame: 16 * 1024,
            stream_window: 256 * 1024,
            connection_window: 8 * 1024 * 1024,
            buffer_bytes: 32 * 1024 * 1024,
        };
        let encoded = hello.encode().expect("编码");
        assert_eq!(Hello::decode(&encoded).expect("解码"), hello);
    }

    #[test]
    fn quic_handshake_has_no_ecdh_and_no_keys() {
        let (identity, token, rng) = setup();
        let mut cc = client_config(*identity.public(), &token);
        cc.transport = Transport::Quic;
        let mut sc = server_config();
        sc.transport = Transport::Quic;

        let mut client = ClientHandshake::new(cc).expect("客户端");
        let hello = client.start(&rng).expect("Hello");
        let mut server = ServerHandshake::new(sc).expect("服务端");
        let ack = server.accept(&hello, &identity, &token, &rng).expect("Ack");
        let auth = client.on_hello_ack(&ack).expect("Auth");
        let (auth_ack, server_done) = server.finish(&auth).expect("完成");
        let client_done = client.on_auth_ack(&auth_ack).expect("完成");
        assert!(client_done.session_keys.is_none());
        assert!(server_done.session_keys.is_none());
    }

    #[test]
    fn duplicate_auth_ack_fails() {
        let (identity, token, rng) = setup();
        let mut client =
            ClientHandshake::new(client_config(*identity.public(), &token)).expect("客户端");
        let hello = client.start(&rng).expect("Hello");
        let mut server = ServerHandshake::new(server_config()).expect("服务端");
        let ack = server.accept(&hello, &identity, &token, &rng).expect("Ack");
        let auth = client.on_hello_ack(&ack).expect("Auth");
        let (auth_ack, _) = server.finish(&auth).expect("AuthAck");
        client.on_auth_ack(&auth_ack).expect("首次");
        assert!(client.on_auth_ack(&auth_ack).is_err());
    }
}
