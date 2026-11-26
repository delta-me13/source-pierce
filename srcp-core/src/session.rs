//! 会话/流级帧 payload 编解码：Register、Attach、Open、Ping、GoAway 等。

use bytes::Bytes;

use crate::frame::{Frame, FrameHeader, FrameType, Phase, Transport};
use crate::wire::{Addr, GoAwayCode, Proto, Reader, Status, Writer};
use crate::{Error, Result};

/// 每客户端隧道总数上限。
pub const MAX_TUNNELS: usize = 128;
/// `user` / `name` 最大字节数。
pub const MAX_NAME_LEN: usize = 32;
/// `GoAway.reason` 最大字节数。
pub const MAX_REASON_LEN: usize = 256;

/// 校验 `user` / `name` 字符集与长度。
pub fn validate_identifier(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(Error::Malformed("user/name 长度必须是 1..=32 字节"));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(Error::Malformed("user/name 必须以小写字母或数字开头"));
    }
    if !bytes[1..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    }) {
        return Err(Error::Malformed("user/name 只允许小写字母、数字、_、-"));
    }
    Ok(())
}

fn frame(frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> Result<Frame> {
    let header = FrameHeader::new(
        frame_type,
        0,
        stream_id,
        u32::try_from(payload.len()).map_err(|_| Error::Malformed("payload 过长"))?,
    )?;
    Frame::new(header, Bytes::from(payload))
}

/// `Register` 中的一条隧道。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterEntry {
    /// 命名空间。
    pub user: String,
    /// 隧道名。
    pub name: String,
    /// 协议。
    pub proto: Proto,
    /// 请求端口；0 表示由服务端分配。
    pub remote_port: u16,
}

/// `Register` 帧。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Register {
    /// 本批条目；每客户端总数由服务端累计校验。
    pub entries: Vec<RegisterEntry>,
}

impl Register {
    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.len() > MAX_TUNNELS {
            return Err(Error::LimitExceeded("单批 Register 超过 128 条"));
        }
        let mut out = Writer::new();
        out.put_u16(self.entries.len() as u16);
        for entry in &self.entries {
            validate_identifier(&entry.user)?;
            validate_identifier(&entry.name)?;
            out.put_string(&entry.user, MAX_NAME_LEN)?;
            out.put_string(&entry.name, MAX_NAME_LEN)?;
            out.put_u8(entry.proto.as_u8());
            out.put_u16(entry.remote_port);
        }
        Ok(out.into_vec())
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut input = Reader::new(payload);
        let count = usize::from(input.u16()?);
        if count > MAX_TUNNELS {
            return Err(Error::LimitExceeded("单批 Register 超过 128 条"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let user = input.string(MAX_NAME_LEN)?;
            let name = input.string(MAX_NAME_LEN)?;
            validate_identifier(&user)?;
            validate_identifier(&name)?;
            let proto = Proto::from_u8(input.u8()?).ok_or(Error::UnknownProto(payload[0]))?;
            let remote_port = input.u16()?;
            entries.push(RegisterEntry {
                user,
                name,
                proto,
                remote_port,
            });
        }
        input.finish()?;
        Ok(Self { entries })
    }

    /// 包装成帧。
    pub fn to_frame(&self) -> Result<Frame> {
        frame(FrameType::Register, 0, self.encode()?)
    }
}

/// `RegisterAck` 中的一条结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAckEntry {
    /// 命名空间。
    pub user: String,
    /// 隧道名。
    pub name: String,
    /// 服务端分配的端口。
    pub remote_port: u16,
    /// 单条状态。
    pub status: Status,
}

/// `RegisterAck` 帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAck {
    /// 本批全局状态。
    pub status: Status,
    /// 本批条目结果；全局失败时必须为空。
    pub entries: Vec<RegisterAckEntry>,
    /// 会话 ID；首个成功批次之后稳定。
    pub session_id: u64,
    /// 数据连接认领凭证。
    pub attach_token: [u8; 16],
    /// 服务端允许的数据连接数。
    pub max_data_connections: u16,
}

impl RegisterAck {
    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.len() > MAX_TUNNELS {
            return Err(Error::LimitExceeded("RegisterAck 超过 128 条"));
        }
        if !self.status.is_ok() && !self.entries.is_empty() {
            return Err(Error::Malformed("全局失败的 RegisterAck 必须 count=0"));
        }
        let mut out = Writer::new();
        out.put_u8(self.status.as_u8());
        out.put_u16(self.entries.len() as u16);
        for entry in &self.entries {
            out.put_string(&entry.user, MAX_NAME_LEN)?;
            out.put_string(&entry.name, MAX_NAME_LEN)?;
            out.put_u16(entry.remote_port);
            out.put_u8(entry.status.as_u8());
        }
        out.put_u64(self.session_id);
        out.put_slice(&self.attach_token);
        out.put_u16(self.max_data_connections);
        Ok(out.into_vec())
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut input = Reader::new(payload);
        let status = Status::from_u8(input.u8()?).ok_or(Error::UnknownStatus(payload[0]))?;
        let count = usize::from(input.u16()?);
        if count > MAX_TUNNELS {
            return Err(Error::LimitExceeded("RegisterAck 超过 128 条"));
        }
        if !status.is_ok() && count != 0 {
            return Err(Error::Malformed("全局失败的 RegisterAck 必须 count=0"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let user = input.string(MAX_NAME_LEN)?;
            let name = input.string(MAX_NAME_LEN)?;
            let remote_port = input.u16()?;
            let status = Status::from_u8(input.u8()?).ok_or(Error::UnknownStatus(payload[0]))?;
            entries.push(RegisterAckEntry {
                user,
                name,
                remote_port,
                status,
            });
        }
        let session_id = input.u64()?;
        let attach_token = input.array()?;
        let max_data_connections = input.u16()?;
        input.finish()?;
        Ok(Self {
            status,
            entries,
            session_id,
            attach_token,
            max_data_connections,
        })
    }

    /// 包装成帧。
    pub fn to_frame(&self) -> Result<Frame> {
        frame(FrameType::RegisterAck, 0, self.encode()?)
    }
}

/// `Attach` 帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attach {
    /// 会话 ID。
    pub session_id: u64,
    /// 会话级凭证。
    pub attach_token: [u8; 16],
}

impl Attach {
    /// 编码 payload。
    pub fn encode(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..8].copy_from_slice(&self.session_id.to_be_bytes());
        out[8..].copy_from_slice(&self.attach_token);
        out
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 24 {
            return Err(Error::Malformed("Attach payload 必须是 24 字节"));
        }
        let session_id = u64::from_be_bytes(payload[..8].try_into().expect("8 字节"));
        let mut attach_token = [0u8; 16];
        attach_token.copy_from_slice(&payload[8..]);
        Ok(Self {
            session_id,
            attach_token,
        })
    }

    /// 包装成帧。
    pub fn to_frame(self) -> Result<Frame> {
        frame(FrameType::Attach, 0, self.encode().to_vec())
    }
}

/// `Open` 帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// 命名空间。
    pub user: String,
    /// 隧道名。
    pub tunnel: String,
    /// 协议。
    pub proto: Proto,
    /// 访客源地址。
    pub src_addr: Addr,
    /// 公网入口地址。
    pub dst_addr: Addr,
}

impl Open {
    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_identifier(&self.user)?;
        validate_identifier(&self.tunnel)?;
        let mut out = Writer::new();
        out.put_string(&self.user, MAX_NAME_LEN)?;
        out.put_string(&self.tunnel, MAX_NAME_LEN)?;
        out.put_u8(self.proto.as_u8());
        self.src_addr.encode(&mut out);
        self.dst_addr.encode(&mut out);
        Ok(out.into_vec())
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut input = Reader::new(payload);
        let user = input.string(MAX_NAME_LEN)?;
        let tunnel = input.string(MAX_NAME_LEN)?;
        validate_identifier(&user)?;
        validate_identifier(&tunnel)?;
        let proto = Proto::from_u8(input.u8()?).ok_or(Error::UnknownProto(payload[0]))?;
        let src_addr = Addr::decode(&mut input)?;
        let dst_addr = Addr::decode(&mut input)?;
        input.finish()?;
        Ok(Self {
            user,
            tunnel,
            proto,
            src_addr,
            dst_addr,
        })
    }

    /// 包装成帧。
    pub fn to_frame(&self, stream_id: u32) -> Result<Frame> {
        frame(FrameType::Open, stream_id, self.encode()?)
    }
}

/// `OpenAck` 帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenAck {
    /// 打开结果。
    pub status: Status,
}

impl OpenAck {
    /// 编码 payload。
    pub const fn encode(self) -> [u8; 1] {
        [self.status.as_u8()]
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 1 {
            return Err(Error::Malformed("OpenAck payload 必须是 1 字节"));
        }
        let status = Status::from_u8(payload[0]).ok_or(Error::UnknownStatus(payload[0]))?;
        Ok(Self { status })
    }

    /// 包装成帧。
    pub fn to_frame(self, stream_id: u32) -> Result<Frame> {
        frame(FrameType::OpenAck, stream_id, self.encode().to_vec())
    }
}

/// `Ping` / `Pong` 帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ping {
    /// 发送方生成、应答方原样返回。
    pub token: u64,
}

impl Ping {
    /// 编码 payload。
    pub const fn encode(self) -> [u8; 8] {
        self.token.to_be_bytes()
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 8 {
            return Err(Error::Malformed("Ping/Pong payload 必须是 8 字节"));
        }
        Ok(Self {
            token: u64::from_be_bytes(payload.try_into().expect("8 字节")),
        })
    }

    /// 包装成帧。
    pub fn to_frame(self, frame_type: FrameType) -> Result<Frame> {
        if frame_type != FrameType::Ping && frame_type != FrameType::Pong {
            return Err(Error::Malformed("Ping 帧类型必须是 Ping 或 Pong"));
        }
        frame(frame_type, 0, self.encode().to_vec())
    }
}

/// `GoAway` 帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoAway {
    /// 关闭原因枚举。
    pub code: GoAwayCode,
    /// 诊断文本。
    pub reason: String,
}

impl GoAway {
    /// 编码 payload。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Writer::new();
        out.put_u8(self.code.as_u8());
        out.put_string(&self.reason, MAX_REASON_LEN)?;
        Ok(out.into_vec())
    }

    /// 解码 payload。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut input = Reader::new(payload);
        let code = GoAwayCode::from_u8(input.u8()?).ok_or(Error::UnknownGoAwayCode(payload[0]))?;
        let reason = input.string(MAX_REASON_LEN)?;
        input.finish()?;
        Ok(Self { code, reason })
    }

    /// 包装成帧。
    pub fn to_frame(&self) -> Result<Frame> {
        frame(FrameType::GoAway, 0, self.encode()?)
    }
}

/// 构造一个流级 `Data` 帧（未加密前的明文 payload）。
pub fn data_frame(stream_id: u32, data: &[u8]) -> Result<Frame> {
    frame(FrameType::Data, stream_id, data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_rules() {
        for value in ["a", "a1", "office-a", "a_b"] {
            validate_identifier(value).expect("合法");
        }
        for value in ["", "A", "-a", "a.b", "a b", &"a".repeat(33)] {
            assert!(validate_identifier(value).is_err(), "{value}");
        }
    }

    #[test]
    fn register_roundtrip_and_frame() {
        let register = Register {
            entries: vec![RegisterEntry {
                user: "alice".to_owned(),
                name: "mysql".to_owned(),
                proto: Proto::Tcp,
                remote_port: 3306,
            }],
        };
        let frame = register.to_frame().expect("帧");
        assert_eq!(frame.frame_type(), FrameType::Register);
        assert_eq!(Register::decode(frame.payload()).expect("解码"), register);
    }

    #[test]
    fn register_ack_roundtrip() {
        let ack = RegisterAck {
            status: Status::Ok,
            entries: vec![RegisterAckEntry {
                user: "alice".to_owned(),
                name: "mysql".to_owned(),
                remote_port: 23306,
                status: Status::Ok,
            }],
            session_id: 7,
            attach_token: [9u8; 16],
            max_data_connections: 1,
        };
        let bytes = ack.encode().expect("编码");
        assert_eq!(RegisterAck::decode(&bytes).expect("解码"), ack);

        let failed = RegisterAck {
            status: Status::TooManyTunnels,
            entries: Vec::new(),
            session_id: 0,
            attach_token: [0u8; 16],
            max_data_connections: 0,
        };
        let bytes = failed.encode().expect("编码");
        assert_eq!(RegisterAck::decode(&bytes).expect("解码"), failed);
    }

    #[test]
    fn attach_roundtrip() {
        let attach = Attach {
            session_id: 42,
            attach_token: [3u8; 16],
        };
        assert_eq!(Attach::decode(&attach.encode()).expect("解码"), attach);
    }

    #[test]
    fn open_and_open_ack_roundtrip() {
        let open = Open {
            user: "alice".to_owned(),
            tunnel: "web".to_owned(),
            proto: Proto::Tcp,
            src_addr: Addr::V4 {
                ip: [127, 0, 0, 1],
                port: 5555,
            },
            dst_addr: Addr::V4 {
                ip: [0, 0, 0, 0],
                port: 8080,
            },
        };
        let frame = open.to_frame(3).expect("Open 帧");
        assert_eq!(Open::decode(frame.payload()).expect("解码"), open);

        let ack = OpenAck { status: Status::Ok };
        let frame = ack.to_frame(3).expect("OpenAck 帧");
        assert_eq!(OpenAck::decode(frame.payload()).expect("解码"), ack);
    }

    #[test]
    fn ping_and_goaway_roundtrip() {
        let ping = Ping { token: 0x0102_0304 };
        let frame = ping.to_frame(FrameType::Ping).expect("Ping");
        assert_eq!(Ping::decode(frame.payload()).expect("解码"), ping);

        let goaway = GoAway {
            code: GoAwayCode::ScaleDown,
            reason: "bye".to_owned(),
        };
        let frame = goaway.to_frame().expect("GoAway");
        assert_eq!(GoAway::decode(frame.payload()).expect("解码"), goaway);
    }

    #[test]
    fn data_frame_is_stream_scoped() {
        let frame = data_frame(1, b"hello").expect("Data");
        assert_eq!(frame.frame_type(), FrameType::Data);
        assert_eq!(frame.stream_id(), 1);
        assert_eq!(frame.payload(), b"hello");
        assert!(data_frame(0, b"x").is_err());
    }
}

/// 已建立 TCP/KCP 会话的应用层帧编解码器。
///
/// 持有双向状态，适合握手刚完成、尚未拆分的场景；拆成读写两半后使用
/// [`SessionSeal`] / [`SessionOpen`]。
pub struct SessionCipher {
    seal: SessionSeal,
    open: SessionOpen,
}

impl std::fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCipher")
            .field("suite", &self.seal.suite)
            .field("max_frame", &self.seal.max_frame)
            .field("zstd", &self.seal.zstd)
            .finish_non_exhaustive()
    }
}

impl SessionCipher {
    /// 由方向密钥初始化；`is_client` 决定发送/接收方向。
    pub fn new(
        keys: crate::crypto::SessionKeys,
        is_client: bool,
        suite: crate::crypto::AeadAlgorithm,
        max_frame: u32,
        zstd: bool,
    ) -> Result<Self> {
        if !(crate::crypto::MIN_MAX_FRAME..=crate::crypto::MAX_MAX_FRAME).contains(&max_frame) {
            return Err(Error::Malformed("max_frame 必须在 1 KiB–64 KiB"));
        }
        let (send_key, recv_key) = if is_client {
            (*keys.c2s(), *keys.s2c())
        } else {
            (*keys.s2c(), *keys.c2s())
        };
        Ok(Self {
            seal: SessionSeal {
                send: crate::crypto::DirectionalCipher::new(send_key, suite)?,
                max_frame,
                zstd,
                suite,
            },
            open: SessionOpen {
                recv: crate::crypto::DirectionalCipher::new(recv_key, suite)?,
                max_frame,
                zstd,
            },
        })
    }

    /// 协商后的明文帧上限。
    pub const fn max_frame(&self) -> u32 {
        self.seal.max_frame
    }

    /// 协商套件。
    pub const fn suite(&self) -> crate::crypto::AeadAlgorithm {
        self.seal.suite
    }

    /// 是否启用 zstd。
    pub const fn zstd(&self) -> bool {
        self.seal.zstd
    }

    /// 拆成发送半与接收半。
    pub fn split(self) -> (SessionSeal, SessionOpen) {
        (self.seal, self.open)
    }

    /// 加密一个业务帧，必要时先压缩。
    pub fn seal(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        plaintext: &[u8],
    ) -> Result<Frame> {
        self.seal.seal(frame_type, flags, stream_id, plaintext)
    }

    /// 解密并解压一个业务帧。
    pub fn open(&mut self, frame: &Frame) -> Result<Bytes> {
        self.open.open(frame)
    }
}

/// 发送半：压缩 + AEAD。
pub struct SessionSeal {
    send: crate::crypto::DirectionalCipher,
    max_frame: u32,
    zstd: bool,
    suite: crate::crypto::AeadAlgorithm,
}

impl SessionSeal {
    /// 加密一个业务帧，必要时先压缩。
    pub fn seal(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        plaintext: &[u8],
    ) -> Result<Frame> {
        if plaintext.len() > self.max_frame as usize {
            return Err(Error::FrameTooLarge {
                len: plaintext.len() as u32,
                max: self.max_frame,
            });
        }

        let mut flags = flags;
        let compressed = if self.zstd && plaintext.len() >= 128 {
            let candidate = crate::compression::compress(plaintext)?;
            if candidate.len() < plaintext.len() {
                flags |= crate::frame::flags::COMPRESSED;
                Some(candidate)
            } else {
                None
            }
        } else {
            None
        };
        let payload = compressed.as_deref().unwrap_or(plaintext);
        self.send.seal(frame_type, flags, stream_id, payload)
    }

    /// 明文上限。
    pub const fn max_frame(&self) -> u32 {
        self.max_frame
    }
}

/// 接收半：AEAD + 解压。
pub struct SessionOpen {
    recv: crate::crypto::DirectionalCipher,
    max_frame: u32,
    zstd: bool,
}

impl SessionOpen {
    /// 解密并解压一个业务帧。
    pub fn open(&mut self, frame: &Frame) -> Result<Bytes> {
        frame.header().validate_semantics(
            crate::frame::Transport::Tcp,
            crate::frame::Phase::Established,
        )?;
        if frame.header().payload_len()
            > self
                .max_frame
                .saturating_add(crate::crypto::AEAD_OVERHEAD as u32)
        {
            return Err(Error::FrameTooLarge {
                len: frame.header().payload_len(),
                max: self.max_frame,
            });
        }

        if frame.header().is_compressed() && !self.zstd {
            return Err(Error::InvalidFrameFlags {
                frame_type: frame.header().frame_type(),
                flags: frame.header().flags(),
                reason: "未协商 zstd 却置压缩位",
            });
        }

        let plaintext = self.recv.open(frame, self.max_frame)?;
        if frame.header().is_compressed() {
            let output = crate::compression::decompress(&plaintext, self.max_frame)?;
            Ok(Bytes::from(output))
        } else {
            if plaintext.len() > self.max_frame as usize {
                return Err(Error::FrameTooLarge {
                    len: plaintext.len() as u32,
                    max: self.max_frame,
                });
            }
            Ok(plaintext)
        }
    }

    /// 明文上限。
    pub const fn max_frame(&self) -> u32 {
        self.max_frame
    }

    /// 解密并把帧头转换为明文帧（去掉 AEAD 位、payload_len 改为明文长度）。
    pub fn open_frame(&mut self, frame: &Frame) -> Result<Frame> {
        let plaintext = self.open(frame)?;
        let header = frame.header();
        let header = crate::frame::FrameHeader::new(
            header.frame_type(),
            header.flags() & !crate::frame::flags::AEAD,
            header.stream_id(),
            u32::try_from(plaintext.len()).map_err(|_| Error::Malformed("payload 过长"))?,
        )?;
        Frame::new(header, plaintext)
    }
}

/// 会话帧编解码器：TCP/KCP 走应用层 AEAD，QUIC 走明文（由 TLS 保护）。
///
/// 两者对外暴露同一组 `seal` / `open_frame` / `wire_max_payload`，运行时不需要
/// 为传输分叉；QUIC 只是把 AEAD 与压缩分开处理。
pub enum SessionCodec {
    /// 应用层 AEAD + 可选 zstd。
    Sealed(Box<SessionCipher>),
    /// 明文 + 可选 zstd；QUIC 使用。
    Plain { max_frame: u32, zstd: bool },
}

impl SessionCodec {
    /// 应用层 AEAD 编解码器。
    pub fn sealed(
        keys: crate::crypto::SessionKeys,
        is_client: bool,
        suite: crate::crypto::AeadAlgorithm,
        max_frame: u32,
        zstd: bool,
    ) -> Result<Self> {
        Ok(Self::Sealed(Box::new(SessionCipher::new(
            keys, is_client, suite, max_frame, zstd,
        )?)))
    }

    /// 明文编解码器；`max_frame` 仍需限制在协商范围内。
    pub fn plain(max_frame: u32, zstd: bool) -> Result<Self> {
        if !(crate::crypto::MIN_MAX_FRAME..=crate::crypto::MAX_MAX_FRAME).contains(&max_frame) {
            return Err(Error::Malformed("max_frame 必须在 1 KiB–64 KiB"));
        }
        Ok(Self::Plain { max_frame, zstd })
    }

    /// 明文帧上限。
    pub const fn max_frame(&self) -> u32 {
        match self {
            Self::Sealed(cipher) => cipher.max_frame(),
            Self::Plain { max_frame, .. } => *max_frame,
        }
    }

    /// 拆成发送半与接收半。
    pub fn split(self) -> (SessionWrite, SessionRead) {
        match self {
            Self::Sealed(cipher) => {
                let (seal, open) = cipher.split();
                (
                    SessionWrite::Sealed(Box::new(seal)),
                    SessionRead::Sealed(Box::new(open)),
                )
            }
            Self::Plain { max_frame, zstd } => (
                SessionWrite::Plain { max_frame, zstd },
                SessionRead::Plain { max_frame, zstd },
            ),
        }
    }
}

/// 发送半。
pub enum SessionWrite {
    /// AEAD + 可选压缩。
    Sealed(Box<SessionSeal>),
    /// 明文 + 可选压缩。
    Plain { max_frame: u32, zstd: bool },
}

impl SessionWrite {
    /// 编码一个业务帧。
    pub fn seal(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        plaintext: &[u8],
    ) -> Result<Frame> {
        match self {
            Self::Sealed(seal) => seal.seal(frame_type, flags, stream_id, plaintext),
            Self::Plain { max_frame, zstd } => {
                if plaintext.len() > *max_frame as usize {
                    return Err(Error::FrameTooLarge {
                        len: plaintext.len() as u32,
                        max: *max_frame,
                    });
                }
                let mut flags = flags & !crate::frame::flags::AEAD;
                let compressed = if *zstd && plaintext.len() >= 128 {
                    let candidate = crate::compression::compress(plaintext)?;
                    if candidate.len() < plaintext.len() {
                        flags |= crate::frame::flags::COMPRESSED;
                        Some(candidate)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let payload = compressed.as_deref().unwrap_or(plaintext);
                let header = FrameHeader::new(
                    frame_type,
                    flags,
                    stream_id,
                    u32::try_from(payload.len()).map_err(|_| Error::Malformed("payload 过长"))?,
                )?;
                header.validate_semantics(Transport::Quic, Phase::Established)?;
                Frame::new(header, Bytes::copy_from_slice(payload))
            }
        }
    }

    /// 明文帧上限。
    pub const fn max_frame(&self) -> u32 {
        match self {
            Self::Sealed(seal) => seal.max_frame(),
            Self::Plain { max_frame, .. } => *max_frame,
        }
    }
}

/// 接收半。
pub enum SessionRead {
    /// AEAD + 解压。
    Sealed(Box<SessionOpen>),
    /// 明文 + 解压。
    Plain { max_frame: u32, zstd: bool },
}

impl SessionRead {
    /// 明文帧上限。
    pub const fn max_frame(&self) -> u32 {
        match self {
            Self::Sealed(open) => open.max_frame(),
            Self::Plain { max_frame, .. } => *max_frame,
        }
    }

    /// 在线路上允许出现的 payload 上限（AEAD 帧含 nonce 与 tag）。
    pub const fn wire_max_payload(&self) -> u32 {
        match self {
            Self::Sealed(open) => open
                .max_frame()
                .saturating_add(crate::crypto::AEAD_OVERHEAD as u32),
            Self::Plain { max_frame, .. } => *max_frame,
        }
    }

    /// 解码一个业务帧；QUIC 明文帧校验 `Transport::Quic` 语义。
    pub fn open_frame(&mut self, frame: &Frame) -> Result<Frame> {
        match self {
            Self::Sealed(open) => open.open_frame(frame),
            Self::Plain { max_frame, zstd } => {
                let header = frame.header();
                header.validate_semantics(Transport::Quic, Phase::Established)?;
                if header.payload_len() > *max_frame {
                    return Err(Error::FrameTooLarge {
                        len: header.payload_len(),
                        max: *max_frame,
                    });
                }
                if header.is_compressed() && !*zstd {
                    return Err(Error::InvalidFrameFlags {
                        frame_type: header.frame_type(),
                        flags: header.flags(),
                        reason: "未协商 zstd 却置压缩位",
                    });
                }
                let plaintext = if header.is_compressed() {
                    Bytes::from(crate::compression::decompress(frame.payload(), *max_frame)?)
                } else {
                    if frame.payload().len() > *max_frame as usize {
                        return Err(Error::FrameTooLarge {
                            len: frame.payload().len() as u32,
                            max: *max_frame,
                        });
                    }
                    Bytes::copy_from_slice(frame.payload())
                };
                let header = FrameHeader::new(
                    header.frame_type(),
                    header.flags(),
                    header.stream_id(),
                    u32::try_from(plaintext.len()).map_err(|_| Error::Malformed("payload 过长"))?,
                )?;
                Frame::new(header, plaintext)
            }
        }
    }
}

#[cfg(test)]
mod cipher_tests {
    use super::*;
    use crate::crypto::{AeadAlgorithm, SessionKeys};

    fn keys() -> SessionKeys {
        crate::crypto::derive_session_keys(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32])
            .expect("派生")
    }

    #[test]
    fn session_cipher_roundtrip_and_compression() {
        let mut client =
            SessionCipher::new(keys(), true, AeadAlgorithm::Aes256Gcm, 16 * 1024, true)
                .expect("客户端");
        let mut server =
            SessionCipher::new(keys(), false, AeadAlgorithm::Aes256Gcm, 16 * 1024, true)
                .expect("服务端");

        let data = vec![b'a'; 2048];
        let frame = client.seal(FrameType::Data, 0, 1, &data).expect("加密");
        assert!(frame.header().is_aead());
        assert!(frame.header().is_compressed());
        let opened = server.open(&frame).expect("解密");
        assert_eq!(&opened[..], data);
    }

    #[test]
    fn split_halves_work() {
        let client = SessionCipher::new(keys(), true, AeadAlgorithm::Aes256Gcm, 4096, false)
            .expect("客户端");
        let server = SessionCipher::new(keys(), false, AeadAlgorithm::Aes256Gcm, 4096, false)
            .expect("服务端");
        let (mut seal, _) = client.split();
        let (_, mut open) = server.split();
        let frame = seal.seal(FrameType::Data, 0, 1, b"hello").expect("加密");
        assert_eq!(&open.open(&frame).expect("解密")[..], b"hello");
    }

    #[test]
    fn unnegotiated_compression_is_rejected() {
        let mut sender =
            SessionCipher::new(keys(), true, AeadAlgorithm::Aes256Gcm, 4096, true).expect("发送方");
        let mut receiver = SessionCipher::new(keys(), false, AeadAlgorithm::Aes256Gcm, 4096, false)
            .expect("接收方");
        let frame = sender
            .seal(FrameType::Data, 0, 1, &[b'a'; 512])
            .expect("压缩帧");
        assert!(frame.header().is_compressed());
        assert!(receiver.open(&frame).is_err());
    }

    #[test]
    fn session_cipher_rejects_oversize() {
        let mut client = SessionCipher::new(keys(), true, AeadAlgorithm::Aes256Gcm, 1024, false)
            .expect("客户端");
        assert!(client.seal(FrameType::Data, 0, 1, &[0u8; 1025]).is_err());
    }

    #[test]
    fn plain_codec_roundtrip_and_compresses() {
        let (mut write, mut read) = SessionCodec::plain(4096, true).expect("明文").split();
        let data = vec![b'a'; 2048];
        let frame = write.seal(FrameType::Data, 0, 7, &data).expect("编码明文");
        assert!(!frame.header().is_aead());
        assert!(frame.header().is_compressed());
        assert_eq!(frame.stream_id(), 7);
        let opened = read.open_frame(&frame).expect("解码明文");
        assert!(!opened.header().is_aead());
        assert_eq!(opened.payload(), data.as_slice());
    }

    #[test]
    fn plain_codec_rejects_aead_flag() {
        let (_, mut read) = SessionCodec::plain(4096, false).expect("明文").split();
        let header =
            FrameHeader::new(FrameType::Data, crate::frame::flags::AEAD, 1, 3).expect("帧头");
        let frame = Frame::new(header, Bytes::from_static(b"abc")).expect("帧");
        assert!(read.open_frame(&frame).is_err());
    }

    #[test]
    fn plain_codec_rejects_unnegotiated_compression() {
        let (mut write, _) = SessionCodec::plain(4096, true).expect("写").split();
        let (_, mut read) = SessionCodec::plain(4096, false).expect("读").split();
        let frame = write
            .seal(FrameType::Data, 0, 1, &[b'a'; 512])
            .expect("压缩帧");
        assert!(read.open_frame(&frame).is_err());
    }

    #[test]
    fn codec_reports_wire_limit_per_transport() {
        let sealed = SessionCodec::sealed(keys(), true, AeadAlgorithm::Aes256Gcm, 4096, false)
            .expect("密封");
        let (_, read) = sealed.split();
        assert_eq!(
            read.wire_max_payload(),
            4096 + crate::crypto::AEAD_OVERHEAD as u32
        );

        let plain = SessionCodec::plain(4096, false).expect("明文");
        let (_, read) = plain.split();
        assert_eq!(read.wire_max_payload(), 4096);
    }
}
