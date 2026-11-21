//! 帧层：10 字节帧头与 flags 位。
//!
//! ```text
//! 0        1        2                6                10
//! +--------+--------+----------------+----------------+
//! | type   | flags  | stream_id      | payload_len    |
//! +--------+--------+----------------+----------------+
//! ```
//!
//! 多字节字段均为大端序。`payload_len` 的含义取决于 `flags.bit1`：
//!
//! - `bit1=1`（TCP/KCP 业务帧）：`payload_len = 12(nonce) + ciphertext + 16(tag)`；
//! - `bit1=0`（握手帧 / QUIC 业务帧）：`payload_len` 就是明文 payload 长度。
//!
//! 帧头本身不判断 `bit1` 是否合法——这取决于传输，由会话层校验。

use bytes::{BufMut, BytesMut};

use crate::{Error, Result};

/// 帧头固定长度。
pub const HEADER_LEN: usize = 10;

/// flags 位定义。
pub mod flags {
    /// payload 已用 zstd 压缩。
    pub const COMPRESSED: u8 = 0b0000_0001;
    /// 应用层 AEAD：TCP/KCP 业务帧为 1；握手帧与 QUIC 业务帧为 0。
    pub const AEAD: u8 = 0b0000_0010;
    /// `Datagram` 首片。
    pub const DATAGRAM_FIRST: u8 = 0b0000_1000;
    /// `Datagram` 末片。
    pub const DATAGRAM_LAST: u8 = 0b0001_0000;

    /// 必须为 0 的保留位：`bit2` 与 `bit5..=7`。
    pub const RESERVED: u8 = 0b1110_0100;
    /// 当前已定义的位。
    pub const ALLOWED: u8 = !RESERVED;
}

/// 帧类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// 客户端问候。
    Hello = 0x01,
    /// 服务端问候应答。
    HelloAck = 0x02,
    /// 客户端认证。
    Auth = 0x03,
    /// 认证结果。
    AuthAck = 0x04,
    /// 打开一条流。
    Open = 0x05,
    /// 打开结果。
    OpenAck = 0x06,
    /// TCP 字节。
    Data = 0x07,
    /// 流控窗口增量。
    WindowUpdate = 0x08,
    /// 半关闭 / 复位。
    Close = 0x09,
    /// 保活 / RTT 探测。
    Ping = 0x0A,
    /// 保活应答。
    Pong = 0x0B,
    /// 优雅关闭 / 错误。
    GoAway = 0x0C,
    /// 隧道注册。
    Register = 0x0D,
    /// 注册结果。
    RegisterAck = 0x0E,
    /// UDP 数据报分片。
    Datagram = 0x0F,
    /// 数据连接认领。
    Attach = 0x10,
}

impl FrameType {
    /// 全部已定义类型，按线上值排序。
    pub const ALL: [Self; 16] = [
        Self::Hello,
        Self::HelloAck,
        Self::Auth,
        Self::AuthAck,
        Self::Open,
        Self::OpenAck,
        Self::Data,
        Self::WindowUpdate,
        Self::Close,
        Self::Ping,
        Self::Pong,
        Self::GoAway,
        Self::Register,
        Self::RegisterAck,
        Self::Datagram,
        Self::Attach,
    ];

    /// 从线上字节解析帧类型。
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::HelloAck),
            0x03 => Some(Self::Auth),
            0x04 => Some(Self::AuthAck),
            0x05 => Some(Self::Open),
            0x06 => Some(Self::OpenAck),
            0x07 => Some(Self::Data),
            0x08 => Some(Self::WindowUpdate),
            0x09 => Some(Self::Close),
            0x0A => Some(Self::Ping),
            0x0B => Some(Self::Pong),
            0x0C => Some(Self::GoAway),
            0x0D => Some(Self::Register),
            0x0E => Some(Self::RegisterAck),
            0x0F => Some(Self::Datagram),
            0x10 => Some(Self::Attach),
            _ => None,
        }
    }

    /// 线上字节值。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// 是否为会话级帧（必须 `stream_id=0`）。
    pub const fn is_session(self) -> bool {
        matches!(
            self,
            Self::Hello
                | Self::HelloAck
                | Self::Auth
                | Self::AuthAck
                | Self::Ping
                | Self::Pong
                | Self::GoAway
                | Self::Register
                | Self::RegisterAck
                | Self::Attach
        )
    }

    /// `stream_id=0` 是否合法。
    ///
    /// 会话帧必须是 0；`WindowUpdate` 允许 0（连接级窗口）；
    /// 其余流帧必须非 0。
    pub const fn allows_zero_stream_id(self) -> bool {
        self.is_session() || matches!(self, Self::WindowUpdate)
    }
}

/// 已校验的帧头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    frame_type: FrameType,
    flags: u8,
    stream_id: u32,
    payload_len: u32,
}

impl FrameHeader {
    /// 构造并校验帧头。
    ///
    /// 校验项：保留 flag 位必须为 0；`stream_id` 必须符合帧类型语义。
    pub fn new(frame_type: FrameType, flags: u8, stream_id: u32, payload_len: u32) -> Result<Self> {
        validate_flags(flags)?;
        validate_stream_id(frame_type, stream_id)?;
        Ok(Self {
            frame_type,
            flags,
            stream_id,
            payload_len,
        })
    }

    /// 帧类型。
    pub const fn frame_type(&self) -> FrameType {
        self.frame_type
    }

    /// flags 原始字节。
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// 多路复用流 ID；0 表示会话级。
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// payload 长度。
    pub const fn payload_len(&self) -> u32 {
        self.payload_len
    }

    /// 应用层 AEAD 是否启用（`flags.bit1`）。
    pub const fn is_aead(&self) -> bool {
        self.flags & flags::AEAD != 0
    }

    /// payload 是否压缩（`flags.bit0`）。
    pub const fn is_compressed(&self) -> bool {
        self.flags & flags::COMPRESSED != 0
    }

    /// 追加编码到 `dst`，不分配新缓冲区。
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.reserve(HEADER_LEN);
        dst.put_u8(self.frame_type.as_u8());
        dst.put_u8(self.flags);
        dst.put_u32(self.stream_id);
        dst.put_u32(self.payload_len);
    }

    /// 从字节解码帧头。
    ///
    /// 只消费前 [`HEADER_LEN`] 字节，忽略其后的 payload。
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < HEADER_LEN {
            return Err(Error::BufferTooShort {
                need: HEADER_LEN,
                got: src.len(),
            });
        }

        let frame_type = FrameType::from_u8(src[0]).ok_or(Error::UnknownFrameType(src[0]))?;
        let flags = src[1];
        validate_flags(flags)?;

        let stream_id = u32::from_be_bytes(src[2..6].try_into().expect("切片长度已校验为 4 字节"));
        let payload_len =
            u32::from_be_bytes(src[6..10].try_into().expect("切片长度已校验为 4 字节"));
        validate_stream_id(frame_type, stream_id)?;

        Ok(Self {
            frame_type,
            flags,
            stream_id,
            payload_len,
        })
    }
}

fn validate_flags(flags: u8) -> Result<()> {
    let reserved = flags & flags::RESERVED;
    if reserved != 0 {
        return Err(Error::ReservedFlags(reserved));
    }
    Ok(())
}

fn validate_stream_id(frame_type: FrameType, stream_id: u32) -> Result<()> {
    if stream_id & 0x8000_0000 != 0 {
        return Err(Error::StreamIdOutOfRange(stream_id));
    }
    if stream_id == 0 && !frame_type.allows_zero_stream_id() {
        return Err(Error::InvalidStreamId {
            frame_type,
            stream_id,
        });
    }
    if stream_id != 0 && frame_type.is_session() {
        return Err(Error::InvalidStreamId {
            frame_type,
            stream_id,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_stream_id(frame_type: FrameType) -> u32 {
        if frame_type.is_session() || frame_type == FrameType::WindowUpdate {
            0
        } else {
            1
        }
    }

    #[test]
    fn frame_type_roundtrip() {
        for frame_type in FrameType::ALL {
            assert_eq!(FrameType::from_u8(frame_type.as_u8()), Some(frame_type));
        }
        assert_eq!(FrameType::from_u8(0x00), None);
        assert_eq!(FrameType::from_u8(0x11), None);
    }

    #[test]
    fn header_roundtrip() {
        for frame_type in FrameType::ALL {
            let header = FrameHeader::new(
                frame_type,
                flags::COMPRESSED | flags::AEAD,
                valid_stream_id(frame_type),
                1024,
            )
            .expect("合法帧头");

            let mut buf = BytesMut::new();
            header.encode(&mut buf);
            assert_eq!(buf.len(), HEADER_LEN);

            let decoded = FrameHeader::decode(&buf).expect("应能解码");
            assert_eq!(decoded, header);
        }
    }

    #[test]
    fn big_endian_encoding() {
        let header =
            FrameHeader::new(FrameType::Data, 0, 0x0102_0304, 0x0A0B_0C0D).expect("合法帧头");
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        assert_eq!(
            &buf[..],
            &[0x07, 0x00, 0x01, 0x02, 0x03, 0x04, 0x0A, 0x0B, 0x0C, 0x0D]
        );
    }

    #[test]
    fn buffer_too_short() {
        let err = FrameHeader::decode(&[0x07; HEADER_LEN - 1]).unwrap_err();
        assert_eq!(
            err,
            Error::BufferTooShort {
                need: HEADER_LEN,
                got: HEADER_LEN - 1
            }
        );
    }

    #[test]
    fn unknown_frame_type() {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = 0x42;
        assert_eq!(
            FrameHeader::decode(&buf),
            Err(Error::UnknownFrameType(0x42))
        );
    }

    #[test]
    fn reserved_flags_rejected() {
        for bit in [0b0000_0100, 0b0010_0000, 0b0100_0000, 0b1000_0000] {
            let mut buf = [0u8; HEADER_LEN];
            buf[0] = FrameType::Data.as_u8();
            buf[1] = bit;
            assert_eq!(FrameHeader::decode(&buf), Err(Error::ReservedFlags(bit)));
        }
    }

    #[test]
    fn session_frame_rejects_nonzero_stream_id() {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = FrameType::Ping.as_u8();
        buf[5] = 1;
        assert_eq!(
            FrameHeader::decode(&buf),
            Err(Error::InvalidStreamId {
                frame_type: FrameType::Ping,
                stream_id: 1
            })
        );
    }

    #[test]
    fn stream_frame_rejects_zero_stream_id() {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = FrameType::Data.as_u8();
        assert_eq!(
            FrameHeader::decode(&buf),
            Err(Error::InvalidStreamId {
                frame_type: FrameType::Data,
                stream_id: 0
            })
        );
    }

    #[test]
    fn window_update_allows_zero_stream_id() {
        let header = FrameHeader::new(FrameType::WindowUpdate, 0, 0, 4).expect("连接级窗口更新");
        assert_eq!(header.stream_id(), 0);

        let header = FrameHeader::new(FrameType::WindowUpdate, 0, 7, 4).expect("流级窗口更新");
        assert_eq!(header.stream_id(), 7);
    }

    #[test]
    fn stream_id_high_bit_rejected() {
        let header = FrameHeader::new(FrameType::Data, 0, 0x8000_0001, 3);
        assert_eq!(header, Err(Error::StreamIdOutOfRange(0x8000_0001)));

        let mut buf = [0u8; HEADER_LEN];
        buf[0] = FrameType::Data.as_u8();
        buf[2] = 0x80;
        assert_eq!(
            FrameHeader::decode(&buf),
            Err(Error::StreamIdOutOfRange(0x8000_0000))
        );
    }

    #[test]
    fn trailing_bytes_ignored() {
        let header = FrameHeader::new(FrameType::Data, 0, 1, 3).expect("合法帧头");
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        buf.extend_from_slice(b"abc");
        assert_eq!(FrameHeader::decode(&buf).expect("应能解码"), header);
    }
}
