//! 协议错误类型。
//!
//! 这里只放**协议层**错误；I/O 错误由 transport 层用 `std::io::Error` 表达，
//! 不进入 core，避免把运行时类型带进 sans-IO 层。

use crate::frame::FrameType;

/// 协议层错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// 输入字节不足，无法解出一个完整结构。
    #[error("缓冲区不足：需要 {need} 字节，实际 {got} 字节")]
    BufferTooShort {
        /// 需要的字节数。
        need: usize,
        /// 实际可读的字节数。
        got: usize,
    },

    /// 帧类型字节不在已定义范围内。
    #[error("未知帧类型 0x{0:02X}")]
    UnknownFrameType(u8),

    /// `flags.bit2` 或 `flags.bit5..=7` 被置位。
    #[error("保留的 flags 位被置位：0x{0:02X}")]
    ReservedFlags(u8),

    /// 该帧类型不允许当前的 `stream_id`。
    #[error("帧 {frame_type:?} 不允许 stream_id={stream_id}")]
    InvalidStreamId {
        /// 出错的帧类型。
        frame_type: FrameType,
        /// 实际出现的 `stream_id`。
        stream_id: u32,
    },

    /// `stream_id` 的 bit31 被置位；v1 只使用 1..=2^31-1。
    #[error("stream_id 超出 v1 范围（bit31 必须为 0）：0x{0:08X}")]
    StreamIdOutOfRange(u32),
}

/// 协议层 `Result` 别名。
pub type Result<T> = std::result::Result<T, Error>;
