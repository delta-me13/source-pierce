//! 协议错误类型。
//!
//! 这里只放**协议层**错误；I/O 错误由 transport 层用 `std::io::Error` 表达，
//! 不进入 core，避免把运行时类型带进 sans-IO 层。

use crate::frame::FrameType;
use crate::wire::Status;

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

    /// 结构解析后仍有尾随字节。
    #[error("结构后存在 {len} 字节尾随数据")]
    TrailingBytes {
        /// 尾随字节数。
        len: usize,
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

    /// 帧 payload 超过当前允许的上限。
    #[error("帧 payload 长度 {len} 超过上限 {max}")]
    FrameTooLarge {
        /// 声明或实际的长度。
        len: u32,
        /// 当前上限。
        max: u32,
    },

    /// 帧头的 `payload_len` 与实际 payload 不一致。
    #[error("帧 payload 长度不一致：头部声明 {declared}，实际 {actual}")]
    PayloadLengthMismatch {
        /// 头部声明。
        declared: u32,
        /// 实际长度。
        actual: usize,
    },

    /// flags 与帧类型、传输或阶段不匹配。
    #[error("帧 {frame_type:?} 的 flags 0x{flags:02X} 非法：{reason}")]
    InvalidFrameFlags {
        /// 帧类型。
        frame_type: FrameType,
        /// 原始 flags。
        flags: u8,
        /// 原因。
        reason: &'static str,
    },

    /// 期待另一种帧。
    #[error("期待帧 {expected:?}，实际收到 {actual:?}")]
    UnexpectedFrame {
        /// 期待的帧类型。
        expected: FrameType,
        /// 实际帧类型。
        actual: FrameType,
    },

    /// 握手阶段收到非握手帧，或建立后重复收到握手帧。
    #[error("帧 {0:?} 不属于当前协议阶段")]
    FrameNotAllowed(FrameType),

    /// 通用线格式错误。
    #[error("线格式错误：{0}")]
    Malformed(&'static str),

    /// 对端在帧边界前正常关闭连接。
    #[error("对端已关闭连接")]
    PeerClosed,

    /// 字符串超过字段上限。
    #[error("字符串长度 {len} 超过上限 {max}")]
    StringTooLong {
        /// 实际字节长度。
        len: usize,
        /// 上限。
        max: usize,
    },

    /// 未知状态码。
    #[error("未知状态码 {0}")]
    UnknownStatus(u8),

    /// 未知 `GoAway.code`。
    #[error("未知 GoAway code {0}")]
    UnknownGoAwayCode(u8),

    /// 未知协议类型。
    #[error("未知协议类型 {0}")]
    UnknownProto(u8),

    /// 握手版本不支持。
    #[error("不支持的协议版本 {got}（本端支持 {supported}）")]
    UnsupportedVersion {
        /// 对端版本。
        got: u16,
        /// 本端版本。
        supported: u16,
    },

    /// 握手中的密码套件没有交集。
    #[error("没有共同密码套件")]
    NoCommonSuite,

    /// 握手中的能力要求无法满足。
    #[error("能力协商失败：required=0x{required:08X}，peer=0x{peer:08X}")]
    UnsupportedCaps {
        /// 本端要求。
        required: u32,
        /// 对端能力。
        peer: u32,
    },

    /// 双方各自合法的流控容量无法组成有效组合。
    #[error("流控容量不兼容：{0}")]
    UnsupportedLimits(&'static str),

    /// 客户端 / 服务端身份与 token 绑定不一致。
    #[error("身份与 token 绑定不一致")]
    IdentityMismatch,

    /// 未知身份公钥指纹。
    #[error("未知服务端身份 key_id")]
    UnknownIdentity,

    /// 未知或禁用的 token。
    #[error("未知或禁用的 token")]
    UnknownToken,

    /// 服务端签名校验失败。
    #[error("服务端签名校验失败")]
    BadSignature,

    /// HMAC 校验失败。
    #[error("握手 HMAC 校验失败")]
    BadMac,

    /// 服务端明确拒绝握手。
    #[error("服务端拒绝握手：status={status:?}，reason={reason}")]
    HandshakeRejected {
        /// 服务端状态。
        status: Status,
        /// 诊断文本。
        reason: String,
    },

    /// 密钥材料长度或格式非法。
    #[error("非法密钥材料：{0}")]
    InvalidKey(&'static str),

    /// 密码学操作失败。
    #[error("密码学操作失败：{0}")]
    Crypto(&'static str),

    /// ECDH 公钥缺失或长度不符。
    #[error("ECDH 公钥长度非法：{0}")]
    BadEcdhKey(usize),

    /// AEAD 解密或认证失败。
    #[error("AEAD 认证失败")]
    AeadOpen,

    /// AEAD 加密失败。
    #[error("AEAD 加密失败")]
    AeadSeal,

    /// nonce 回退、重复或 epoch 跳跃。
    #[error("nonce 非法：epoch={epoch}，counter={counter}")]
    BadNonce {
        /// 帧内 epoch。
        epoch: u32,
        /// 帧内 counter。
        counter: u64,
    },

    /// 需要重新协商或已达实现上限。
    #[error("超出实现上限：{0}")]
    LimitExceeded(&'static str),

    /// 流量控制窗口溢出或为负。
    #[error("流量控制窗口非法")]
    FlowControl,

    /// 对端违反流状态机。
    #[error("流状态非法：{0}")]
    InvalidStreamState(&'static str),
}

/// 协议层 `Result` 别名。
pub type Result<T> = std::result::Result<T, Error>;
