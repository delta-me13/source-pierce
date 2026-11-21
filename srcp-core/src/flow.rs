//! 流控窗口与流生命周期。
//!
//! 数值来自 ADR-0013：流初始窗口 256 KiB、连接窗口 8 MiB；流窗口上限 4 MiB、
//! 连接上限 64 MiB。UDP 不消耗连接窗口信用。

use crate::wire::Status;
use crate::{Error, Result};

/// 流初始窗口。
pub const STREAM_WINDOW: u32 = 256 * 1024;
/// 连接初始窗口。
pub const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// 流窗口上限。
pub const MAX_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
/// 连接窗口上限。
pub const MAX_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;

/// 一个窗口计数器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    value: u32,
    max: u32,
}

impl Window {
    /// 新窗口，初值为 `initial`。
    pub const fn new(initial: u32, max: u32) -> Self {
        Self {
            value: initial,
            max,
        }
    }

    /// 流窗口。
    pub const fn stream() -> Self {
        Self::new(STREAM_WINDOW, MAX_STREAM_WINDOW)
    }

    /// 连接窗口。
    pub const fn connection() -> Self {
        Self::new(CONNECTION_WINDOW, MAX_CONNECTION_WINDOW)
    }

    /// 当前可用额度。
    pub const fn available(self) -> u32 {
        self.value
    }

    /// 消耗额度；不足时返回错误。
    pub fn consume(&mut self, amount: u32) -> Result<()> {
        self.value = self.value.checked_sub(amount).ok_or(Error::FlowControl)?;
        Ok(())
    }

    /// 对端授予额度；超过上限即协议错误。
    pub fn grant(&mut self, amount: u32) -> Result<()> {
        let next = self.value.checked_add(amount).ok_or(Error::FlowControl)?;
        if next > self.max {
            return Err(Error::FlowControl);
        }
        self.value = next;
        Ok(())
    }
}

/// 流状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamState {
    /// 已发 `Open`，等 `OpenAck`。
    Opening,
    /// 双向可传数据。
    Open,
    /// 本端已发 `FIN`。
    HalfClosedLocal,
    /// 对端已发 `FIN`。
    HalfClosedRemote,
    /// 已关闭。
    Closed,
}

impl StreamState {
    /// 收到 `OpenAck(status=0)`。
    pub fn on_open_ack(&mut self, status: Status) -> Result<()> {
        if *self != Self::Opening {
            return Err(Error::InvalidStreamState("OpenAck 不在 Opening 状态"));
        }
        *self = if status.is_ok() {
            Self::Open
        } else {
            Self::Closed
        };
        Ok(())
    }

    /// 本端发送 `FIN`。
    pub fn on_local_fin(&mut self) -> Result<()> {
        *self = match *self {
            Self::Open => Self::HalfClosedLocal,
            Self::HalfClosedRemote => Self::Closed,
            Self::HalfClosedLocal => {
                return Err(Error::InvalidStreamState("本地方向已关闭，不能再次 FIN"));
            }
            Self::Closed => return Err(Error::InvalidStreamState("已关闭的流不能再次 FIN")),
            Self::Opening => return Err(Error::InvalidStreamState("Opening 状态不能发送 FIN")),
        };
        Ok(())
    }

    /// 收到对端 `FIN`。
    pub fn on_remote_fin(&mut self) -> Result<()> {
        *self = match *self {
            Self::Open => Self::HalfClosedRemote,
            Self::HalfClosedLocal => Self::Closed,
            Self::HalfClosedRemote => {
                return Err(Error::InvalidStreamState("远端方向已关闭，不能再次 FIN"));
            }
            Self::Closed => return Err(Error::InvalidStreamState("已关闭的流不能再次 FIN")),
            Self::Opening => return Err(Error::InvalidStreamState("Opening 状态不能接收 FIN")),
        };
        Ok(())
    }

    /// 任一方发送或收到 `RST`。
    pub fn on_rst(&mut self) {
        *self = Self::Closed;
    }

    /// 是否还能发送 `Data`。
    pub const fn can_send(self) -> bool {
        matches!(self, Self::Open | Self::HalfClosedRemote)
    }

    /// 是否还能接收 `Data`。
    pub const fn can_receive(self) -> bool {
        matches!(self, Self::Open | Self::HalfClosedLocal)
    }

    /// 是否已终止。
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }
}

/// `Close` 帧的载荷。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Close {
    /// 1=FIN，4=RST。
    pub flags: u8,
    /// 统一错误码。
    pub status: Status,
}

/// `Close.flags.FIN`。
pub const CLOSE_FIN: u8 = 1;
/// `Close.flags.RST`。
pub const CLOSE_RST: u8 = 4;

impl Close {
    /// 半关闭。
    pub const fn fin() -> Self {
        Self {
            flags: CLOSE_FIN,
            status: Status::Ok,
        }
    }

    /// 复位。
    pub const fn rst(status: Status) -> Self {
        Self {
            flags: CLOSE_RST,
            status,
        }
    }

    /// 是否 FIN。
    pub const fn is_fin(self) -> bool {
        self.flags == CLOSE_FIN
    }

    /// 是否 RST。
    pub const fn is_rst(self) -> bool {
        self.flags == CLOSE_RST
    }

    /// 编码为 3 字节 payload。
    pub fn encode(self) -> [u8; 3] {
        let code = self.status.as_u8() as u16;
        let [hi, lo] = code.to_be_bytes();
        [self.flags, hi, lo]
    }

    /// 从 3 字节 payload 解码。
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != 3 {
            return Err(Error::Malformed("Close payload 必须是 3 字节"));
        }
        let flags = payload[0];
        if flags != CLOSE_FIN && flags != CLOSE_RST {
            return Err(Error::Malformed("Close.flags 必须是 FIN 或 RST"));
        }
        let code = u16::from_be_bytes([payload[1], payload[2]]);
        if code > u8::MAX as u16 {
            return Err(Error::UnknownStatus(payload[2]));
        }
        let status = Status::from_u8(code as u8).ok_or(Error::UnknownStatus(payload[2]))?;
        Ok(Self { flags, status })
    }
}

/// `WindowUpdate` 载荷：4 字节增量。
pub fn encode_window_update(delta: u32) -> [u8; 4] {
    delta.to_be_bytes()
}

/// 解析 `WindowUpdate` 载荷。
pub fn decode_window_update(payload: &[u8]) -> Result<u32> {
    if payload.len() != 4 {
        return Err(Error::Malformed("WindowUpdate payload 必须是 4 字节"));
    }
    Ok(u32::from_be_bytes(
        payload.try_into().expect("已校验为 4 字节"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_consumes_and_grants() {
        let mut window = Window::stream();
        assert_eq!(window.available(), STREAM_WINDOW);
        window.consume(1024).expect("消费");
        assert_eq!(window.available(), STREAM_WINDOW - 1024);
        window.grant(1024).expect("授予");
        assert_eq!(window.available(), STREAM_WINDOW);
        assert!(window.grant(MAX_STREAM_WINDOW).is_err());
        assert!(window.consume(MAX_STREAM_WINDOW).is_err());
    }

    #[test]
    fn stream_lifecycle() {
        let mut state = StreamState::Opening;
        state.on_open_ack(Status::Ok).expect("打开");
        assert_eq!(state, StreamState::Open);

        state.on_local_fin().expect("本地 FIN");
        assert_eq!(state, StreamState::HalfClosedLocal);
        assert!(state.can_receive());
        assert!(!state.can_send());

        state.on_remote_fin().expect("远端 FIN");
        assert_eq!(state, StreamState::Closed);
    }

    #[test]
    fn rst_closes_any_state() {
        let mut state = StreamState::Open;
        state.on_rst();
        assert!(state.is_closed());
        assert!(state.on_remote_fin().is_err());
    }

    #[test]
    fn close_roundtrip() {
        for close in [Close::fin(), Close::rst(Status::TargetUnreachable)] {
            let bytes = close.encode();
            assert_eq!(Close::decode(&bytes).expect("解码"), close);
        }
        assert!(Close::decode(&[0, 0, 0]).is_err());
        assert!(Close::decode(&[5, 0, 0]).is_err());
        assert!(Close::decode(&[1, 0]).is_err());
    }
}
