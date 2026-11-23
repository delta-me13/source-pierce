//! 流控窗口与流生命周期。
//!
//! 默认值来自 ADR-0013：流初始窗口 256 KiB、连接窗口 8 MiB、每客户端本地准入
//! 32 MiB；流窗口上限 4 MiB、连接上限 64 MiB。UDP 不消耗连接窗口信用。

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::crypto::{MAX_MAX_FRAME, MIN_MAX_FRAME};
use crate::wire::Status;
use crate::{Error, Result};

/// 流初始窗口默认值。
pub const STREAM_WINDOW: u32 = 256 * 1024;
/// 连接初始窗口默认值。
pub const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// 每客户端本地准入默认值。
pub const DEFAULT_BUFFER_BYTES: u32 = 32 * 1024 * 1024;
/// 流窗口下限。
pub const MIN_STREAM_WINDOW: u32 = 64 * 1024;
/// 流窗口上限。
pub const MAX_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
/// 连接窗口下限。
pub const MIN_CONNECTION_WINDOW: u32 = 256 * 1024;
/// 连接窗口上限。
pub const MAX_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;
/// 每客户端本地准入下限。
pub const MIN_BUFFER_BYTES: u32 = 1024 * 1024;
/// 每客户端本地准入上限。
pub const MAX_BUFFER_BYTES: u32 = 1024 * 1024 * 1024;

/// 握手协商的三层容量。
///
/// `buffer_bytes` 是本地准入上限，不是线上窗口；它仍然参与协商，以便两端对
/// “最多可排队多少字节”有共同上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowLimits {
    /// 业务帧上限。
    pub max_frame: u32,
    /// 每流初始接收窗口。
    pub stream_window: u32,
    /// 每数据连接初始接收窗口。
    pub connection_window: u32,
    /// 每客户端本地准入上限。
    pub buffer_bytes: u32,
}

impl FlowLimits {
    /// 按默认值构造（不校验）。
    pub const fn defaults(max_frame: u32) -> Self {
        Self {
            max_frame,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
        }
    }

    /// 校验范围与 `max_frame ≤ stream ≤ connection ≤ buffer`。
    pub fn validate(&self) -> Result<()> {
        if !(MIN_MAX_FRAME..=MAX_MAX_FRAME).contains(&self.max_frame) {
            return Err(Error::Malformed("max_frame 必须在 1 KiB–64 KiB"));
        }
        if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&self.stream_window) {
            return Err(Error::Malformed("stream_window 必须在 64 KiB–4 MiB"));
        }
        if !(MIN_CONNECTION_WINDOW..=MAX_CONNECTION_WINDOW).contains(&self.connection_window) {
            return Err(Error::Malformed("connection_window 必须在 256 KiB–64 MiB"));
        }
        if !(MIN_BUFFER_BYTES..=MAX_BUFFER_BYTES).contains(&self.buffer_bytes) {
            return Err(Error::Malformed("buffer_bytes 必须在 1 MiB–1 GiB"));
        }
        if self.stream_window < self.max_frame {
            return Err(Error::Malformed("stream_window 必须大于等于 max_frame"));
        }
        if self.connection_window < self.stream_window {
            return Err(Error::Malformed(
                "connection_window 必须大于等于 stream_window",
            ));
        }
        if self.buffer_bytes < self.connection_window {
            return Err(Error::Malformed(
                "buffer_bytes 必须大于等于 connection_window",
            ));
        }
        Ok(())
    }

    /// 构造并校验。
    pub fn new(
        max_frame: u32,
        stream_window: u32,
        connection_window: u32,
        buffer_bytes: u32,
    ) -> Result<Self> {
        let limits = Self {
            max_frame,
            stream_window,
            connection_window,
            buffer_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// 取双方逐项较小值；逐项合法但组合不合法时返回 `UnsupportedLimits`。
    pub fn negotiate(client: Self, server: Self) -> Result<Self> {
        let effective = Self {
            max_frame: client.max_frame.min(server.max_frame),
            stream_window: client.stream_window.min(server.stream_window),
            connection_window: client.connection_window.min(server.connection_window),
            buffer_bytes: client.buffer_bytes.min(server.buffer_bytes),
        };
        effective
            .validate()
            .map_err(|_| Error::UnsupportedLimits("双方容量下限无法同时满足"))?;
        Ok(effective)
    }
}

/// 每客户端本地准入配额。
///
/// `buffer_bytes` 不是线上窗口：它只限制本端为某个客户端排队的字节数。
/// 该类型只做原子记账，不负责等待；运行时在额度不足时用 `Notify` 之类
/// 的机制暂停读取源，额度释放后再继续。
#[derive(Debug)]
pub struct Admission {
    limit: u32,
    used: AtomicU32,
}

impl Admission {
    /// 新建配额，`limit` 必须非零且已被 [`FlowLimits`] 校验。
    pub const fn new(limit: u32) -> Self {
        Self {
            limit,
            used: AtomicU32::new(0),
        }
    }

    /// 配额上限。
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// 当前已占用字节。
    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    /// 当前可用字节。
    pub fn available(&self) -> u32 {
        self.limit.saturating_sub(self.used())
    }

    /// 尝试占用 `amount` 字节；额度不足时不做任何修改。
    pub fn try_acquire(&self, amount: u32) -> bool {
        if amount > self.limit {
            return false;
        }
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(amount) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// 释放 `amount` 字节；释放超过已占用部分时按 0 处理。
    pub fn release(&self, amount: u32) {
        self.used
            .try_update(Ordering::SeqCst, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(amount))
            })
            .ok();
    }

    /// 尝试占用并返回 RAII 租约；租约析构时自动释放。
    pub fn try_lease(self: &Arc<Self>, amount: u32) -> Option<AdmissionLease> {
        if self.try_acquire(amount) {
            Some(AdmissionLease {
                admission: self.clone(),
                amount,
            })
        } else {
            None
        }
    }
}

/// [`Admission`] 的 RAII 租约。
///
/// 数据帧在入队时占用额度，写入本地目标后租约析构即可释放；即使流被重置、
/// 队列被丢弃，额度也不会泄漏。
#[derive(Debug)]
pub struct AdmissionLease {
    admission: Arc<Admission>,
    amount: u32,
}

impl AdmissionLease {
    /// 租约字节数。
    pub const fn amount(&self) -> u32 {
        self.amount
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        self.admission.release(self.amount);
    }
}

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
    fn admission_is_bounded_and_reusable() {
        let admission = Admission::new(1024);
        assert_eq!(admission.available(), 1024);
        assert!(admission.try_acquire(768));
        assert_eq!(admission.used(), 768);
        assert!(!admission.try_acquire(512));
        assert!(admission.try_acquire(256));
        assert_eq!(admission.available(), 0);
        admission.release(1024);
        assert_eq!(admission.used(), 0);
        assert!(admission.try_acquire(1024));
        assert!(!admission.try_acquire(1));
    }

    #[test]
    fn admission_rejects_single_allocation_over_limit() {
        let admission = Admission::new(1024);
        assert!(!admission.try_acquire(1025));
        assert_eq!(admission.used(), 0);
    }

    #[test]
    fn admission_lease_releases_on_drop() {
        let admission = Arc::new(Admission::new(1024));
        {
            let _lease = admission.try_lease(512).expect("租约");
            assert_eq!(admission.available(), 512);
        }
        assert_eq!(admission.available(), 1024);
    }

    #[test]
    fn flow_limits_validate_and_negotiate() {
        let client = FlowLimits::new(16 * 1024, 256 * 1024, 8 * 1024 * 1024, 32 * 1024 * 1024)
            .expect("客户端默认值");
        let server = FlowLimits::new(16 * 1024, 128 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024)
            .expect("服务端较小值");
        assert_eq!(
            FlowLimits::negotiate(client, server).expect("可协商"),
            FlowLimits {
                max_frame: 16 * 1024,
                stream_window: 128 * 1024,
                connection_window: 4 * 1024 * 1024,
                buffer_bytes: 16 * 1024 * 1024,
            }
        );

        assert!(FlowLimits::new(64 * 1024, 32 * 1024, 4 * 1024 * 1024, 8 * 1024 * 1024).is_err());
        assert!(FlowLimits::new(16 * 1024, 256 * 1024, 128 * 1024, 8 * 1024 * 1024).is_err());
        assert!(FlowLimits::new(16 * 1024, 256 * 1024, 8 * 1024 * 1024, 4 * 1024 * 1024).is_err());
    }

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
