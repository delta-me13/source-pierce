//! UDP 数据报分片与重组（sans-IO）。
//!
//! 一个 UDP 数据报由一个或多个 `Datagram` 帧承载，`flags` 的
//! [`DATAGRAM_FIRST`](crate::frame::flags::DATAGRAM_FIRST) 与
//! [`DATAGRAM_LAST`](crate::frame::flags::DATAGRAM_LAST) 标记边界。
//! 同一数据报的分片不得与其他数据报交错；接收方按流维护一个
//! [`DatagramReassembler`]。
//!
//! 本模块只处理字节，不做 I/O，也不依赖运行时。

use std::sync::atomic::{AtomicU64, Ordering};

use crate::frame::flags;
use crate::{Error, Result};

/// UDP 业务 payload 的绝对上限（IPv4 最大 UDP payload）。
pub const MAX_DATAGRAM: usize = 65_507;

/// 每个会话所有 UDP 流的未完成分片总内存上限。
///
/// 合法流量里，一个数据报的分片在有序隧道上紧邻到达，残片存活时间很短；
/// 8 MiB 足够容纳大量并发重组，同时把“大量流各留一个首片”的内存放大
/// 限制在可与 `buffer_bytes` 相比的量级。
pub const MAX_REASSEMBLY_BYTES: u64 = 8 * 1024 * 1024;

/// 跨流共享的分片重组预算。
///
/// 每个会话创建一份，所有 UDP 流在写入残片前申请、在收齐/丢弃后归还。
/// 预算耗尽时丢弃该数据报的残片，而不是让内存无界增长（ADR-0018）。
#[derive(Debug)]
pub struct ReassemblyBudget {
    used: AtomicU64,
    limit: u64,
}

impl ReassemblyBudget {
    /// 以 `limit` 字节创建预算。
    pub const fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    /// 上限。
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// 当前占用。
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// 尝试占用 `bytes`；超出上限时返回 `false` 且不改变占用。
    pub fn try_grow(&self, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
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

    /// 归还 `bytes`（下溢时归零）。
    pub fn release(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(bytes))
            })
            .ok();
    }
}

/// 一个分片在数据报中的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment<'a> {
    /// 是否为数据报首片。
    pub first: bool,
    /// 是否为数据报末片。
    pub last: bool,
    /// 分片字节。
    pub payload: &'a [u8],
}

impl Fragment<'_> {
    /// 对应的 `Datagram` 帧 flags。
    pub const fn flags(&self) -> u8 {
        datagram_flags(self.first, self.last)
    }
}

/// 把首/末片标记编码成 `Datagram` 帧 flags。
pub const fn datagram_flags(first: bool, last: bool) -> u8 {
    let mut value = 0;
    if first {
        value |= flags::DATAGRAM_FIRST;
    }
    if last {
        value |= flags::DATAGRAM_LAST;
    }
    value
}

/// 把一个 UDP 数据报切分成帧载荷。
///
/// `max_frame` 是协商后的业务帧明文上限，必须非零。空数据报仍产生一个
/// 首末位同时置位的空分片，保证接收方能看到这个数据报。
pub fn fragments(payload: &[u8], max_frame: usize) -> Result<Vec<Fragment<'_>>> {
    if max_frame == 0 {
        return Err(Error::Malformed("max_frame 必须非零"));
    }
    if payload.len() > MAX_DATAGRAM {
        return Err(Error::LimitExceeded("UDP 数据报超过 65507 字节"));
    }
    if payload.is_empty() {
        return Ok(vec![Fragment {
            first: true,
            last: true,
            payload,
        }]);
    }

    let mut out = Vec::with_capacity(payload.len().div_ceil(max_frame));
    let chunks: Vec<&[u8]> = payload.chunks(max_frame).collect();
    let last_index = chunks.len() - 1;
    for (index, chunk) in chunks.into_iter().enumerate() {
        out.push(Fragment {
            first: index == 0,
            last: index == last_index,
            payload: chunk,
        });
    }
    Ok(out)
}

/// 按流重组 `Datagram` 分片。
///
/// 新 `FIRST` 到达时若上一个数据报未收齐，丢弃残片并计数（ADR-0018）；
/// 没有首片的中间/末片属于协议错误。
#[derive(Debug, Default)]
pub struct DatagramReassembler {
    buffer: Vec<u8>,
    active: bool,
    discarded: u64,
}

impl DatagramReassembler {
    /// 新建重组器。
    pub const fn new() -> Self {
        Self {
            buffer: Vec::new(),
            active: false,
            discarded: 0,
        }
    }

    /// 因新首片而丢弃的残片数据报数量。
    pub const fn discarded(&self) -> u64 {
        self.discarded
    }

    /// 是否正在重组一个数据报。
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// 当前残片占用的字节数。
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// 丢弃未完成的数据报并计数。
    pub fn discard_partial(&mut self) {
        if self.active {
            self.discarded += 1;
        }
        self.buffer.clear();
        self.active = false;
    }

    /// 送入一个分片；收齐时返回完整数据报。
    pub fn push(&mut self, first: bool, last: bool, payload: &[u8]) -> Result<Option<Vec<u8>>> {
        if first && self.active {
            self.discarded += 1;
            self.buffer.clear();
        }
        if first {
            self.active = true;
        } else if !self.active {
            return Err(Error::InvalidStreamState("Datagram 分片缺少首片"));
        }

        let next = self
            .buffer
            .len()
            .checked_add(payload.len())
            .ok_or(Error::LimitExceeded("UDP 数据报长度溢出"))?;
        if next > MAX_DATAGRAM {
            self.buffer.clear();
            self.active = false;
            return Err(Error::LimitExceeded("UDP 数据报超过 65507 字节"));
        }
        self.buffer.extend_from_slice(payload);

        if last {
            self.active = false;
            Ok(Some(std::mem::take(&mut self.buffer)))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_cover_payload_and_roundtrip() {
        let payload: Vec<u8> = (0..5000).map(|index| index as u8).collect();
        let parts = fragments(&payload, 1000).expect("分片");
        assert_eq!(parts.len(), 5);
        assert!(parts[0].first && !parts[0].last);
        assert!(!parts[4].first && parts[4].last);
        assert_eq!(parts[2].payload.len(), 1000);

        let mut reassembler = DatagramReassembler::new();
        let mut rebuilt = None;
        for part in parts {
            rebuilt = reassembler
                .push(part.first, part.last, part.payload)
                .expect("重组");
        }
        assert_eq!(rebuilt.expect("完整数据报"), payload);
        assert!(!reassembler.is_active());
    }

    #[test]
    fn empty_datagram_is_a_single_frame() {
        let parts = fragments(&[], 1024).expect("分片");
        assert_eq!(parts.len(), 1);
        assert_eq!(
            parts[0].flags(),
            flags::DATAGRAM_FIRST | flags::DATAGRAM_LAST
        );
        let mut reassembler = DatagramReassembler::new();
        assert_eq!(
            reassembler.push(true, true, &[]).expect("空报"),
            Some(Vec::new())
        );
    }

    #[test]
    fn new_first_discards_partial_datagram() {
        let mut reassembler = DatagramReassembler::new();
        assert_eq!(reassembler.push(true, false, b"old").expect("首片"), None);
        assert_eq!(
            reassembler.push(true, true, b"new").expect("新首片"),
            Some(b"new".to_vec())
        );
        assert_eq!(reassembler.discarded(), 1);
    }

    #[test]
    fn fragment_without_first_is_protocol_error() {
        let mut reassembler = DatagramReassembler::new();
        assert!(reassembler.push(false, false, b"middle").is_err());
        assert!(reassembler.push(false, true, b"last").is_err());
    }

    #[test]
    fn oversized_datagram_is_rejected_and_reset() {
        let mut reassembler = DatagramReassembler::new();
        assert_eq!(
            reassembler
                .push(true, false, &vec![0u8; MAX_DATAGRAM])
                .expect("首片"),
            None
        );
        assert!(reassembler.push(false, true, b"x").is_err());
        assert!(!reassembler.is_active());
        assert_eq!(
            reassembler.push(true, true, b"ok").expect("重新开始"),
            Some(b"ok".to_vec())
        );
    }

    #[test]
    fn payload_over_limit_is_rejected() {
        assert!(fragments(&vec![0u8; MAX_DATAGRAM + 1], 1024).is_err());
    }

    #[test]
    fn reassembler_reports_buffered_and_discards_partial() {
        let mut reassembler = DatagramReassembler::new();
        assert_eq!(reassembler.buffered(), 0);
        assert_eq!(reassembler.push(true, false, b"abc").expect("首片"), None);
        assert_eq!(reassembler.buffered(), 3);
        reassembler.discard_partial();
        assert_eq!(reassembler.buffered(), 0);
        assert!(!reassembler.is_active());
        assert_eq!(reassembler.discarded(), 1);
        // 空闲状态下的丢弃不计数。
        reassembler.discard_partial();
        assert_eq!(reassembler.discarded(), 1);
    }

    #[test]
    fn budget_limits_growth_and_releases() {
        let budget = ReassemblyBudget::new(10);
        assert!(budget.try_grow(6));
        assert!(budget.try_grow(4));
        assert_eq!(budget.used(), 10);
        assert!(!budget.try_grow(1), "超过上限必须失败");
        assert_eq!(budget.used(), 10);
        budget.release(4);
        assert_eq!(budget.used(), 6);
        assert!(budget.try_grow(3));
        // 归还超过占用时归零，不产生下溢。
        budget.release(100);
        assert_eq!(budget.used(), 0);
        assert!(budget.try_grow(0));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn budget_rejects_overflowing_reservations() {
        let budget = ReassemblyBudget::new(u64::MAX);
        assert!(budget.try_grow(u64::MAX));
        assert!(!budget.try_grow(1));
    }
}
