//! UDP 数据报分片与重组（sans-IO）。
//!
//! 一个 UDP 数据报由一个或多个 `Datagram` 帧承载，`flags` 的
//! [`DATAGRAM_FIRST`](crate::frame::flags::DATAGRAM_FIRST) 与
//! [`DATAGRAM_LAST`](crate::frame::flags::DATAGRAM_LAST) 标记边界。
//! 同一数据报的分片不得与其他数据报交错；接收方按流维护一个
//! [`DatagramReassembler`]。
//!
//! 本模块只处理字节，不做 I/O，也不依赖运行时。

use crate::frame::flags;
use crate::{Error, Result};

/// UDP 业务 payload 的绝对上限（IPv4 最大 UDP payload）。
pub const MAX_DATAGRAM: usize = 65_507;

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
}
