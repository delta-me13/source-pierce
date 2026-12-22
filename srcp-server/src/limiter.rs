//! 握手/Attach 失败限速与半开握手并发槽（运行时无关）。
//!
//! Tokio 与 Compio 服务端共用本模块：成功认证前占用握手槽，释放由 RAII
//! `HandshakePermit::drop` 完成；认证失败按 CIDR 前缀聚合记账并临时封禁。
//! 这里不依赖任何异步运行时。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 全局同时进行握手的连接上限（TCP/QUIC 共享池），防止半开连接耗尽资源。
pub(crate) const MAX_PENDING_HANDSHAKES: usize = 1024;
/// 单个 IP 同时进行握手的连接上限。
pub(crate) const MAX_PENDING_PER_IP: u32 = 16;
/// KCP 专用同时握手上限，与 TCP/QUIC 共享池独立：KCP 没有连接建立成本，
/// 未认证会话洪泛不能耗尽共享配额（P0-1 止血版）。
pub(crate) const KCP_MAX_PENDING_HANDSHAKES: usize = 256;
/// 每个前缀的失败令牌桶容量。
pub(crate) const FAILURE_BURST: f64 = 10.0;
/// 失败令牌恢复速率（每秒）。
const FAILURE_REFILL_PER_SEC: f64 = 1.0 / 6.0;
/// 失败耗尽后的临时封禁时长。
const FAILURE_BLOCK: Duration = Duration::from_secs(30);
/// 失败/封禁聚合的 CIDR 前缀长度（审计项 ⑤）：IPv4 取 /24、IPv6 取 /64。
/// 同一前缀内的失败合并计数，防止攻击者在子网内轮换 IP 绕过按-IP 限流。
const FAILURE_PREFIX_V4_BITS: u32 = 24;
const FAILURE_PREFIX_V6_BITS: u32 = 64;

/// 握手/Attach 失败限速与半开连接上限。
pub(crate) struct Limiter {
    pending_total: AtomicUsize,
    /// KCP 专用握手槽池；与共享池独立计数与限额。
    kcp_pending_total: AtomicUsize,
    pending_by_ip: Mutex<HashMap<IpAddr, u32>>,
    /// KCP 专用的每 IP 握手计数。
    kcp_pending_by_ip: Mutex<HashMap<IpAddr, u32>>,
    pub(crate) failures: Mutex<HashMap<IpAddr, FailureState>>,
}

pub(crate) struct FailureState {
    tokens: f64,
    last: Instant,
    blocked_until: Option<Instant>,
}

/// 归一化 IPv4-mapped IPv6（`::ffff:a.b.c.d`）为 IPv4：双栈监听下 IPv4 对端
/// 可能以 mapped 形式出现，不归一会让所有 mapped 地址共享 `::/64` 前缀，
/// 单个网段的失败会封禁全部 IPv4 客户端，且与同地址的纯 IPv4 计数分裂。
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// 把 IP 归约到失败聚合前缀的网络地址：先归一化 mapped 地址，IPv4 取 /24、
/// IPv6 取 /64。
pub(crate) fn failure_prefix(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let mask = u32::MAX << (32 - FAILURE_PREFIX_V4_BITS);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX << (128 - FAILURE_PREFIX_V6_BITS);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// 占用中的握手槽；drop 时归还全局计数与每 IP 计数。
pub(crate) struct HandshakePermit {
    limiter: Arc<Limiter>,
    ip: IpAddr,
    /// 是否占用 KCP 专用池；释放时按对应计数归还。
    kcp: bool,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        self.limiter.release_ip(self.ip, self.kcp);
        let total = if self.kcp {
            &self.limiter.kcp_pending_total
        } else {
            &self.limiter.pending_total
        };
        total.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Limiter {
    pub(crate) fn new() -> Self {
        Self {
            pending_total: AtomicUsize::new(0),
            kcp_pending_total: AtomicUsize::new(0),
            pending_by_ip: Mutex::new(HashMap::new()),
            kcp_pending_by_ip: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// 尝试占用一个握手槽；返回 `None` 表示限速或半开连接已满。
    ///
    /// KCP 握手占用独立槽池与独立每 IP 计数（P0-1 止血版）：
    /// KCP 洪泛不能耗尽 TCP/QUIC 的共享配额，反之亦然。
    pub(crate) fn begin_handshake(
        self: &Arc<Self>,
        ip: IpAddr,
        kcp: bool,
    ) -> Option<HandshakePermit> {
        // 先归一化：同一主机的纯 IPv4 与 `::ffff:a.b.c.d` 共用每 IP 配额与失败桶。
        let ip = normalize_ip(ip);
        if self.is_blocked(ip) {
            return None;
        }
        let by_ip = if kcp {
            &self.kcp_pending_by_ip
        } else {
            &self.pending_by_ip
        };
        {
            let mut pending = by_ip.lock().expect("pending_by_ip 锁");
            let count = pending.entry(ip).or_insert(0);
            if *count >= MAX_PENDING_PER_IP {
                return None;
            }
            *count += 1;
        }
        let (total, max) = if kcp {
            (&self.kcp_pending_total, KCP_MAX_PENDING_HANDSHAKES)
        } else {
            (&self.pending_total, MAX_PENDING_HANDSHAKES)
        };
        if total
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < max).then_some(current + 1)
            })
            .is_err()
        {
            self.release_ip(ip, kcp);
            return None;
        }
        Some(HandshakePermit {
            limiter: self.clone(),
            ip,
            kcp,
        })
    }

    fn release_ip(&self, ip: IpAddr, kcp: bool) {
        let map = if kcp {
            &self.kcp_pending_by_ip
        } else {
            &self.pending_by_ip
        };
        let mut pending = map.lock().expect("pending_by_ip 锁");
        if let Some(count) = pending.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pending.remove(&ip);
            }
        }
    }

    pub(crate) fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let prefix = failure_prefix(ip);
        let mut failures = self.failures.lock().expect("failures 锁");
        let Some(state) = failures.get_mut(&prefix) else {
            return false;
        };
        if let Some(until) = state.blocked_until {
            if until > now {
                return true;
            }
            state.blocked_until = None;
            state.tokens = FAILURE_BURST;
            state.last = now;
        }
        false
    }

    /// 记录一次失败；失败按 CIDR 前缀聚合计数（审计项 ⑤），连续失败耗尽令牌
    /// 后临时封禁该网段，防止子网内轮换 IP 绕过按-IP 限流。
    pub(crate) fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let prefix = failure_prefix(ip);
        let mut failures = self.failures.lock().expect("failures 锁");
        if failures.len() > 4096 {
            failures.retain(|_, state| {
                state.blocked_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(state.last) < Duration::from_secs(600)
            });
        }
        let state = failures.entry(prefix).or_insert_with(|| FailureState {
            tokens: FAILURE_BURST,
            last: now,
            blocked_until: None,
        });
        let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
        state.last = now;
        state.tokens = (state.tokens + elapsed * FAILURE_REFILL_PER_SEC).min(FAILURE_BURST);
        if state.blocked_until.is_some_and(|until| until > now) {
            return;
        }
        state.tokens -= 1.0;
        if state.tokens <= 0.0 {
            state.tokens = 0.0;
            state.blocked_until = Some(now + FAILURE_BLOCK);
            eprintln!(
                "网段 {prefix} 握手/Attach 失败次数过多，封禁 {} s",
                FAILURE_BLOCK.as_secs()
            );
        }
    }

    /// 测试辅助：该 CIDR 前缀是否已有失败记账。
    #[cfg(all(test, feature = "compio-backend"))]
    pub(crate) fn failure_recorded(&self, ip: IpAddr) -> bool {
        self.failures
            .lock()
            .expect("failures 锁")
            .contains_key(&failure_prefix(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_failures_block_and_expire() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "198.51.100.7".parse().expect("IP");
        for _ in 0..=(FAILURE_BURST as usize) {
            limiter.record_failure(ip);
        }
        assert!(limiter.is_blocked(ip));
        assert!(limiter.begin_handshake(ip, false).is_none());

        // 审计项 ⑤：失败按 /24 前缀聚合，同子网的其它 IP 一并封禁。
        let same_subnet: IpAddr = "198.51.100.200".parse().expect("IP");
        assert!(
            limiter.is_blocked(same_subnet),
            "同子网应被封禁（前缀聚合）"
        );

        // 不同子网不受影响。
        let other: IpAddr = "198.51.101.7".parse().expect("IP");
        assert!(limiter.begin_handshake(other, false).is_some());
        assert!(!limiter.is_blocked(other), "不同子网不应被封禁");
    }

    /// 审计项 ⑤：失败/封禁按 CIDR 前缀聚合，防止同子网轮换 IP 绕过按-IP 限流。
    #[test]
    fn failures_are_aggregated_by_cidr_prefix() {
        let limiter = Arc::new(Limiter::new());
        // 同一 /24 内轮换 12 个 IP，每个只失败 3 次（低于按-IP 阈值 10）：
        // 按-IP 限流不会封禁任何一个，但聚合到前缀后共 36 次失败应封禁网段。
        for host in 1..=12 {
            let ip: IpAddr = format!("203.0.113.{host}").parse().expect("IP");
            for _ in 0..3 {
                limiter.record_failure(ip);
            }
        }
        let probe: IpAddr = "203.0.113.50".parse().expect("IP");
        assert!(limiter.is_blocked(probe), "同子网聚合失败后应封禁该网段");

        let other: IpAddr = "198.51.100.1".parse().expect("IP");
        assert!(!limiter.is_blocked(other), "不同子网不应被封禁");
    }

    #[test]
    fn pending_handshakes_are_capped_per_ip() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "198.51.100.9".parse().expect("IP");
        let mut permits = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            permits.push(limiter.begin_handshake(ip, false).expect("槽位"));
        }
        assert!(limiter.begin_handshake(ip, false).is_none());
        drop(permits);
        assert!(limiter.begin_handshake(ip, false).is_some());
    }

    /// P0-1 止血版：KCP 占用独立握手池，洪泛不能耗尽 TCP/QUIC 共享配额。
    #[test]
    fn kcp_handshakes_use_independent_pool() {
        let limiter = Arc::new(Limiter::new());
        let mut permits = Vec::new();
        // 16 个 IP × 每 IP 16 个，正好填满 KCP 专用池。
        for host in 0..16 {
            let ip: IpAddr = format!("203.0.113.{host}").parse().expect("IP");
            for _ in 0..MAX_PENDING_PER_IP {
                permits.push(limiter.begin_handshake(ip, true).expect("KCP 槽位"));
            }
        }
        let fresh: IpAddr = "198.51.100.1".parse().expect("IP");
        assert!(
            limiter.begin_handshake(fresh, true).is_none(),
            "KCP 专用池满后应拒绝"
        );
        assert!(
            limiter.begin_handshake(fresh, false).is_some(),
            "共享池不应被 KCP 洪泛影响"
        );
        drop(permits);
        assert!(limiter.begin_handshake(fresh, true).is_some());
    }

    /// P0-1 止血版：KCP 与共享池的每 IP 计数相互独立。
    #[test]
    fn kcp_and_shared_per_ip_quotas_are_separate() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "203.0.113.20".parse().expect("IP");
        let mut kcp_permits = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            kcp_permits.push(limiter.begin_handshake(ip, true).expect("KCP 每 IP 槽位"));
        }
        assert!(limiter.begin_handshake(ip, true).is_none());
        assert!(
            limiter.begin_handshake(ip, false).is_some(),
            "同 IP 的共享池配额不应被 KCP 占用"
        );
        drop(kcp_permits);
        assert!(limiter.begin_handshake(ip, true).is_some());
    }

    #[test]
    fn global_pending_cap_is_released_on_drop() {
        let limiter = Arc::new(Limiter::new());
        let mut permits = Vec::new();
        for host in 0..=MAX_PENDING_HANDSHAKES {
            let ip: IpAddr = format!("10.{}.{}.1", host / 256, host % 256)
                .parse()
                .expect("IP");
            if let Some(permit) = limiter.begin_handshake(ip, false) {
                permits.push(permit);
            }
        }
        assert_eq!(permits.len(), MAX_PENDING_HANDSHAKES);
        let fresh: IpAddr = "192.0.2.1".parse().expect("IP");
        assert!(limiter.begin_handshake(fresh, false).is_none());
        drop(permits.pop());
        assert!(limiter.begin_handshake(fresh, false).is_some());
    }

    /// 回归：IPv4-mapped IPv6 必须按内嵌 IPv4 归一化后再聚合前缀与计数，
    /// 不能所有 mapped 地址共享 `::/64` 一个失败桶。
    #[test]
    fn ipv4_mapped_addresses_normalize_to_ipv4_buckets() {
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().expect("mapped IP");
        let embedded: IpAddr = "203.0.113.5".parse().expect("IPv4");
        assert_eq!(normalize_ip(mapped), embedded);
        assert_eq!(failure_prefix(mapped), failure_prefix(embedded));
        assert_eq!(
            failure_prefix(mapped),
            "203.0.113.0".parse::<IpAddr>().expect("网段")
        );

        let limiter = Arc::new(Limiter::new());
        for _ in 0..=(FAILURE_BURST as usize) {
            limiter.record_failure(mapped);
        }
        assert!(limiter.is_blocked(embedded));
        assert!(limiter.is_blocked(mapped));
        let other_net: IpAddr = "198.51.100.5".parse().expect("其它网段");
        assert!(!limiter.is_blocked(other_net));
        let other_mapped: IpAddr = "::ffff:198.51.100.5".parse().expect("其它 mapped");
        assert!(!limiter.is_blocked(other_mapped));

        // 每 IP 半开配额也按归一化后的地址共用。
        let fresh_mapped: IpAddr = "::ffff:192.0.2.9".parse().expect("mapped");
        let fresh_v4: IpAddr = "192.0.2.9".parse().expect("IPv4");
        let mut permits = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            permits.push(limiter.begin_handshake(fresh_mapped, false).expect("槽位"));
        }
        assert!(limiter.begin_handshake(fresh_v4, false).is_none());
        drop(permits);
        assert!(limiter.begin_handshake(fresh_v4, false).is_some());
    }
}
