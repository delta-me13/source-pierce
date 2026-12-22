//! KCP 参数类型。与运行时无关，因此即使未启用 `kcp` feature 也可被
//! 服务端/客户端配置层引用。

use std::io;
use std::time::Duration;

/// KCP 参数。MTU、窗口等需要两端一致或兼容；默认值已按隧道场景调优。
#[derive(Debug, Clone, Copy)]
pub struct KcpOptions {
    /// 单个 UDP 包的最大长度（含 KCP 头）。默认 1400。
    pub mtu: usize,
    /// 是否启用 nodelay（关闭延迟 ACK）。
    pub nodelay: bool,
    /// KCP 内部更新间隔，单位毫秒。
    pub interval: i32,
    /// 快速重传阈值；0 表示关闭。
    pub resend: i32,
    /// 是否关闭拥塞控制。默认关闭，弱网下建议保留拥塞控制。
    pub no_congestion: bool,
    /// 发送窗口（包数）。
    pub send_window: u16,
    /// 接收窗口（包数）；KCP 会把小于 128 的值提升到 128。
    pub receive_window: u16,
    /// 对端长时间没有任何包时关闭会话。
    pub session_timeout: Duration,
    /// 主动关闭后等待未确认数据发送/重传的最长时间。
    pub close_timeout: Duration,
    /// 测试专用：强制 `configure` 失败，验证会话任务启动失败时的容量清理
    /// （审计项 ③）。仅 test 构建存在，不进入公开 API。
    #[cfg(all(test, feature = "kcp"))]
    pub(crate) force_configure_error: bool,
}

impl Default for KcpOptions {
    fn default() -> Self {
        Self {
            mtu: 1400,
            nodelay: true,
            interval: 10,
            resend: 2,
            no_congestion: false,
            send_window: 256,
            receive_window: 256,
            session_timeout: Duration::from_secs(180),
            close_timeout: Duration::from_secs(5),
            #[cfg(all(test, feature = "kcp"))]
            force_configure_error: false,
        }
    }
}

impl KcpOptions {
    /// 校验参数范围，避免 `kcp` 状态机内部断言或静默截断。
    pub fn validate(&self) -> io::Result<()> {
        if !(576..=1500).contains(&self.mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP mtu 必须在 576..=1500 之间",
            ));
        }
        if !(10..=1000).contains(&self.interval) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP interval 必须在 10..=1000 ms 之间",
            ));
        }
        if !(0..=100).contains(&self.resend) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP resend 必须在 0..=100 之间",
            ));
        }
        if self.send_window == 0 || self.receive_window == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP 窗口不能为 0",
            ));
        }
        if self.session_timeout < Duration::from_secs(10)
            || self.session_timeout > Duration::from_secs(3600)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP session_timeout 必须在 10..=3600 s 之间",
            ));
        }
        if self.close_timeout < Duration::from_secs(1)
            || self.close_timeout > Duration::from_secs(60)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP close_timeout 必须在 1..=60 s 之间",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "kcp")]
    pub(crate) fn configure<W: io::Write>(&self, kcp: &mut kcp::Kcp<W>) -> io::Result<()> {
        #[cfg(test)]
        {
            if self.force_configure_error {
                return Err(io::Error::other("测试：强制 configure 失败"));
            }
        }
        kcp.set_mtu(self.mtu)?;
        kcp.set_nodelay(self.nodelay, self.interval, self.resend, self.no_congestion);
        kcp.set_wndsize(self.send_window, self.receive_window);
        kcp.set_rx_minrto(30);
        kcp.set_maximum_resend_times(12);
        Ok(())
    }
}

/// 服务端 KCP 监听参数。
#[derive(Debug, Clone, Copy)]
pub struct KcpServerOptions {
    /// 协议参数。
    pub kcp: KcpOptions,
    /// 全局同时存在的会话上限。
    pub max_sessions: usize,
    /// 单个 IP 同时存在的会话上限。
    pub max_sessions_per_ip: usize,
    /// accept 队列容量。
    pub accept_backlog: usize,
    /// 是否启用无状态 cookie 可达性预认证（ADR-0021）。
    ///
    /// 传输层默认**关闭**（opt-in）；服务端配置默认开启。关闭时维持止血版行为
    /// （首包即建会话），开启时首包只回 cookie 挑战、验证通过后才建会话。
    pub cookie: bool,
    /// cookie 有效期；仅在 `cookie` 开启时使用。
    pub cookie_ttl: Duration,
    /// cookie 密钥轮换周期（ADR-0021 Q3，默认 5 min）；服务端同时持有
    /// 「当前 + 上一把」覆盖轮换窗口。生产用默认值；测试可缩短以验证
    /// 轮换边界行为。
    pub cookie_rotation: Duration,
}

impl Default for KcpServerOptions {
    fn default() -> Self {
        Self {
            kcp: KcpOptions::default(),
            max_sessions: 4096,
            max_sessions_per_ip: 64,
            accept_backlog: 256,
            cookie: false,
            cookie_ttl: Duration::from_secs(30),
            cookie_rotation: Duration::from_secs(300),
        }
    }
}
