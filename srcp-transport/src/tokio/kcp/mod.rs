//! Tokio KCP 传输：`kcp` crate 提供 sans-IO 状态机，本模块负责 UDP
//! 多路复用、会话生命周期与异步读写。
//!
//! 设计要点（ADR-0020）：
//!
//! - 服务端与客户端各自只绑一个 UDP socket，按 `(peer, conv)` 路由；
//! - 一条 `KcpStream` = 一个 conv，控制连接和数据连接共用同一个 socket；
//! - `kcp` crate 没有任何 CRC/校验和（标准 KCP 协议本身也无完整性机制），
//!   伪造与损坏包只被应用层 AEAD/握手签名拒绝；
//! - 新会话必须由首个 `PUSH(sn=0)` 包触发，并经过预认证与容量检查。

mod mux;
mod session;
mod stream;
#[cfg(test)]
mod tests;

pub use mux::{KcpConnector, KcpListener, bind_kcp_server, bind_kcp_server_with_admission};
pub use stream::{KcpInfo, KcpStream};

pub use crate::kcp_options::{KcpOptions, KcpServerOptions};

/// 当前毫秒时间戳；KCP 内部使用 `u32` 并且允许回绕。
pub(crate) fn now_millis() -> u32 {
    now_millis_u64() as u32
}

pub(crate) fn now_millis_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
