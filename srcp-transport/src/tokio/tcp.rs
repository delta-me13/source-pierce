//! Tokio 后端通用工具。
//!
//! 具体的连接类型见 [`crate::Stream`] 与 [`crate::Listener`]。

use std::future::Future;

/// 把一条连接的任务交给 Tokio 运行时。
pub fn spawn_connection<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(future)
}
