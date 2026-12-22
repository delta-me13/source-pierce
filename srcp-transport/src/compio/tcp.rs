//! Compio 后台任务派发。
//!
//! 连接/监听器类型已统一到 [`super::net`]；这里保留 `spawn_connection`，
//! 与 Tokio 侧同形且不加 `Send` 约束，符合 thread-per-core 模型。

use std::future::Future;

/// 把一条连接的任务交给 Compio 运行时。
pub fn spawn_connection<F>(future: F) -> compio::runtime::JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    compio::runtime::spawn(future)
}
