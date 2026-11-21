//! Compio 的 TCP 传输。
//!
//! 骨架阶段直接复用 `compio::net::TcpStream`；与 Tokio 侧保持同形接口。
//! `spawn_connection` 刻意不加 `Send` 约束，符合 thread-per-core 模型。

use std::future::Future;
use std::io;
use std::net::SocketAddr;

/// 监听器。
pub use compio::net::TcpListener as Listener;
/// 已建立的 TCP 流。
pub use compio::net::TcpStream as Stream;

/// 连接对端。
pub async fn connect(addr: SocketAddr) -> io::Result<Stream> {
    Stream::connect(addr).await
}

/// 接受一条新连接。
pub async fn accept(listener: &Listener) -> io::Result<(Stream, SocketAddr)> {
    listener.accept().await
}

/// 把一条连接的任务交给 Compio 运行时。
pub fn spawn_connection<F>(future: F) -> compio::runtime::JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    compio::runtime::spawn(future)
}
