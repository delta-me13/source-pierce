//! Tokio 后端。
//!
//! 只在本模块内出现 Tokio 类型；上层通过 [`crate`] 的重导出使用。

#[cfg(feature = "tcp")]
pub mod framed;
#[cfg(feature = "tcp")]
pub mod tcp;

#[cfg(feature = "tcp")]
pub use framed::{FramedRead, FramedStream, FramedWrite};
pub use tcp::{Listener, Stream, accept, connect, spawn_connection};

/// 编译进来的后端名称，用于启动日志与 `--version`。
pub const BACKEND: &str = "tokio";
