//! Compio 后端。
//!
//! Compio 是 thread-per-core，future 不要求（也不保证）`Send`；
//! 本模块不引入任何跨线程约束。

#[cfg(feature = "tcp")]
pub mod tcp;

#[cfg(feature = "tcp")]
pub mod framed;

pub mod support;

#[cfg(feature = "tcp")]
pub use framed::{FramedRead, FramedStream, FramedWrite};
pub use support::Notify;
#[cfg(feature = "tcp")]
pub use tcp::{Listener, Stream, accept, connect, spawn_connection};

/// 编译进来的后端名称，用于启动日志与 `--version`。
pub const BACKEND: &str = "compio";
