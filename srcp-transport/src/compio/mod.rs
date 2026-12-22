//! Compio 后端。
//!
//! Compio 是 thread-per-core，future 不要求（也不保证）`Send`；
//! 本模块不引入任何跨线程约束。

#[cfg(any(feature = "tcp", feature = "quic"))]
pub mod framed;
#[cfg(any(feature = "tcp", feature = "quic"))]
pub mod net;
#[cfg(feature = "quic")]
pub mod quic;
pub mod support;
#[cfg(any(feature = "tcp", feature = "quic"))]
pub mod tcp;

#[cfg(any(feature = "tcp", feature = "quic"))]
pub use framed::{FramedRead, FramedStream, FramedWrite};
#[cfg(any(feature = "tcp", feature = "quic"))]
pub use net::{Listener, Stream, accept, connect};
#[cfg(feature = "quic")]
pub use quic::{
    QuicClientOptions, QuicConnector, QuicIdentity, QuicInfo, QuicListener, QuicServerOptions,
    bind_quic_server, bind_quic_server_with, bind_quic_server_with_admission, connect_quic,
};
pub use support::Notify;
pub use tcp::spawn_connection;

/// 编译进来的后端名称，用于启动日志与 `--version`。
pub const BACKEND: &str = "compio";
