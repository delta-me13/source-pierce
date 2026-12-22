//! Tokio 后端。
//!
//! 只在本模块内出现 Tokio / quinn 类型；上层通过 [`crate`] 的重导出使用。

#[cfg(any(feature = "tcp", feature = "quic", feature = "kcp"))]
pub mod framed;
#[cfg(feature = "kcp")]
pub mod kcp;
pub mod net;
#[cfg(feature = "quic")]
pub mod quic;
pub mod tcp;

#[cfg(any(feature = "tcp", feature = "quic", feature = "kcp"))]
pub use framed::{FramedRead, FramedStream, FramedWrite};
#[cfg(feature = "kcp")]
pub use kcp::{
    KcpConnector, KcpInfo, KcpListener, KcpStream, bind_kcp_server, bind_kcp_server_with_admission,
};
pub use net::{Listener, Stream, accept, connect};
#[cfg(feature = "quic")]
pub use quic::{
    QuicClientOptions, QuicConnector, QuicIdentity, QuicInfo, QuicListener, QuicServerOptions,
    bind_quic_server, bind_quic_server_with, bind_quic_server_with_admission, connect_quic,
};
pub use tcp::spawn_connection;

/// 编译进来的后端名称，用于启动日志与 `--version`。
pub const BACKEND: &str = "tokio";
