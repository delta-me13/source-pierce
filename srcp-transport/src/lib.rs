//! 传输层：编译期选择后端，并提供具体的套接字类型。
//!
//! 按 ADR-0017：
//!
//! - `tokio-backend` 与 `compio-backend` **互斥**，同时启用或都不启用都是编译错误；
//! - 每个后端暴露同形的 [`Stream`] / [`Listener`] / [`connect`] / [`accept`] /
//!   [`spawn_connection`]；
//! - [`TunnelStream`] 是当前后端的具体类型别名，不是 `dyn`，也没有 `Send` 约束；
//! - 换后端 = 换二进制，运行时不切换。

#![forbid(unsafe_code)]

#[cfg(all(feature = "tokio-backend", feature = "compio-backend"))]
compile_error!("srcp-transport: tokio-backend 与 compio-backend 互斥，只能启用一个");

#[cfg(not(any(feature = "tokio-backend", feature = "compio-backend")))]
compile_error!("srcp-transport: 必须启用 tokio-backend 或 compio-backend 之一");

#[cfg(not(any(feature = "tcp", feature = "quic", feature = "kcp")))]
compile_error!("srcp-transport: 至少启用 tcp、quic 或 kcp 传输");

#[cfg(all(feature = "quic", feature = "compio-backend"))]
compile_error!("srcp-transport: quic 目前只接入了 tokio-backend（P3）");

#[cfg(all(feature = "kcp", feature = "compio-backend"))]
compile_error!("srcp-transport: kcp 目前只接入了 tokio-backend（P4）");

#[path = "kcp_options.rs"]
mod kcp_options;
pub use kcp_options::{KcpOptions, KcpServerOptions};

#[cfg(feature = "tokio-backend")]
#[path = "tokio/mod.rs"]
mod backend;

#[cfg(all(not(feature = "tokio-backend"), feature = "compio-backend"))]
#[path = "compio/mod.rs"]
mod backend;

#[cfg(any(feature = "tokio-backend", feature = "compio-backend"))]
pub use backend::BACKEND;

#[cfg(feature = "compio-backend")]
pub use backend::Notify;
#[cfg(feature = "tokio-backend")]
pub use backend::{FramedRead, FramedStream, FramedWrite};
#[cfg(all(feature = "compio-backend", feature = "tcp"))]
pub use backend::{FramedRead, FramedStream, FramedWrite};
#[cfg(feature = "kcp")]
pub use backend::{
    KcpConnector, KcpInfo, KcpListener, KcpStream, bind_kcp_server, bind_kcp_server_with_admission,
};
#[cfg(all(
    any(feature = "tcp", feature = "quic", feature = "kcp"),
    any(feature = "tokio-backend", feature = "compio-backend")
))]
pub use backend::{Listener, Stream, accept, connect, spawn_connection};
#[cfg(feature = "quic")]
pub use backend::{
    QuicClientOptions, QuicConnector, QuicIdentity, QuicListener, QuicServerOptions,
    bind_quic_server, bind_quic_server_with, bind_quic_server_with_admission, connect_quic,
};

/// 当前后端的具体流类型。
///
/// 上层用它做泛型单态化；不要在这里引入 `Box<dyn ...>`。
#[cfg(all(
    any(feature = "tcp", feature = "quic", feature = "kcp"),
    any(feature = "tokio-backend", feature = "compio-backend")
))]
pub type TunnelStream = Stream;
