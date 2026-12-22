//! Compio 后端的连接/监听器抽象：TCP 与 QUIC 的统一枚举。
//!
//! 与 Tokio 侧 [`super`] 同形：上层只看到 [`Stream`] / [`Listener`]，不出现
//! `compio_quic` 或 `compio::net` 具体类型。Compio 的读写缓冲按值传递，
//! 因此这里实现 compio 的 [`AsyncRead`] / [`AsyncWrite`]，帧层与运行时可以
//! 继续用 `read` / `write_all` / `read_exact` 等统一写法。

use std::io;
use std::net::SocketAddr;

use compio::BufResult;
use compio::buf::{IoBuf, IoBufMut};
use compio::io::{AsyncRead, AsyncWrite};
use compio::net::{TcpListener, TcpStream, ToSocketAddrsAsync};

use srcp_core::frame::Transport;

#[cfg(feature = "quic")]
use super::quic::{QuicInfo, QuicListener, QuicRead, QuicStream, QuicWrite};

/// 已建立的连接（TCP 或 QUIC 双向流）。
pub struct Stream {
    inner: StreamInner,
    peer: SocketAddr,
    local: SocketAddr,
    #[cfg(feature = "quic")]
    quic: Option<QuicInfo>,
}

enum StreamInner {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(QuicStream),
}

impl Stream {
    /// 包装一条 TCP 连接。
    pub fn tcp(stream: TcpStream, peer: SocketAddr, local: SocketAddr) -> Self {
        Self {
            inner: StreamInner::Tcp(stream),
            peer,
            local,
            #[cfg(feature = "quic")]
            quic: None,
        }
    }

    /// 包装一条 QUIC 连接上的双向流。
    #[cfg(feature = "quic")]
    pub fn quic(stream: QuicStream) -> Self {
        let peer = stream.peer_addr();
        let local = stream.local_addr();
        let quic = Some(stream.info().clone());
        Self {
            inner: StreamInner::Quic(stream),
            peer,
            local,
            quic,
        }
    }

    /// 建立一条 TCP 连接。
    pub async fn connect(addr: SocketAddr) -> io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        let local = stream.local_addr()?;
        Ok(Self::tcp(stream, addr, local))
    }

    /// 传输类型。
    pub fn transport(&self) -> Transport {
        match self.inner {
            StreamInner::Tcp(_) => Transport::Tcp,
            #[cfg(feature = "quic")]
            StreamInner::Quic(_) => Transport::Quic,
        }
    }

    /// 对端地址。
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// 本端地址。
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// QUIC 元数据；非 QUIC 返回 `None`。
    #[cfg(feature = "quic")]
    pub fn quic_info(&self) -> Option<&QuicInfo> {
        self.quic.as_ref()
    }

    /// 拆成读半端与写半端。
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        let peer = self.peer;
        let local = self.local;
        match self.inner {
            StreamInner::Tcp(stream) => {
                let (reader, writer) = stream.into_split();
                (
                    ReadHalf {
                        inner: ReadHalfInner::Tcp(reader),
                        peer,
                        local,
                    },
                    WriteHalf {
                        inner: WriteHalfInner::Tcp(writer),
                    },
                )
            }
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => {
                let (reader, writer) = stream.into_split();
                (
                    ReadHalf {
                        inner: ReadHalfInner::Quic(reader),
                        peer,
                        local,
                    },
                    WriteHalf {
                        inner: WriteHalfInner::Quic(writer),
                    },
                )
            }
        }
    }
}

impl AsyncRead for Stream {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.read(buf).await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.read(buf).await,
        }
    }
}

impl AsyncWrite for Stream {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.write(buf).await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.write(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.flush().await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.flush().await,
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.shutdown().await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.shutdown().await,
        }
    }
}

/// 读半端。
pub struct ReadHalf {
    inner: ReadHalfInner,
    peer: SocketAddr,
    local: SocketAddr,
}

enum ReadHalfInner {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(QuicRead),
}

impl ReadHalf {
    /// 对端地址。
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// 本端地址。
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl AsyncRead for ReadHalf {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        match &mut self.inner {
            ReadHalfInner::Tcp(stream) => stream.read(buf).await,
            #[cfg(feature = "quic")]
            ReadHalfInner::Quic(stream) => stream.read(buf).await,
        }
    }
}

/// 写半端。
pub struct WriteHalf {
    inner: WriteHalfInner,
}

enum WriteHalfInner {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(QuicWrite),
}

impl AsyncWrite for WriteHalf {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        match &mut self.inner {
            WriteHalfInner::Tcp(stream) => stream.write(buf).await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(stream) => stream.write(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            WriteHalfInner::Tcp(stream) => stream.flush().await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(stream) => stream.flush().await,
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match &mut self.inner {
            WriteHalfInner::Tcp(stream) => stream.shutdown().await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(stream) => stream.shutdown().await,
        }
    }
}

/// 监听器。
pub enum Listener {
    /// TCP 监听器。
    Tcp(TcpListener),
    /// QUIC 监听器。
    #[cfg(feature = "quic")]
    Quic(QuicListener),
}

impl Listener {
    /// 绑定 TCP 监听器（便捷入口，等价于 `Listener::Tcp(TcpListener::bind)`）。
    pub async fn bind(addr: impl ToSocketAddrsAsync) -> io::Result<Self> {
        Ok(Self::Tcp(TcpListener::bind(addr).await?))
    }

    /// 本端监听地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.local_addr(),
        }
    }
}

/// 接受一条新连接；返回流与对端地址。
pub async fn accept(listener: &Listener) -> io::Result<(Stream, SocketAddr)> {
    match listener {
        Listener::Tcp(listener) => {
            let (stream, peer) = listener.accept().await?;
            let local = stream.local_addr()?;
            Ok((Stream::tcp(stream, peer, local), peer))
        }
        #[cfg(feature = "quic")]
        Listener::Quic(listener) => {
            let stream = listener.accept().await?;
            let peer = stream.peer_addr();
            Ok((Stream::quic(stream), peer))
        }
    }
}

/// 建立一条 TCP 连接。
pub async fn connect(addr: SocketAddr) -> io::Result<Stream> {
    Stream::connect(addr).await
}
