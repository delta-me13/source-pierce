//! 与后端无关的连接/监听器抽象：TCP、KCP 与 QUIC 的具体枚举。
//!
//! 上层只看到 [`Stream`] / [`Listener`]，不出现 `quinn` 或 `tokio::net` 类型；
//! 换 Compio 后端时只需替换本模块的实现。

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "kcp")]
use tokio::io::{ReadHalf as TokioReadHalf, WriteHalf as TokioWriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use srcp_core::frame::Transport;

#[cfg(feature = "kcp")]
use super::kcp::{KcpInfo, KcpListener, KcpStream};
#[cfg(feature = "quic")]
use super::quic::{QuicInfo, QuicListener, QuicRead, QuicStream, QuicWrite};

/// 已建立的连接。
pub struct Stream {
    inner: StreamInner,
    peer: SocketAddr,
    local: SocketAddr,
    #[cfg(feature = "quic")]
    quic: Option<QuicInfo>,
    #[cfg(feature = "kcp")]
    kcp: Option<KcpInfo>,
}

enum StreamInner {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(QuicStream),
    #[cfg(feature = "kcp")]
    Kcp(KcpStream),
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
            #[cfg(feature = "kcp")]
            kcp: None,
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
            #[cfg(feature = "kcp")]
            kcp: None,
        }
    }

    /// 包装一条 KCP 连接。
    #[cfg(feature = "kcp")]
    pub fn kcp(stream: KcpStream) -> Self {
        let peer = stream.peer_addr();
        let local = stream.local_addr();
        let kcp = Some(stream.info());
        Self {
            inner: StreamInner::Kcp(stream),
            peer,
            local,
            #[cfg(feature = "quic")]
            quic: None,
            kcp,
        }
    }

    /// 传输类型。
    pub fn transport(&self) -> Transport {
        match self.inner {
            StreamInner::Tcp(_) => Transport::Tcp,
            #[cfg(feature = "quic")]
            StreamInner::Quic(_) => Transport::Quic,
            #[cfg(feature = "kcp")]
            StreamInner::Kcp(_) => Transport::Kcp,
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

    /// KCP 元数据；非 KCP 返回 `None`。
    #[cfg(feature = "kcp")]
    pub fn kcp_info(&self) -> Option<&KcpInfo> {
        self.kcp.as_ref()
    }

    /// 读取一段字节。
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.read(buf).await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.read(buf).await,
            #[cfg(feature = "kcp")]
            StreamInner::Kcp(stream) => stream.read(buf).await,
        }
    }

    /// 写入全部字节。
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.write_all(buf).await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.write_all(buf).await,
            #[cfg(feature = "kcp")]
            StreamInner::Kcp(stream) => stream.write_all(buf).await,
        }
    }

    /// 关闭写方向（用于握手失败后发送完最后一帧再关闭，避免丢弃尾帧）。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        match &mut self.inner {
            StreamInner::Tcp(stream) => stream.shutdown().await,
            #[cfg(feature = "quic")]
            StreamInner::Quic(stream) => stream.shutdown().await,
            #[cfg(feature = "kcp")]
            StreamInner::Kcp(stream) => stream.shutdown().await,
        }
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
            #[cfg(feature = "kcp")]
            StreamInner::Kcp(stream) => {
                let (reader, writer) = tokio::io::split(stream);
                (
                    ReadHalf {
                        inner: ReadHalfInner::Kcp(reader),
                        peer,
                        local,
                    },
                    WriteHalf {
                        inner: WriteHalfInner::Kcp(writer),
                    },
                )
            }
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
    Tcp(OwnedReadHalf),
    #[cfg(feature = "quic")]
    Quic(QuicRead),
    #[cfg(feature = "kcp")]
    Kcp(TokioReadHalf<KcpStream>),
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

    /// 读取一段字节；0 表示对端关闭。
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            ReadHalfInner::Tcp(reader) => reader.read(buf).await,
            #[cfg(feature = "quic")]
            ReadHalfInner::Quic(reader) => reader.read(buf).await,
            #[cfg(feature = "kcp")]
            ReadHalfInner::Kcp(reader) => reader.read(buf).await,
        }
    }
}

/// 写半端。
pub struct WriteHalf {
    inner: WriteHalfInner,
}

enum WriteHalfInner {
    Tcp(OwnedWriteHalf),
    #[cfg(feature = "quic")]
    Quic(QuicWrite),
    #[cfg(feature = "kcp")]
    Kcp(TokioWriteHalf<KcpStream>),
}

impl WriteHalf {
    /// 写入全部字节。
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match &mut self.inner {
            WriteHalfInner::Tcp(writer) => writer.write_all(buf).await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(writer) => writer.write_all(buf).await,
            #[cfg(feature = "kcp")]
            WriteHalfInner::Kcp(writer) => writer.write_all(buf).await,
        }
    }

    /// 刷新底层写缓冲。
    pub async fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            WriteHalfInner::Tcp(writer) => writer.flush().await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(writer) => writer.flush().await,
            #[cfg(feature = "kcp")]
            WriteHalfInner::Kcp(writer) => writer.flush().await,
        }
    }

    /// 关闭写方向。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        match &mut self.inner {
            WriteHalfInner::Tcp(writer) => writer.shutdown().await,
            #[cfg(feature = "quic")]
            WriteHalfInner::Quic(writer) => writer.shutdown().await,
            #[cfg(feature = "kcp")]
            WriteHalfInner::Kcp(writer) => writer.shutdown().await,
        }
    }
}

/// 监听器。
pub enum Listener {
    /// TCP 监听器。
    Tcp(tokio::net::TcpListener),
    /// QUIC 监听器。
    #[cfg(feature = "quic")]
    Quic(QuicListener),
    /// KCP 监听器。
    #[cfg(feature = "kcp")]
    Kcp(KcpListener),
}

impl Listener {
    /// 本端监听地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.local_addr(),
            #[cfg(feature = "kcp")]
            Self::Kcp(listener) => listener.local_addr(),
        }
    }

    /// 接受一条新连接。
    pub async fn accept(&mut self) -> io::Result<Stream> {
        match self {
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept().await?;
                let local = stream.local_addr()?;
                Ok(Stream::tcp(stream, peer, local))
            }
            #[cfg(feature = "quic")]
            Self::Quic(listener) => Ok(Stream::quic(listener.accept().await?)),
            #[cfg(feature = "kcp")]
            Self::Kcp(listener) => {
                let (stream, _peer) = listener.accept().await?;
                Ok(Stream::kcp(stream))
            }
        }
    }
}

/// 接受一条新连接。
pub async fn accept(listener: &mut Listener) -> io::Result<Stream> {
    listener.accept().await
}

/// 建立一条 TCP 连接。
pub async fn connect(addr: SocketAddr) -> io::Result<Stream> {
    let stream = TcpStream::connect(addr).await?;
    let local = stream.local_addr()?;
    Ok(Stream::tcp(stream, addr, local))
}
