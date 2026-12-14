use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::Receiver;

use super::session::KcpSession;

/// 一条 KCP 连接的标识信息，用于日志与排障。
#[derive(Debug, Clone)]
pub struct KcpInfo {
    /// 会话 conv。
    pub conv: u32,
    /// 对端 UDP 地址。
    pub peer: SocketAddr,
    /// 本端 UDP 地址。
    pub local: SocketAddr,
}

/// 一条 KCP 连接；控制连接与数据连接各一个 conv，可共用同一 UDP socket。
pub struct KcpStream {
    session: Arc<KcpSession>,
    recv_rx: Receiver<Vec<u8>>,
    buffer: Vec<u8>,
    position: usize,
}

impl KcpStream {
    pub(crate) fn new(session: Arc<KcpSession>) -> Self {
        let recv_rx = session
            .take_data_rx()
            .expect("KCP 会话的接收通道只能被取走一次");
        Self {
            session,
            recv_rx,
            buffer: Vec::new(),
            position: 0,
        }
    }

    /// 连接信息。
    pub fn info(&self) -> KcpInfo {
        KcpInfo {
            conv: self.session.conv,
            peer: self.session.peer,
            local: self.session.local,
        }
    }

    /// 对端地址。
    pub fn peer_addr(&self) -> SocketAddr {
        self.session.peer
    }

    /// 本端地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.session.local
    }

    /// conv。
    pub fn conv(&self) -> u32 {
        self.session.conv
    }

    /// 接收通道当前可用槽位；测试用于断言背压生效。
    #[cfg(test)]
    pub(crate) fn data_queue_capacity(&self) -> usize {
        self.session.data_queue_capacity()
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.buffer.len() {
            let available = &self.buffer[self.position..];
            let copy = available.len().min(buf.remaining());
            buf.put_slice(&available[..copy]);
            self.position += copy;
            return Poll::Ready(Ok(()));
        }

        // 先登记读唤醒再查询通道：会话关闭时 finish/close_now 会唤醒读取者，
        // 配合下方 `Pending if closed` 分支返回 EOF（0 字节），避免永久挂起。
        self.session.register_read_waker(cx);
        match self.recv_rx.poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                self.buffer = data;
                self.position = 0;
                let available = &self.buffer[..];
                let copy = available.len().min(buf.remaining());
                buf.put_slice(&available[..copy]);
                self.position = copy;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending if self.session.is_closed() => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.session.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.request_flush();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.shutdown();
        Poll::Ready(Ok(()))
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.session.close();
    }
}
