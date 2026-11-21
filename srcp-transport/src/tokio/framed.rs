//! Tokio TCP 上的帧读写。
//!
//! 帧边界由 `srcp-core` 的 [`FrameDecoder`] 处理；本模块只负责搬运字节。
//! 握手完成后可 `into_split`，把读缓冲一并交给读半端，避免首帧被吞掉。

use std::io;

use srcp_core::frame::{Frame, FrameDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const READ_CHUNK: usize = 16 * 1024;

/// 未拆分的帧流，适合握手阶段。
pub struct FramedStream {
    stream: TcpStream,
    decoder: FrameDecoder,
}

impl FramedStream {
    /// 包装一条已建立的 TCP 连接。
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(),
        }
    }

    /// 读取一个完整帧。
    pub async fn read_frame(&mut self, max_payload: u32) -> io::Result<Frame> {
        read_frame_impl(&mut self.stream, &mut self.decoder, max_payload).await
    }

    /// 写入一个完整帧。
    pub async fn write_frame(&mut self, frame: &Frame) -> io::Result<()> {
        write_frame_impl(&mut self.stream, frame).await
    }

    /// 拆成读半端与写半端，读缓冲保留在读半端。
    pub fn into_split(self) -> (FramedRead, FramedWrite) {
        let (reader, writer) = self.stream.into_split();
        (
            FramedRead {
                reader,
                decoder: self.decoder,
            },
            FramedWrite { writer },
        )
    }

    /// 取回底层流。
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }
}

/// 帧读半端。
pub struct FramedRead {
    reader: OwnedReadHalf,
    decoder: FrameDecoder,
}

impl FramedRead {
    /// 读取一个完整帧；对端在帧边界前关闭返回 `UnexpectedEof`。
    pub async fn read_frame(&mut self, max_payload: u32) -> io::Result<Frame> {
        read_frame_impl(&mut self.reader, &mut self.decoder, max_payload).await
    }
}

/// 帧写半端。
pub struct FramedWrite {
    writer: OwnedWriteHalf,
}

impl FramedWrite {
    /// 写入一个完整帧。
    pub async fn write_frame(&mut self, frame: &Frame) -> io::Result<()> {
        write_frame_impl(&mut self.writer, frame).await
    }

    /// 刷新底层写缓冲。
    pub async fn flush(&mut self) -> io::Result<()> {
        self.writer.flush().await
    }

    /// 关闭写方向。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }
}

async fn read_frame_impl<R>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
    max_payload: u32,
) -> io::Result<Frame>
where
    R: AsyncRead + Unpin,
{
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        if let Some(frame) = decoder
            .next(max_payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        {
            return Ok(frame);
        }

        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "对端在帧边界前关闭连接",
            ));
        }
        decoder.push(&chunk[..read]);
    }
}

async fn write_frame_impl<W>(writer: &mut W, frame: &Frame) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let header = frame.header().to_bytes();
    writer.write_all(&header).await?;
    writer.write_all(frame.payload()).await?;
    Ok(())
}
