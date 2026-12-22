//! 帧读写：在任意后端流（TCP 或 QUIC）上按 `srcp-core` 的帧格式收发。
//!
//! 帧边界由 [`FrameDecoder`] 处理；本模块只负责搬运字节。
//! 握手完成后可 `into_split`，把读缓冲一并交给读半端，避免首帧被吞掉。

use std::io;

use super::net::{ReadHalf, Stream, WriteHalf};
use srcp_core::frame::{Frame, FrameDecoder};

const READ_CHUNK: usize = 16 * 1024;

/// 未拆分的帧流，适合握手阶段。
pub struct FramedStream {
    stream: Stream,
    decoder: FrameDecoder,
}

impl FramedStream {
    /// 包装一条已建立的连接（TCP 或 QUIC）。
    pub fn new(stream: Stream) -> Self {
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

    /// 关闭写方向：QUIC 上先 finish 并等待对端确认，再关闭连接；
    /// 用于握手失败后确保 `HandshakeError` 等尾帧已送达再释放流。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.stream.shutdown().await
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
    pub fn into_inner(self) -> Stream {
        self.stream
    }
}

/// 帧读半端。
pub struct FramedRead {
    reader: ReadHalf,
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
    writer: WriteHalf,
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
    R: FrameSource,
{
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        if let Some(frame) = decoder
            .next(max_payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        {
            return Ok(frame);
        }

        let read = reader.read_chunk(&mut chunk).await?;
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
    W: FrameSink,
{
    let header = frame.header().to_bytes();
    writer.write_chunk(&header).await?;
    writer.write_chunk(frame.payload()).await?;
    Ok(())
}

/// 帧读取所需的字节来源。
pub trait FrameSource {
    /// 读取一段字节；返回 0 表示对端关闭。
    fn read_chunk<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

/// 帧写入所需的字节去向。
pub trait FrameSink {
    /// 写入一段字节。
    fn write_chunk<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;
}

impl FrameSource for Stream {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read(buf).await
    }
}

impl FrameSink for Stream {
    async fn write_chunk(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_all(buf).await
    }
}

impl FrameSource for ReadHalf {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read(buf).await
    }
}

impl FrameSink for WriteHalf {
    async fn write_chunk(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_all(buf).await
    }
}
