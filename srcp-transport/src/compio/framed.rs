//! Compio 的帧读写：在 TCP 或 QUIC 流上按 `srcp-core` 的帧格式收发。
//!
//! 与 Tokio 侧同形（`FramedStream` / `FramedRead` / `FramedWrite`），但适配
//! Compio 的两点差异：
//!
//! - buffer 按值传递（`IoBufMut` / `IoBuf` 要求 `'static`），读循环用堆上
//!   `Vec` 并在 `BufResult` 中取回；写循环把帧头与 payload 拷入一个
//!   `Vec<u8>` 一次写出；
//! - future 不要求 `Send`，因此不设置任何跨线程约束。

use std::io;

use compio::BufResult;
use compio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use srcp_core::frame::{Frame, FrameDecoder, HEADER_LEN};

use super::net::{ReadHalf, Stream, WriteHalf};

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
    R: AsyncRead,
{
    // 堆上缓冲：future 只持有 Vec 指针，避免大数组进入 async 状态机撑爆栈。
    let mut chunk: Vec<u8> = vec![0; READ_CHUNK];
    loop {
        if let Some(frame) = decoder
            .next(max_payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        {
            return Ok(frame);
        }

        let BufResult(result, buf) = reader.read(chunk).await;
        let read = result?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "对端在帧边界前关闭连接",
            ));
        }
        decoder.push(&buf[..read]);
        chunk = buf;
    }
}

async fn write_frame_impl<W>(writer: &mut W, frame: &Frame) -> io::Result<()>
where
    W: AsyncWrite,
{
    let mut buf = Vec::with_capacity(HEADER_LEN + frame.payload().len());
    buf.extend_from_slice(&frame.header().to_bytes());
    buf.extend_from_slice(frame.payload());
    let BufResult(result, _buf) = writer.write_all(buf).await;
    result
}
