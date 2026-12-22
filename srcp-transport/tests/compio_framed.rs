//! Compio 帧层测试：write_frame / read_frame / into_split / 全双工与粘拆包。
//!
//! 只在 `compio-backend + tcp` 下编译运行：
//! `cargo test -p srcp-transport --no-default-features --features compio-backend,tcp`

#![cfg(all(feature = "compio-backend", feature = "tcp"))]

use compio::io::AsyncWriteExt;
use compio::net::TcpListener;
use compio::runtime::Runtime;
use srcp_core::frame::FrameType;
use srcp_core::session::{Ping, data_frame};
use srcp_transport::{FramedStream, Stream};

const MAX_PAYLOAD: u32 = 64 * 1024;

#[test]
fn framed_roundtrip_with_split() {
    let runtime = Runtime::new().unwrap();
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = compio::runtime::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let local = stream.local_addr().unwrap();
            let mut framed = FramedStream::new(Stream::tcp(stream, peer, local));
            let hello = framed.read_frame(MAX_PAYLOAD).await.unwrap();
            assert_eq!(hello.payload(), b"hello");
            assert_eq!(hello.stream_id(), 7);

            let (mut read, mut write) = framed.into_split();
            write
                .write_frame(&data_frame(7, b"world").unwrap())
                .await
                .unwrap();
            let done = read.read_frame(MAX_PAYLOAD).await.unwrap();
            assert_eq!(done.payload(), b"done");
        });

        let stream = Stream::connect(addr).await.unwrap();
        let mut framed = FramedStream::new(stream);
        framed
            .write_frame(&data_frame(7, b"hello").unwrap())
            .await
            .unwrap();

        let (mut read, mut write) = framed.into_split();
        let world = read.read_frame(MAX_PAYLOAD).await.unwrap();
        assert_eq!(world.payload(), b"world");
        write
            .write_frame(&data_frame(7, b"done").unwrap())
            .await
            .unwrap();

        server.await.unwrap();
    });
}

/// 回归：大量连续小帧（可能粘包）与超过单次内部读取块（16 KiB）的大帧
/// 都能按边界无损往返；拆成读写半端后还可继续双向收发。
#[test]
fn framed_streams_many_small_and_large_frames_in_order() {
    let runtime = Runtime::new().unwrap();
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        const SMALL: usize = 512;
        const BIG: usize = 48 * 1024;
        let server = compio::runtime::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let local = stream.local_addr().unwrap();
            let mut framed = FramedStream::new(Stream::tcp(stream, peer, local));
            for index in 0..SMALL {
                let frame = framed.read_frame(MAX_PAYLOAD).await.unwrap();
                assert_eq!(frame.stream_id(), 1 + index as u32);
                let expected = vec![(index % 251) as u8; index + 1];
                assert_eq!(frame.payload(), expected.as_slice(), "小帧 {index}");
            }
            let large = framed.read_frame(MAX_PAYLOAD).await.unwrap();
            assert_eq!(large.stream_id(), 9001);
            assert_eq!(large.payload().len(), BIG);
            assert!(
                large
                    .payload()
                    .iter()
                    .enumerate()
                    .all(|(i, byte)| *byte == (i % 253) as u8)
            );

            let (mut read, mut write) = framed.into_split();
            for index in 0..32u8 {
                let ping = Ping {
                    token: u64::from(index),
                }
                .to_frame(FrameType::Ping)
                .unwrap();
                write.write_frame(&ping).await.unwrap();
            }
            for index in 0..32u8 {
                let frame = read.read_frame(MAX_PAYLOAD).await.unwrap();
                assert_eq!(frame.frame_type(), FrameType::Ping);
                assert_eq!(
                    Ping::decode(frame.payload()).unwrap().token,
                    u64::from(index)
                );
            }
        });

        let stream = Stream::connect(addr).await.unwrap();
        let mut framed = FramedStream::new(stream);
        for index in 0..SMALL {
            let payload = vec![(index % 251) as u8; index + 1];
            framed
                .write_frame(&data_frame(1 + index as u32, &payload).unwrap())
                .await
                .unwrap();
        }
        let big: Vec<u8> = (0..BIG).map(|i| (i % 253) as u8).collect();
        framed
            .write_frame(&data_frame(9001, &big).unwrap())
            .await
            .unwrap();

        let (mut read, mut write) = framed.into_split();
        for index in 0..32u8 {
            let frame = read.read_frame(MAX_PAYLOAD).await.unwrap();
            assert_eq!(frame.frame_type(), FrameType::Ping);
            assert_eq!(
                Ping::decode(frame.payload()).unwrap().token,
                u64::from(index)
            );
            let ping = Ping {
                token: u64::from(index),
            }
            .to_frame(FrameType::Ping)
            .unwrap();
            write.write_frame(&ping).await.unwrap();
        }
        server.await.unwrap();
    });
}

/// 回归：对端在一次底层写入中拼入多个帧（粘包）时，解码器必须逐帧拆出，
/// 且后续新到的帧不能丢失。
#[test]
fn multiple_frames_in_one_write_are_split_on_read() {
    let runtime = Runtime::new().unwrap();
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = compio::runtime::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let local = stream.local_addr().unwrap();
            let mut framed = FramedStream::new(Stream::tcp(stream, peer, local));
            for index in 0..4u32 {
                let frame = framed.read_frame(MAX_PAYLOAD).await.unwrap();
                assert_eq!(frame.stream_id(), index + 1);
                assert_eq!(frame.payload(), format!("part-{index}").as_bytes());
            }
            // 粘包拆完后，再读一个独立写入的帧。
            let last = framed.read_frame(MAX_PAYLOAD).await.unwrap();
            assert_eq!(last.stream_id(), 99);
            assert_eq!(last.payload(), b"tail");
        });

        let mut stream = Stream::connect(addr).await.unwrap();
        let mut wire = Vec::new();
        for index in 0..4u32 {
            wire.extend_from_slice(
                &data_frame(index + 1, format!("part-{index}").as_bytes())
                    .unwrap()
                    .encode(),
            );
        }
        // 一次 write_all 送出 4 个帧，制造粘包。
        let compio::BufResult(result, _) = stream.write_all(wire).await;
        result.unwrap();
        let compio::BufResult(result, _) = stream
            .write_all(data_frame(99, b"tail").unwrap().encode())
            .await;
        result.unwrap();
        server.await.unwrap();
    });
}
