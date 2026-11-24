//! 透源协议核心（sans-IO）。
//!
//! 本 crate 只负责协议状态与字节编解码，**不做任何 I/O**：
//!
//! - 不依赖 Tokio / Compio，也不依赖 `std::net` 的异步 API；
//! - 输入是字节，输出是字节与事件，由 `srcp-transport` 的 driver 负责搬运；
//! - 同一份实现同时服务两个后端，并可在纯单元测试中驱动。
//!
//! # P0 范围
//!
//! - [`frame`]：10 字节帧头、流式解码、帧归属与 flags 语义校验；
//! - [`wire`]：状态码、能力位、地址、字符串与整数读写；
//! - [`crypto`]：身份签名、token、X25519、HKDF、AEAD 与重密钥；
//! - [`handshake`]：Hello/HelloAck/Auth/AuthAck 状态机与 HandshakeError；
//! - [`compression`]：zstd 有界压缩与解压；
//! - [`flow`]：流级/连接级窗口与流状态；
//! - [`udp`]：`Datagram` 分片与按流重组。
//!
//! 设计依据见 `docs/adr/0011`、`0012`、`0013`、`0017` 与 `docs/protocol/wire-v1.md`。

#![forbid(unsafe_code)]

pub mod compression;
pub mod crypto;
pub mod error;
pub mod flow;
pub mod frame;
pub mod handshake;
pub mod session;
pub mod udp;
pub mod wire;

pub use error::{Error, Result};
