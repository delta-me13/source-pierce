//! 透源协议核心（sans-IO）。
//!
//! 本 crate 只负责协议状态与字节编解码，**不做任何 I/O**：
//!
//! - 不依赖 Tokio / Compio，也不依赖 `std::net`；
//! - 输入是字节，输出是字节与事件，由 `srcp-transport` 的 driver 负责搬运；
//! - 同一份实现同时服务两个后端，并可在纯单元测试中驱动。
//!
//! # 当前范围（P0 骨架）
//!
//! - [`frame`]：10 字节帧头的类型、flags 与编解码；
//! - [`crypto`]：AEAD 参数常量；
//! - [`error`]：协议错误类型。
//!
//! 后续在 P0 内补齐：握手状态机（`handshake`）、AEAD 封装（`crypto::aead`）、
//! 流控（`flow`）与会话（`session`）。帧层只校验自身不变量；`flags.bit1`
//! 是否合法取决于传输（TCP/KCP 为 1，QUIC 为 0），由会话层判定。
//!
//! 设计依据见 `docs/adr/0011`、`0012`、`0013`、`0017` 与 `docs/protocol/wire-v1.md`。

#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;
pub mod frame;

pub use error::{Error, Result};
