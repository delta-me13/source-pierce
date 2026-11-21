# ADR-0003：分层架构与运行时抽象层

- 状态：已接受（`TunnelStream` 的具体形态由 [ADR-0017](0017-sans-io-core.md) 修正为“编译期选定的具体类型”）
- 落盘日期：2026-11-19
- 关联：ADR-0004、ADR-0017

## 决策

采用四层架构，并在“传输获取”与“上层帧逻辑”之间引入**运行时抽象层** `TunnelStream`。

```
应用隧道层（运行时无关）：帧协议 + stream_id 多路复用 + 目标路由
加密/压缩层（运行时无关）：zstd + AES-GCM / ChaCha20-Poly1305 + PSK
运行时抽象层：TunnelStream（双后端枚举分发）
运行时驱动层：Tokio Driver | Compio Driver
```

`TunnelStream` 定义：

```rust
pub enum TunnelStream {
    Tokio(Box<dyn AsyncReadWriteTokio + Unpin + Send>),
    Compio(Box<dyn AsyncReadWriteCompio + Unpin + Send>),
}
```

对外只暴露 `read` / `write_all` 等方法，上层帧逻辑完全不感知底层运行时。

> 注（ADR-0017/0019）：`TunnelStream` 已改为编译期选定的具体类型；图中的 PSK 已由“服务端身份签名 + 每客户端 token + 临时 X25519”取代，见 ADR-0011、ADR-0019。

## 理由

Tokio 的 readiness-based `AsyncRead`/`AsyncWrite` 与 Compio 的 completion-based trait 语义不同（buffer 所有权是否转移），无法直接统一；枚举分发是成本最低、边界最清晰的解法。每次 `read`/`write` 的 match 开销在隧道场景中可忽略。

## 后果

- 上层帧逻辑（帧头读写、加密帧写入）只调用 `TunnelStream` 的方法。
- Compio 的所有权转移语义被封装在 `read_into` / `write_all` 内部，对上层透明。
- `TunnelStream` 是唯一需要同时感知两种运行时的模块，需重点测试。

> **修正（ADR-0017）**：`Box<dyn AsyncReadWriteCompio + Unpin + Send>` 不成立——Compio 的 `AsyncRead` 带泛型 buffer 参数且官方标注 *not dyn compatible*，其 future 在 thread-per-core 模型下也不是 `Send`。**条件编译不能让这个 trait 变成 dyn-compatible，它只是让 `dyn` 不再必要**：每个构建用 `cfg` 只选一个后端的具体类型，`TunnelStream` 成为该类型的别名，后端在编译期固定、运行时不切换。详见 ADR-0017。

## 备选方案

`compio-compat` 的 `TokioAdapter` 桥接。因其定位是“Tokio 外壳 + Compio 驱动特定任务”，不适合作为全局统一抽象而否决；但保留为 QUIC 混合部署的增强选项。
