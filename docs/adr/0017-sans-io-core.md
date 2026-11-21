# ADR-0017：编译期选择后端与具体化 TunnelStream（修正 ADR-0003）

- 状态：已接受（2026-11-20 决策：`cfg` 单态化、后端编译期互斥、运行时不切换）
- 日期：2026-11-19（2026-11-20 修订）
- 关联：ADR-0002、ADR-0003、ADR-0004、ADR-0011

## 背景

ADR-0003 的抽象是：

```rust
pub enum TunnelStream {
    Tokio(Box<dyn AsyncReadWriteTokio + Unpin + Send>),
    Compio(Box<dyn AsyncReadWriteCompio + Unpin + Send>),
}
```

这个写法编译不过，原因不是风格：

- Compio 的 `AsyncRead` 是 `async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B>`，方法带泛型参数，官方标注 **not dyn compatible**；`Box<dyn ...>` 无法成立。
- Compio 是 thread-per-core，future 不满足 `Send`，`+ Send` 约束与运行时模型冲突。

**条件编译不能让 Compio 的泛型 trait 变成 dyn-compatible**；它能做的是让 `dyn` 不再必要：每个构建只保留一个后端的具体类型，泛型在编译期单态化。后端因此在编译期固定，运行时不切换。

## 决策

1. **后端在编译期二选一**：`tokio-backend` 与 `compio-backend` **互斥**；同时启用或都不启用直接 `compile_error!`：

   ```rust
   #[cfg(all(feature = "tokio-backend", feature = "compio-backend"))]
   compile_error!("srcp: 只能选择一个后端");
   #[cfg(not(any(feature = "tokio-backend", feature = "compio-backend")))]
   compile_error!("srcp: 必须选择一个后端");
   ```

2. **`TunnelStream` 是具体类型，不是 trait object**。`srcp-transport` 下按后端分目录，各自暴露同名的最小接口（`Stream`、`Listener`、`connect`、`accept`、`spawn_connection`），再用 `cfg` 选一个模块：

   ```rust
   #[cfg(feature = "tokio-backend")]
   #[path = "tokio/mod.rs"]
   mod backend;
   #[cfg(all(not(feature = "tokio-backend"), feature = "compio-backend"))]
   #[path = "compio/mod.rs"]
   mod backend;

   pub type TunnelStream = backend::Stream;
   pub use backend::{accept, connect, spawn_connection};
   ```

   两个 `mod backend` 用 `cfg` 互斥，避免“同时启用”时出现重复模块定义；`compile_error!` 负责给出清晰报错。上层（server/client）源码不变，但每个构建只针对一个具体类型编译；没有 vtable、没有 `Box<dyn>`、不需要 `Send` 约束。

3. **`srcp-core` 仍是 sans-IO**：`Session` 负责握手、AEAD、帧编解码、流控；`srcp-transport` 的 driver 只做 `read → session.feed` 与 `session.encode → write`。sans-IO 与“编译期选后端”并不冲突：前者保证协议逻辑可单测，后者保证 I/O 零动态派发。

4. **运行时不切换后端**：配置里没有 `backend` 字段；出现该字段即启动失败。启动日志打印编译进来的后端（`tokio` / `compio`）。同一份配置可以在两种构建上运行，但换后端必须换二进制。

5. **一个二进制 = 一个后端**：不支持“同一进程内 TCP 走 Tokio、QUIC 走 Compio”。需要两种后端时，构建两个二进制/两个发布包，分别部署或分别测试。若未来确实要在单进程混合，必须新开 ADR，而不是偷偷启用两个 feature。

6. **`compio-compat` 的 `TokioAdapter` 不再作为混合部署方案**：它要求同一二进制同时包含 Tokio 与 Compio，违反第 1 条；仅作为实验分支保留，不进入主架构。

7. **测试矩阵**：CI 分别构建 `tokio-backend` 与 `compio-backend` 两套；跨后端互通测试用两个进程（两个二进制）完成，而不是一个进程内切换。

## 理由

- 单态化是零成本抽象：每个后端的具体类型在编译期确定，读写调用直接内联，没有动态派发与堆分配。
- 互斥 feature 把“选错后端”从运行期错误变成编译期错误，部署时不会出现“配置写了 compio、二进制却是 tokio”的静默降级。
- 保留 `TunnelStream` 这个名字，上层代码的写法与 ADR-0003 一致；变的只是它是具体类型而非 trait object。
- sans-IO 边界让协议逻辑（最需要测试的部分）与 I/O 解耦；两个后端共用同一份经过 fuzz 的 `Session`。

## 后果

- **发布物翻倍**：`srcp-server`、`srcp-client` 各需要 tokio / compio 两个构建，命名与打包脚本要区分（如 `srcp-server-tokio`、`srcp-server-compio`）。
- 同一份配置只能绑定一个后端；文档需写明“换后端 = 换二进制”，配置里不要出现 `backend`。
- 无法在一个进程内做 Tokio vs Compio 的 A/B 对比；对比要用两个进程或两台机器。
- `srcp-transport` 的两个模块必须保持接口形状一致；建议用一个仅编译期使用的 `#[cfg(test)]` 形状测试（或一个非 dyn 的 trait）约束两边签名，避免漂移。
- Compio 的 `!Send` 不再需要跨线程传递连接；每连接绑定其创建线程，符合 thread-per-core。
- 若未来需要单进程混合后端，代价是重新引入枚举分发/动态派发，必须单独立项。

## 备选方案

- **`Box<dyn>` 枚举（ADR-0003 原样）**：Compio 侧不成立；否决。
- **运行时枚举 `enum Backend { Tokio(..), Compio(..) }` 装具体类型**：可以编译，但每个调用点都要 match，且同一二进制必须编进两套依赖；与“不支持运行时切换”的决策冲突；否决。
- **仅 sans-IO、不保留 `TunnelStream`**：协议层可行，但上层仍需要某个具体 socket 类型；保留 `TunnelStream` 作为别名更贴近现有代码与文档；不作为主方案。
