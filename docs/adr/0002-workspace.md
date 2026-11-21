# ADR-0002：Workspace 组织，而非单 Crate 多 Mod

- 状态：已接受
- 落盘日期：2026-11-19
- 关联：ADR-0017

## 决策

采用 Cargo workspace 组织，划分为 `srcp-core`、`srcp-transport`、`srcp-proxy`、`srcp-server`、`srcp-client` 五个 crate。

## 理由

1. **依赖隔离**：QUIC 依赖（`quinn`/`rustls`/`ring`）极重，单 crate 下客户端被迫编译不用的传输栈；workspace 下每个二进制独立选择 feature。
2. **Feature 组合可控**：能力组合理论达 108 种，workspace 将 `cfg` 限制在各 crate 内部，避免单 crate 的 feature 合并（unification）污染。
3. **边界强制**：crate 边界是编译器强制的 API 边界，防止 server 逻辑泄漏到 client 侧。
4. **编译增量粒度**：改动只影响相关 crate 及其下游。

## 后果

- 每个 crate 需明确声明 feature 与依赖，`Cargo.toml` 维护成本略增。
- `srcp-core` 必须保持传输无关，仅依赖 `bytes`、`tokio::io` trait、加密压缩库。

> 注：ADR-0017 将「传输无关」的边界从 I/O trait 下移到 sans-IO 编解码，`srcp-core` 不应依赖 `tokio::io`。同时 `tokio-backend` / `compio-backend` 互斥，同一 crate 构建只含一个后端；附录 B 的 feature 不是叠加关系。

## 备选方案

单 crate + `[[bin]]` 多二进制。因无法按二进制裁剪依赖、`cfg` 失控而否决。

## 附录

Crate 目录树、Feature 组织示例与配置示例见 [基线附录](../architecture/baseline-appendix.md)。
