# ADR-0004：双运行时策略（Tokio + Compio）

- 状态：已接受（2026-11-20 修订：后端编译期互斥，不支持运行时切换）
- 落盘日期：2026-11-19
- 关联：ADR-0003、ADR-0005、ADR-0017

## 决策

Tokio 与 Compio 作为**并列可选的运行时后端**，通过 workspace feature `tokio-backend` / `compio-backend` **互斥**启用：同一二进制只能包含一个后端，**不支持运行时切换**。

## 理由

- Tokio 生态成熟，`quinn` 等关键依赖围绕其构建，适合快速验证。
- Compio 的 thread-per-core + completion-based I/O（io_uring/IOCP）契合代理/隧道类 I/O 密集场景，`compio-quic` 提供了原生 QUIC 支持。
- 两种运行时不应在早期并行推进，否则阻塞核心链路交付。

## 后果

- `srcp-transport` 同时维护两条后端源码路径，但**一次构建只编译其中一条**；`TunnelStream` 是该后端的具体类型别名。
- 一个二进制不能同时支持两种后端（如 TCP 走 Tokio、QUIC 走 Compio）；需要两种后端时构建两个二进制/两个发布包。
- `compio-compat` 的 `TokioAdapter` 要求同一二进制同时包含 Tokio 与 Compio，违反互斥 feature；不再作为混合部署选项，只保留为实验分支。
- 换后端必须换二进制；配置里没有 `backend` 字段，启动日志只报告编译进来的后端。

## 实施顺序

Tokio 全链路（P0–P4）→ Compio TCP/QUIC（P5）→ Compio KCP（P6）。

> 注：路线编号以 [ADR-0010](0010-roadmap.md) 为准，本节为运行时视角的粗粒度表述。
>
> 2026-11-20 决策：**保留 Tokio**，双运行时策略不变；Compio 是并列后端，不是替代项。“删除 Tokio、只留 Compio”的提案未采纳。后端在**编译期互斥**，运行时不切换（ADR-0017）。
