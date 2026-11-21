# ADR-0009：应用层帧协议与多路复用

- 状态：已接受（线格式见 ADR-0012、流控见 ADR-0013）
- 落盘日期：2026-11-19
- 关联：ADR-0011、ADR-0012、ADR-0013

## 决策

在加密压缩层之上定义最小帧头，实现多路复用：

```rust
struct FrameHeader {
    version: u8,
    frame_type: FrameType,  // Open / Data / Close / Ping / Pong
    flags: u8,              // bit0=compressed, bit1=encrypted
    stream_id: u32,
    payload_len: u32,
}
```

- **Open**：携带 `target` + `src_addr`
- **Data**：双向数据
- **Close**：释放 stream
- **Ping/Pong**：KCP/UDP 场景保活与 RTT 测量

> 注（ADR-0012/0014/0019）：本 ADR 的结构体是基线草案。现行线格式为固定 10 字节头（无每帧 version），帧类型已扩展到 `Hello/HelloAck/Auth/AuthAck/Register/RegisterAck/Attach/Datagram/WindowUpdate/GoAway` 等；`Open` 不再携带 `target`，改为 `user + tunnel + proto + src_addr + dst_addr`。以 ADR-0012 与 `wire-v1.md` 为准。

## 理由

单条隧道连接承载多路复用，减少连接建立开销；帧类型覆盖隧道全生命周期；Ping/Pong 应对公网 UDP 空闲超时。

## 后果

`stream_id` 分配器需在公网服务端统一管理；帧协议版本号预留扩展空间。

> 补充：无握手/认证帧、无 `WindowUpdate`、无半关闭语义，是本文的三个缺口，分别由 ADR-0011、ADR-0013 补齐；每帧携带 `version` 的做法由 ADR-0012 改为握手期协商。
