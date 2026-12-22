//! Compio 客户端运行时 —— P5：与 Tokio 并行的第二个后端，已接入 TCP 与 QUIC 传输。
//!
//! 范围（与 [ADR-0010](../../../docs/adr/0010-roadmap.md) 的 P5 对应）：
//!
//! - TCP/QUIC 控制连接：握手、`Register`/`RegisterAck`、`Ping`/`Pong`、`GoAway`、断线重连；
//! - TCP/QUIC 数据连接池（固定 `N` 或 `auto`）：握手、`Attach`、`Open`/`OpenAck`/`Data`/`WindowUpdate`/`Close`；
//! - 内网目标转发：收到 `Open` 后连接本地 `target`，双向 `Data` 中继；
//! - 三层流控（流/连接窗口 + `WindowUpdate` 回填）与本地准入（`buffer_bytes`）。
//!
//! 本地准入按客户端（本会话）跨数据连接共享一份配额，大小取握手协商后的
//! `buffer_bytes`；`GoAway{scale_down}` 使对应数据连接槽退出且不再补建。
//! 出口 PROXY protocol v1/v2（目标连接后、`OpenAck` 前写出）、`auto` 连接池扩缩
//! （与 Tokio 同策略：活跃流或待发送字节达阈值扩容、低负载且空闲超时后发
//! `GoAway{scale_down}` 缩容）以及 TCP 多公钥回退均已接入。
//!
//! QUIC 传输：控制连接与所有数据连接共用一个 `QuicConnector`（同一 Endpoint/
//! `ClientConfig`，TLS session resumption 缓存跨连接复用，ADR-0016）；每条数据
//! 连接各建立一条独立的 QUIC 连接（一次 TLS 握手）。QUIC 只用第一把服务端公钥
//! 做握手身份，其余公钥仅作为证书 SPKI pin，不做 TCP 那样的多公钥回退。
//!
//! 暂未接入（留待 P5/P6 后续，Tokio 后端 [runtime.rs](runtime.rs) 已实现）：
//! UDP 转发与 KCP 传输。KCP 传输在启动前 fail-closed（见 [config.rs](config.rs)）；
//! UDP 目标在运行时收到 `Open` 后回 `OpenAck{BadProto}` + `Close{RST}`，服务端对
//! `proto = "udp"` 的隧道跳过并提示（与 TCP 后端既有行为一致）。
//! 本文件与 Tokio 实现保持同构，便于逐项对齐。
//!
//! 与 Tokio 版的实现差异（Compio 约束所致，详见服务端 compio_runtime 的说明）：
//! 无界通道、`select!` 分支 `.fuse()`、后台任务 `.detach()`、堆上读缓冲；
//! 协议帧读取与中继的 socket 读/写各自放在专用任务里（Compio 的 IO op 被 drop
//! 会取消），中继循环只做信用与事件管理；`Notify` 等待方先建 future 再查条件。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use compio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use compio::runtime::Runtime;
use compio::time;
use futures_channel::mpsc;
use futures_util::{FutureExt, select_biased};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::AeadAlgorithm;
use srcp_core::flow::{
    Admission, AdmissionLease, Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW,
    decode_window_update, encode_window_update,
};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    ClientConfig, ClientEstablished, ClientHandshake, MAX_HANDSHAKE_PAYLOAD,
};
use srcp_core::session::{
    Attach, Open, OpenAck, Ping, Register, RegisterAck, RegisterEntry, SessionCodec, SessionRead,
    SessionWrite,
};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_proxy::Protocol as ProxyKind;
use srcp_transport::{
    FramedRead, FramedStream, FramedWrite, Notify, QuicClientOptions, QuicConnector, Stream,
    connect, spawn_connection,
};

use crate::config::{Config, DataConnections};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_PING: Duration = Duration::from_secs(30);
const CONTROL_IDLE: Duration = Duration::from_secs(90);
const STREAM_IDLE: Duration = Duration::from_secs(300);
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(60);
/// 数据连接存活超过该时长后，下一次失败重新从 1 s 开始退避。
const DATA_CONNECTION_STABLE: Duration = Duration::from_secs(10);
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
const READ_CHUNK: usize = 16 * 1024;

/// 控制连接和数据连接共用的拨号器。
enum Dialer {
    Tcp,
    Quic(Arc<QuicConnector>),
}

/// 启动 Compio 客户端运行时（单线程 thread-per-core）。
pub fn run(config: Config) -> Result<()> {
    config.validate_compio()?;
    let runtime = Runtime::new().context("创建 Compio 运行时失败")?;
    runtime.block_on(serve(config))
}

// Compio 是单线程 thread-per-core 运行时：`QuicConnector` 等类型 !Send/!Sync 是
// 后端约束，`Arc` 只在同一线程内的控制连接与各数据连接任务之间做引用计数共享，
// 不跨线程；因此对 clippy 的 `arc_with_non_send_sync` 风格检查显式豁免。
#[allow(clippy::arc_with_non_send_sync)]
async fn serve(config: Config) -> Result<()> {
    let config = Arc::new(config);
    // 控制与数据连接共用一个 QUIC 连接器（同一 Endpoint/ClientConfig），TLS
    // session resumption 缓存才能跨连接复用（ADR-0016）；每条数据连接仍各自
    // 建立一条 QUIC 连接。KCP 已由 run() 的能力门禁拒绝，这里保持 fail-closed。
    let dialer = match config.transport {
        Transport::Tcp => Arc::new(Dialer::Tcp),
        Transport::Quic => Arc::new(Dialer::Quic(Arc::new(
            QuicConnector::new(config.server, quic_options(&config))
                .await
                .context("创建 QUIC 客户端连接器失败")?,
        ))),
        Transport::Kcp => bail!("Compio 后端不支持 KCP 传输；KCP 请改用 Tokio 后端"),
    };
    let mut backoff = ReconnectBackoff::new();
    loop {
        let registered_at = Arc::new(Mutex::new(None::<Instant>));
        let outcome = run_session(config.clone(), registered_at.clone(), dialer.clone()).await;
        match outcome {
            Ok(()) => return Ok(()),
            Err(error) => {
                // 退避重置以「注册完成后稳定存活 ≥ 10 s」为准（与数据连接槽
                // 一致）：只按是否注册过重置，会让「注册后立即断开」的服务端
                // 永远落在 0.8–1.2 s 的固定重试档位。
                let registered_stable = registered_at.lock().ok().and_then(|at| *at);
                if control_backoff_should_reset(registered_stable, Instant::now()) {
                    backoff.reset();
                }
                let delay = backoff.next_delay();
                eprintln!(
                    "控制会话结束：{error:#}；{:.1} s 后重连",
                    delay.as_secs_f64()
                );
                time::sleep(delay).await;
            }
        }
    }
}

async fn run_session(
    config: Arc<Config>,
    registered_at: Arc<Mutex<Option<Instant>>>,
    dialer: Arc<Dialer>,
) -> Result<()> {
    let (established, cipher, control_read, control_write) =
        connect_handshake(&config, &dialer).await?;
    let max_frame = established.max_frame;
    let buffer_bytes = established.buffer_bytes;
    println!(
        "已连接 {}，suite={:?}，max_frame={}，zstd={}",
        config.server,
        established.suite,
        max_frame,
        established.caps.has_zstd()
    );

    let (seal, control_open) = cipher.split();
    let (tx, rx) = mpsc::unbounded::<WriterMessage>();
    let closed = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let control = Arc::new(Connection {
        id: 0,
        tx,
        closed: closed.clone(),
        notify: notify.clone(),
        max_frame,
        draining: AtomicBool::new(false),
        active_streams: Arc::new(AtomicU32::new(0)),
        pending_bytes: Arc::new(AtomicU64::new(0)),
    });
    spawn_connection(writer_task(
        control_write,
        seal,
        rx,
        closed.clone(),
        notify.clone(),
        control.pending_bytes.clone(),
    ))
    .detach();

    let shutdown = Arc::new(Notify::new());
    let stopped = Arc::new(AtomicBool::new(false));
    serve_inner(
        config,
        shutdown,
        stopped,
        control_read,
        control_open,
        control,
        registered_at,
        buffer_bytes,
        dialer,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_inner(
    config: Arc<Config>,
    shutdown: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    mut control_read: FramedRead,
    mut control_open: SessionRead,
    control: Arc<Connection>,
    registered_at: Arc<Mutex<Option<Instant>>>,
    buffer_bytes: u32,
    dialer: Arc<Dialer>,
) -> Result<()> {
    let entries: Vec<RegisterEntry> = config
        .tunnels
        .iter()
        .map(|tunnel| RegisterEntry {
            user: tunnel.user.clone(),
            name: tunnel.name.clone(),
            proto: tunnel.proto,
            remote_port: 0,
        })
        .collect();
    let (session_id, attach_token, max_data_connections) = register_all(
        &mut control_read,
        &mut control_open,
        &control,
        entries,
        control.max_frame,
    )
    .await?;
    println!(
        "注册完成，session={session_id}，tunnel={}，max_data_connections={max_data_connections}",
        config.tunnels.len()
    );
    if let Ok(mut slot) = registered_at.lock() {
        *slot = Some(Instant::now());
    }

    let requested = match config.data_connections {
        DataConnections::Fixed(value) => value,
        DataConnections::Auto => config.pool.min.max(1),
    };
    let cap = max_data_connections.max(1);
    let mut desired = requested.min(cap).max(1);
    let auto = matches!(config.data_connections, DataConnections::Auto);
    let min_desired = config.pool.min.max(1).min(cap);
    let max_desired = config.pool.max.max(min_desired).min(cap);
    if requested > cap {
        eprintln!("data_connections={requested} 超过服务端上限 {cap}，实际使用 {desired} 条");
    }

    // 本地准入按客户端（本会话）跨数据连接共享，大小采用握手协商后的
    // `buffer_bytes`（与 Tokio 运行时一致），而不是每条连接各自新建配额。
    let pool_state = Arc::new(PoolState::new(buffer_bytes));
    let mut pool: Vec<compio::runtime::JoinHandle<()>> = Vec::new();
    for _ in 0..desired {
        spawn_data_task(
            &mut pool,
            config.clone(),
            session_id,
            attach_token,
            pool_state.clone(),
            shutdown.clone(),
            stopped.clone(),
            dialer.clone(),
        );
    }

    // 与 Tokio 相同的 auto 扩缩策略：扩容看单连接峰值活跃流/待发送字节，
    // 缩容挑活跃流最少的连接发 `GoAway{scale_down}`，空闲持续
    // `scale_down_idle` 才真正缩；冷却周期与扩缩检查共用 `scale_cooldown`。
    let mut low_since: Option<Instant> = None;
    // 回收与扩缩共用一个节拍：两个同周期 Interval 放进同一个 select 会因
    // `tick()` 每次重建、未完成 future 被 drop 而互相饿死（被优先分支重置
    // 下一次到期时间）。fixed 模式 1 s 回收，auto 模式使用 scale_cooldown。
    let maintenance_period = if auto {
        config.pool.scale_cooldown.max(Duration::from_secs(1))
    } else {
        Duration::from_secs(1)
    };
    let mut maintenance_tick = time::interval(maintenance_period);
    let mut control_future = Box::pin(control_loop(
        control_read,
        control_open,
        control.clone(),
        shutdown.clone(),
    ));
    let result = loop {
        select_biased! {
            result = control_future.as_mut().fuse() => break result,
            _ = maintenance_tick.tick().fuse() => {
                // 先回收已结束槽位（缩容退役、固定池异常退出或 panic）并按
                // desired 补齐；缩容时 desired 已递减，退役槽位不会补回。
                reap_finished_data_tasks(&mut pool).await;
                while pool.len() < usize::from(desired) {
                    spawn_data_task(
                        &mut pool,
                        config.clone(),
                        session_id,
                        attach_token,
                        pool_state.clone(),
                        shutdown.clone(),
                        stopped.clone(),
                        dialer.clone(),
                    );
                }
                if !auto {
                    continue;
                }
                    let active = pool_state.active_streams();
                    let peak = pool_state.max_active_streams();
                    let queued = pool_state.max_pending_bytes();
                    let stream_pressure = peak >= config.pool.scale_up_streams;
                    let queue_pressure = config.pool.scale_up_queue_bytes > 0
                        && queued >= config.pool.scale_up_queue_bytes;
                    if (stream_pressure || queue_pressure) && desired < max_desired {
                        desired += 1;
                        low_since = None;
                        spawn_data_task(
                            &mut pool,
                            config.clone(),
                            session_id,
                            attach_token,
                            pool_state.clone(),
                            shutdown.clone(),
                            stopped.clone(),
                            dialer.clone(),
                        );
                        println!(
                            "连接池扩容到 {desired} 条（活跃流 {active}，待发送 {queued} 字节）"
                        );
                    } else if desired > min_desired
                        && pool_state
                            .pick_draining_candidate(config.pool.scale_down_streams)
                            .is_some()
                    {
                        let since = *low_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= config.pool.scale_down_idle
                            && let Some(connection) =
                                pool_state.pick_draining_candidate(config.pool.scale_down_streams)
                        {
                            connection.draining.store(true, Ordering::Relaxed);
                            let goaway = srcp_core::session::GoAway {
                                code: GoAwayCode::ScaleDown,
                                reason: "连接池缩容".to_owned(),
                            };
                            if let Ok(frame) = goaway.to_frame() {
                                connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
                            }
                            let forced = connection.clone();
                            let forced_shutdown = shutdown.clone();
                            spawn_connection(async move {
                                select_biased! {
                                    _ = forced_shutdown.notified().fuse() => {}
                                    _ = time::sleep(Duration::from_secs(35)).fuse() => {
                                        forced.shutdown();
                                    }
                                }
                            })
                            .detach();
                            desired -= 1;
                            low_since = None;
                            println!("连接池缩容到 {desired} 条（活跃流 {active}）");
                        }
                    } else {
                        low_since = None;
                    }
                }
        }
    };

    stopped.store(true, Ordering::Relaxed);
    shutdown.notify_waiters();
    control.shutdown();
    pool_state.shutdown_all();
    // JoinHandle 的 Drop 会取消任务；与 Tokio 的 abort_all 对应。
    drop(pool);
    result
}

fn quic_options(config: &Config) -> QuicClientOptions {
    let pins = config
        .public_keys
        .iter()
        .map(|key| {
            let digest = ring::digest::digest(&ring::digest::SHA256, key.spki());
            let mut pin = [0u8; 32];
            pin.copy_from_slice(digest.as_ref());
            pin
        })
        .collect();
    QuicClientOptions {
        server_name: config.server_name.clone(),
        pins,
        insecure: config.insecure,
        stream_window: config.stream_window,
        connection_window: config.connection_window,
    }
}

async fn connect_handshake(
    config: &Config,
    dialer: &Dialer,
) -> Result<(ClientEstablished, SessionCodec, FramedRead, FramedWrite)> {
    let timeout_duration = Duration::from_secs(10);
    // TCP 多公钥轮换：按配置顺序尝试，当前公钥不被服务端接受（未切换或已切走）
    // 时回退到下一把；QUIC 只用第一把（其余公钥仅作证书 SPKI pin），与 Tokio
    // 客户端一致。
    let keys: &[srcp_core::crypto::PublicKey] = if config.transport == Transport::Tcp {
        &config.public_keys
    } else {
        std::slice::from_ref(&config.public_key)
    };
    let mut last_error: Option<anyhow::Error> = None;
    for (index, key) in keys.iter().enumerate() {
        let stream = match config.transport {
            Transport::Tcp => time::timeout(timeout_duration, connect(config.server))
                .await
                .map_err(|_| anyhow::anyhow!("连接服务端 {} 超时", config.server))?
                .with_context(|| format!("连接服务端 {} 失败", config.server))?,
            Transport::Quic => {
                let Dialer::Quic(connector) = dialer else {
                    bail!("QUIC 连接器未初始化");
                };
                let stream = time::timeout(timeout_duration, connector.connect(config.server))
                    .await
                    .map_err(|_| anyhow::anyhow!("QUIC 连接服务端 {} 超时", config.server))?
                    .with_context(|| format!("QUIC 连接服务端 {} 失败", config.server))?;
                Stream::quic(stream)
            }
            Transport::Kcp => bail!("Compio 后端不支持 KCP 传输；KCP 请改用 Tokio 后端"),
        };
        let quic_info = stream.quic_info().cloned();
        let mut framed = FramedStream::new(stream);
        match client_handshake(&mut framed, config, *key).await {
            Ok((established, codec)) => {
                if index > 0 {
                    println!(
                        "服务端公钥回退成功：使用第 {} 把公钥 {}",
                        index + 1,
                        key.key_id_hex()
                    );
                }
                if let Some(info) = quic_info {
                    println!(
                        "QUIC 已连接 {}，conn_id={}，key_id={}，SNI={}，ALPN={}",
                        config.server,
                        info.conn_id,
                        key.key_id_hex(),
                        config.server_name,
                        info.alpn.as_deref().unwrap_or("<none>")
                    );
                }
                let (read, write) = framed.into_split();
                return Ok((established, codec, read, write));
            }
            Err(error) => {
                if index + 1 < keys.len() && handshake_error_allows_key_fallback(&error) {
                    eprintln!(
                        "使用服务端公钥 {} 握手失败：{error}；尝试下一把公钥（轮换回退）",
                        key.key_id_hex()
                    );
                    last_error = Some(error);
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("没有可用的服务端公钥")))
}

/// 是否值得用下一把公钥重试：当前公钥在预认证阶段不被接受时，服务端会
/// 静默断开，客户端表现为握手 I/O 失败/超时；而服务端已明确回 `HandshakeError`
/// （如 `BadMac`/版本或套件不匹配）说明握手已到达认证阶段，换钥匙无济于事。
fn handshake_error_allows_key_fallback(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<Error>() {
        Some(Error::Malformed(_)) | Some(Error::PeerClosed) => true,
        // 某些实现可能对未知身份显式回 `HandshakeError{Unauthorized}`。
        Some(Error::HandshakeRejected { status, .. }) => *status == Status::Unauthorized,
        _ => false,
    }
}

async fn client_handshake(
    framed: &mut FramedStream,
    config: &Config,
    public_key: srcp_core::crypto::PublicKey,
) -> Result<(ClientEstablished, SessionCodec)> {
    let mut caps = Caps::NONE;
    if config.zstd {
        caps = Caps::from_bits(caps::ZSTD);
    }
    let mut handshake = ClientHandshake::new(ClientConfig {
        public_key,
        token: config.token.clone(),
        transport: config.transport,
        caps,
        required_caps: Caps::NONE,
        suites: vec![AeadAlgorithm::preferred(), other_suite()],
        max_frame: config.max_frame,
        stream_window: config.stream_window,
        connection_window: config.connection_window,
        buffer_bytes: config.max_buffer_bytes,
    })?;
    let rng = SystemRandom::new();

    let hello = handshake.start(&rng)?;
    write_handshake(framed, &hello).await?;
    let ack = read_handshake(framed).await?;
    let auth = handshake.on_hello_ack(&ack)?;
    write_handshake(framed, &auth).await?;
    let auth_ack = read_handshake(framed).await?;
    let mut established = handshake.on_auth_ack(&auth_ack)?;
    let zstd = established.caps.has_zstd();
    let codec = match established.session_keys.take() {
        Some(keys) => {
            SessionCodec::sealed(keys, true, established.suite, established.max_frame, zstd)?
        }
        None => SessionCodec::plain(established.max_frame, zstd)?,
    };
    Ok((established, codec))
}

fn other_suite() -> AeadAlgorithm {
    match AeadAlgorithm::preferred() {
        AeadAlgorithm::Aes256Gcm => AeadAlgorithm::ChaCha20Poly1305,
        AeadAlgorithm::ChaCha20Poly1305 => AeadAlgorithm::Aes256Gcm,
    }
}

async fn read_handshake(framed: &mut FramedStream) -> CoreResult<Frame> {
    time::timeout(
        HANDSHAKE_TIMEOUT,
        framed.read_frame(MAX_HANDSHAKE_PAYLOAD as u32),
    )
    .await
    .map_err(|_| Error::Malformed("握手超时"))?
    .map_err(|_| Error::Malformed("握手 I/O 失败"))
}

async fn write_handshake(framed: &mut FramedStream, frame: &Frame) -> CoreResult<()> {
    time::timeout(HANDSHAKE_TIMEOUT, framed.write_frame(frame))
        .await
        .map_err(|_| Error::Malformed("握手写超时"))?
        .map_err(|_| Error::Malformed("握手 I/O 失败"))
}

async fn read_frame(read: &mut FramedRead, open: &mut SessionRead) -> CoreResult<Frame> {
    let max = open.wire_max_payload();
    let frame = match read.read_frame(max).await {
        Ok(frame) => frame,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(Error::PeerClosed);
        }
        Err(error) => {
            eprintln!("读帧 I/O 失败：{error}");
            return Err(Error::Malformed("读帧失败"));
        }
    };
    open.open_frame(&frame)
}

#[derive(Debug)]
struct Outbound {
    frame_type: FrameType,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

#[derive(Debug)]
enum WriterMessage {
    Frame(Outbound),
    Shutdown,
}

struct Connection {
    id: u64,
    tx: mpsc::UnboundedSender<WriterMessage>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    max_frame: u32,
    draining: AtomicBool,
    /// 本连接上当前活跃的流数（登记即加一、移除减一），用于 `auto` 扩容/缩容。
    active_streams: Arc<AtomicU32>,
    /// 已入队但尚未交给写任务写出的 `Data` 字节数，用于 `auto` 扩容。
    /// 写任务只持有该计数（与 Tokio 版相同），不持有 `Connection`，
    /// 避免「写任务 → Connection → tx → 通道吊住写任务」的自持环。
    pending_bytes: Arc<AtomicU64>,
}

impl Connection {
    fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        self.send_with_flags(frame_type, 0, stream_id, payload)
    }

    fn send_with_flags(
        &self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        payload: Vec<u8>,
    ) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let is_data = frame_type == FrameType::Data;
        let len = payload.len() as u64;
        if is_data {
            self.pending_bytes.fetch_add(len, Ordering::Relaxed);
        }
        let sent = self
            .tx
            .unbounded_send(WriterMessage::Frame(Outbound {
                frame_type,
                flags,
                stream_id,
                payload,
            }))
            .is_ok();
        if is_data && !sent {
            self.pending_bytes.fetch_sub(len, Ordering::Relaxed);
        }
        sent
    }

    fn try_send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) {
        self.try_send_with_flags(frame_type, 0, stream_id, payload);
    }

    fn try_send_with_flags(
        &self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        payload: Vec<u8>,
    ) {
        let is_data = frame_type == FrameType::Data;
        let len = payload.len() as u64;
        if is_data {
            self.pending_bytes.fetch_add(len, Ordering::Relaxed);
        }
        if self
            .tx
            .unbounded_send(WriterMessage::Frame(Outbound {
                frame_type,
                flags,
                stream_id,
                payload,
            }))
            .is_err()
            && is_data
        {
            self.pending_bytes.fetch_sub(len, Ordering::Relaxed);
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.tx.unbounded_send(WriterMessage::Shutdown);
        self.notify.notify_waiters();
    }
}

fn take_pending(pending: &AtomicU64, message: &WriterMessage) {
    if let WriterMessage::Frame(frame) = message
        && frame.frame_type == FrameType::Data
    {
        pending.fetch_sub(frame.payload.len() as u64, Ordering::Relaxed);
    }
}

async fn write_message(
    write: &mut FramedWrite,
    seal: &mut SessionWrite,
    message: WriterMessage,
) -> bool {
    match message {
        WriterMessage::Frame(frame) => match seal.seal(
            frame.frame_type,
            frame.flags,
            frame.stream_id,
            &frame.payload,
        ) {
            Ok(frame) => write.write_frame(&frame).await.is_ok(),
            Err(error) => {
                eprintln!("客户端加密失败：{error}");
                false
            }
        },
        WriterMessage::Shutdown => false,
    }
}

async fn writer_task(
    mut write: FramedWrite,
    mut seal: SessionWrite,
    mut rx: mpsc::UnboundedReceiver<WriterMessage>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    pending: Arc<AtomicU64>,
) {
    loop {
        // 先创建 notified future 再检查条件：若通知发生在检查之后、select
        // 创建 future 之前，generation 也已变化，future 会立即就绪。
        let notified = notify.notified();
        // 先排空已入队的帧（例如 GoAway），再真正关闭。
        if closed.load(Ordering::Relaxed) {
            while let Ok(message) = rx.try_recv() {
                take_pending(&pending, &message);
                if !write_message(&mut write, &mut seal, message).await {
                    break;
                }
            }
            break;
        }
        select_biased! {
            _ = notified.fuse() => {}
            message = rx.recv().fuse() => {
                match message {
                    Ok(message) => {
                        take_pending(&pending, &message);
                        if !write_message(&mut write, &mut seal, message).await {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    let _ = write.shutdown().await;
}

async fn register_all(
    read: &mut FramedRead,
    open: &mut SessionRead,
    connection: &Arc<Connection>,
    entries: Vec<RegisterEntry>,
    max_frame: u32,
) -> Result<(u64, [u8; 16], u16)> {
    let batches = build_batches(entries, max_frame)?;
    let mut session: Option<(u64, [u8; 16], u16)> = None;

    for batch in batches {
        let frame = batch.to_frame()?;
        if !connection.send(
            frame.frame_type(),
            frame.stream_id(),
            frame.payload().to_vec(),
        ) {
            bail!("发送 Register 失败");
        }
        let ack = time::timeout(Duration::from_secs(10), read_frame(read, open))
            .await
            .map_err(|_| anyhow::anyhow!("等待 RegisterAck 超时"))??;
        if ack.frame_type() != FrameType::RegisterAck {
            bail!("期待 RegisterAck，收到 {:?}", ack.frame_type());
        }
        let ack = RegisterAck::decode(ack.payload())?;
        if !ack.status.is_ok() {
            bail!("Register 被拒绝：{:?}", ack.status);
        }
        for entry in &ack.entries {
            if !entry.status.is_ok() {
                bail!(
                    "隧道 {}/{} 注册失败：{:?}",
                    entry.user,
                    entry.name,
                    entry.status
                );
            }
        }
        if ack.session_id != 0 {
            match session {
                None => {
                    session = Some((ack.session_id, ack.attach_token, ack.max_data_connections))
                }
                Some((id, token, max)) => {
                    if id != ack.session_id
                        || token != ack.attach_token
                        || max != ack.max_data_connections
                    {
                        bail!("分批 RegisterAck 的 session 信息不一致");
                    }
                }
            }
        }
    }

    session.ok_or_else(|| anyhow::anyhow!("RegisterAck 未返回会话"))
}

fn build_batches(entries: Vec<RegisterEntry>, max_frame: u32) -> Result<Vec<Register>> {
    // RegisterAck 比同批 Register 多出约 27 字节的会话字段；为 ack 预留空间。
    let budget = (max_frame as usize).saturating_sub(32).max(1);
    let mut out = Vec::new();
    let mut current = Vec::new();
    let mut size = 2usize;
    for entry in entries {
        let entry_size = 7 + entry.user.len() + entry.name.len();
        if entry_size + 2 > budget {
            bail!("单条 Register 条目超过 max_frame");
        }
        if !current.is_empty() && size + entry_size > budget {
            out.push(Register {
                entries: std::mem::take(&mut current),
            });
            size = 2;
        }
        size += entry_size;
        current.push(entry);
    }
    if !current.is_empty() {
        out.push(Register { entries: current });
    }
    if out.is_empty() {
        bail!("没有可注册的隧道");
    }
    Ok(out)
}

async fn control_loop(
    mut read: FramedRead,
    mut open: SessionRead,
    connection: Arc<Connection>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let mut ping = time::interval(CONTROL_PING);
    let mut last_rx = Instant::now();
    let rng = SystemRandom::new();

    // 专用帧读取任务：读取 future 由本任务持有，不会在 select! 中被取消
    // （compio 提交的 op 被 drop 时会取消，可能丢失已就绪的帧）。
    let (req_tx, mut req_rx) = mpsc::unbounded::<()>();
    let (frame_tx, mut frame_rx) = mpsc::unbounded::<CoreResult<Frame>>();
    let reader = spawn_connection(async move {
        while req_rx.recv().await.is_ok() {
            let frame = read_frame(&mut read, &mut open).await;
            let stop = frame.is_err();
            if frame_tx.unbounded_send(frame).is_err() || stop {
                break;
            }
        }
    });
    let mut read_pending = false;

    loop {
        let shutdown_notified = shutdown.notified();
        if connection.closed.load(Ordering::Relaxed) {
            break;
        }
        if !read_pending {
            if req_tx.unbounded_send(()).is_err() {
                break;
            }
            read_pending = true;
        }
        select_biased! {
            _ = shutdown_notified.fuse() => break,
            _ = ping.tick().fuse() => {
                if last_rx.elapsed() > CONTROL_IDLE {
                    bail!("控制连接空闲超时");
                }
                let mut token = [0u8; 8];
                let _ = rng.fill(&mut token);
                let ping = Ping { token: u64::from_be_bytes(token) };
                if let Ok(frame) = ping.to_frame(FrameType::Ping) {
                    connection.try_send(FrameType::Ping, 0, frame.payload().to_vec());
                }
            }
            frame = frame_rx.recv().fuse() => {
                read_pending = false;
                let frame = match frame {
                    Ok(Ok(frame)) => frame,
                    Ok(Err(error)) => return Err(error.into()),
                    Err(_) => break,
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::Ping => {
                        if let Ok(ping) = Ping::decode(frame.payload())
                            && let Ok(pong) = ping.to_frame(FrameType::Pong)
                        {
                            connection.try_send(FrameType::Pong, 0, pong.payload().to_vec());
                        }
                    }
                    FrameType::Pong | FrameType::RegisterAck => {}
                    // 控制连接收到 GoAway 视为会话结束，回到 serve 的退避重连
                    // 循环（不能当作正常退出让进程结束）。
                    FrameType::GoAway => bail!("控制连接收到 GoAway"),
                    other => {
                        let goaway = srcp_core::session::GoAway {
                            code: GoAwayCode::ProtocolError,
                            reason: format!("控制连接不允许 {other:?}"),
                        };
                        if let Ok(frame) = goaway.to_frame() {
                            connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
                        }
                        bail!("控制连接收到非法帧 {other:?}");
                    }
                }
            }
        }
    }
    drop(reader);
    connection.shutdown();
    Ok(())
}

/// 回收已经结束的数据连接槽任务。正常退役（缩容/停止）静默移除；
/// panic 等异常结束会记录 `JoinError`，随后由调用方按 `desired` 补建槽位。
async fn reap_finished_data_tasks(pool: &mut Vec<compio::runtime::JoinHandle<()>>) {
    let mut index = 0;
    while index < pool.len() {
        if pool[index].is_finished() {
            let handle = pool.remove(index);
            if let Err(error) = handle.await {
                eprintln!("数据连接任务异常终止：{error}");
            }
        } else {
            index += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_data_task(
    pool: &mut Vec<compio::runtime::JoinHandle<()>>,
    config: Arc<Config>,
    session_id: u64,
    attach_token: [u8; 16],
    pool_state: Arc<PoolState>,
    shutdown: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    dialer: Arc<Dialer>,
) {
    let handle = spawn_connection(async move {
        // 每个池槽独立维护退避，避免一条坏连接拖慢其余连接。
        let mut backoff = ReconnectBackoff::new();
        loop {
            // 先创建 notified future 再检查停止标志，避免在「检查之后、
            // select 创建 future 之前」发生的通知被漏掉。
            let stop_notified = shutdown.notified();
            if stopped.load(Ordering::Relaxed) {
                break;
            }
            let started = Instant::now();
            match run_data_connection(
                config.clone(),
                session_id,
                attach_token,
                shutdown.clone(),
                pool_state.stats.clone(),
                pool_state.clone(),
                dialer.clone(),
            )
            .await
            {
                Ok(DataExit::Retired) => break,
                Ok(DataExit::Closed) => {
                    if started.elapsed() >= DATA_CONNECTION_STABLE {
                        backoff.reset();
                    }
                }
                Ok(DataExit::Failed) => {}
                Err(error) => eprintln!("数据连接结束：{error:#}"),
            }
            let delay = backoff.next_delay();
            select_biased! {
                _ = stop_notified.fuse() => break,
                _ = time::sleep(delay).fuse() => {}
            }
        }
    });
    pool.push(handle);
}

async fn run_data_connection(
    config: Arc<Config>,
    session_id: u64,
    attach_token: [u8; 16],
    shutdown: Arc<Notify>,
    stats: Arc<PoolStats>,
    pool_state: Arc<PoolState>,
    dialer: Arc<Dialer>,
) -> Result<DataExit> {
    let (established, cipher, read, write) = connect_handshake(&config, &dialer).await?;
    let (seal, open) = cipher.split();
    let max_frame = open.max_frame();
    let (tx, rx) = mpsc::unbounded::<WriterMessage>();
    let closed = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let connection_id = pool_state.next_connection_id();
    let active_streams = Arc::new(AtomicU32::new(0));
    let pending_bytes = Arc::new(AtomicU64::new(0));
    let connection = Arc::new(Connection {
        id: connection_id,
        tx,
        closed: closed.clone(),
        notify: notify.clone(),
        max_frame,
        draining: AtomicBool::new(false),
        active_streams: active_streams.clone(),
        pending_bytes: pending_bytes.clone(),
    });
    println!(
        "数据连接 conn={connection_id} 已建立，来自 {}",
        config.server
    );
    spawn_connection(writer_task(
        write,
        seal,
        rx,
        closed.clone(),
        notify.clone(),
        pending_bytes,
    ))
    .detach();

    let attach = Attach {
        session_id,
        attach_token,
    };
    if !connection.send(FrameType::Attach, 0, attach.encode().to_vec()) {
        connection.shutdown();
        bail!("发送 Attach 失败");
    }

    let data = Arc::new(DataConnection {
        connection: connection.clone(),
        streams: Mutex::new(HashMap::new()),
        stream_window: established.stream_window,
        connection_send: Mutex::new(established.connection_window),
        connection_max: MAX_CONNECTION_WINDOW,
        window_notify: Notify::new(),
        stream_notify: Notify::new(),
        stats,
        active_streams,
        recv_connection: Mutex::new(established.connection_window),
        connection_recv_initial: established.connection_window,
        stream_recv_initial: established.stream_window,
        admission: pool_state.admission.clone(),
        admission_notify: pool_state.admission_notify.clone(),
    });
    pool_state.register(connection.clone());
    // 守卫在函数返回或 panic 展开时执行收尾（注销/关闭/通知流事件）。
    let _guard = PoolConnectionGuard {
        pool: pool_state.clone(),
        connection: connection.clone(),
        data: data.clone(),
    };

    let result = data_loop_inner(config, data.clone(), read, open, shutdown).await;
    // 缩容/主动关闭的连接不再补建该槽位（与 Tokio 版一致）。
    let exit = if connection.draining.load(Ordering::Relaxed) {
        Ok(DataExit::Retired)
    } else {
        result
    };
    println!("数据连接 conn={connection_id} 已关闭");
    exit
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataExit {
    /// 连接被主动关闭、缩容或会话退出：任务结束，不再补建该槽位。
    Retired,
    /// 连接曾成功建立后对端正常关闭；稳定运行足够久时重置退避。
    Closed,
    /// 握手/协议失败或收到非缩容的 `GoAway`：保留退避并补建。
    Failed,
}

fn data_goaway_exit(code: GoAwayCode) -> DataExit {
    if code == GoAwayCode::ScaleDown {
        DataExit::Retired
    } else {
        DataExit::Failed
    }
}

/// 控制连接退避是否应重置：必须已经 `Register` 成功，且自注册起稳定存活
/// 至少 `DATA_CONNECTION_STABLE`（10 s），与数据连接槽的判据一致。
fn control_backoff_should_reset(registered_at: Option<Instant>, now: Instant) -> bool {
    registered_at.is_some_and(|at| now.saturating_duration_since(at) >= DATA_CONNECTION_STABLE)
}

#[derive(Debug)]
enum StreamEvent {
    Data { bytes: Vec<u8>, lease: BudgetLease },
    WindowUpdate(u32),
    Close(Close),
    Closed,
}

/// 会话级池统计（跨数据连接），用于 `auto` 扩容判据与日志。
#[derive(Default)]
struct PoolStats {
    active_streams: AtomicU32,
}

/// 会话级连接池状态：在册数据连接、共享本地准入与 ID 分配。
struct PoolState {
    stats: Arc<PoolStats>,
    connections: Mutex<Vec<Arc<Connection>>>,
    next_id: AtomicU64,
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
}

impl PoolState {
    fn new(buffer_bytes: u32) -> Self {
        Self {
            stats: Arc::new(PoolStats::default()),
            connections: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            admission: Arc::new(Admission::new(buffer_bytes)),
            admission_notify: Arc::new(Notify::new()),
        }
    }

    fn next_connection_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed).max(1)
    }

    fn register(&self, connection: Arc<Connection>) {
        self.connections
            .lock()
            .expect("connections 锁")
            .push(connection);
    }

    fn unregister(&self, connection: &Arc<Connection>) {
        self.connections
            .lock()
            .expect("connections 锁")
            .retain(|candidate| !Arc::ptr_eq(candidate, connection));
    }

    /// 会话退出时显式关闭所有在册连接，不依赖任务自身的收尾路径。
    fn shutdown_all(&self) {
        let connections: Vec<Arc<Connection>> = self
            .connections
            .lock()
            .expect("connections 锁")
            .iter()
            .cloned()
            .collect();
        for connection in connections {
            connection.shutdown();
        }
    }

    fn active_streams(&self) -> u32 {
        self.stats.active_streams.load(Ordering::Relaxed)
    }

    fn max_active_streams(&self) -> u32 {
        self.connections
            .lock()
            .expect("connections 锁")
            .iter()
            .map(|connection| connection.active_streams.load(Ordering::Relaxed))
            .max()
            .unwrap_or(0)
    }

    fn max_pending_bytes(&self) -> u64 {
        self.connections
            .lock()
            .expect("connections 锁")
            .iter()
            .map(|connection| connection.pending_bytes.load(Ordering::Relaxed))
            .max()
            .unwrap_or(0)
    }

    /// 缩容候选：排除正在排空/已关闭的连接，活跃流数不超过 `max_active`，
    /// 取活跃流最少的一条（同分取先登记者）。
    fn pick_draining_candidate(&self, max_active: u32) -> Option<Arc<Connection>> {
        let connections = self.connections.lock().expect("connections 锁");
        connections
            .iter()
            .filter(|connection| {
                !connection.draining.load(Ordering::Relaxed)
                    && !connection.closed.load(Ordering::Relaxed)
                    && connection.active_streams.load(Ordering::Relaxed) <= max_active
            })
            .min_by_key(|connection| connection.active_streams.load(Ordering::Relaxed))
            .cloned()
    }
}

/// 数据连接的 RAII 收尾：正常返回、提前 `?` 或任务 panic 展开时都会
/// 注销连接、关闭连接并通知流事件通道，避免 `PoolState` 残留与计数泄漏。
struct PoolConnectionGuard {
    pool: Arc<PoolState>,
    connection: Arc<Connection>,
    data: Arc<DataConnection>,
}

impl Drop for PoolConnectionGuard {
    fn drop(&mut self) {
        self.pool.unregister(&self.connection);
        self.connection.shutdown();
        self.data.close_streams();
    }
}

struct DataConnection {
    connection: Arc<Connection>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    stream_window: u32,
    connection_send: Mutex<u32>,
    connection_max: u32,
    window_notify: Notify,
    stream_notify: Notify,
    stats: Arc<PoolStats>,
    active_streams: Arc<AtomicU32>,
    recv_connection: Mutex<u32>,
    connection_recv_initial: u32,
    stream_recv_initial: u32,
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
}

struct StreamSlot {
    tx: mpsc::UnboundedSender<StreamEvent>,
    proto: Proto,
    recv_window: u32,
}

impl DataConnection {
    fn connection_available(&self) -> u32 {
        *self.connection_send.lock().expect("connection_send 锁")
    }

    fn try_take_connection(&self, amount: u32) -> bool {
        let mut window = self.connection_send.lock().expect("connection_send 锁");
        if *window < amount {
            return false;
        }
        *window -= amount;
        true
    }

    fn grant_connection(&self, delta: u32) -> CoreResult<()> {
        let mut window = self.connection_send.lock().expect("connection_send 锁");
        let next = window.checked_add(delta).ok_or(Error::FlowControl)?;
        if next > self.connection_max {
            return Err(Error::FlowControl);
        }
        *window = next;
        drop(window);
        self.window_notify.notify_waiters();
        Ok(())
    }

    fn stream_tx(&self, stream_id: u32) -> Option<mpsc::UnboundedSender<StreamEvent>> {
        self.streams
            .lock()
            .expect("streams 锁")
            .get(&stream_id)
            .map(|slot| slot.tx.clone())
    }

    fn consume_receive(&self, stream_id: u32, amount: u32) -> CoreResult<bool> {
        let mut connection = self.recv_connection.lock().expect("recv_connection 锁");
        let mut streams = self.streams.lock().expect("streams 锁");
        let Some(slot) = streams.get_mut(&stream_id) else {
            return Ok(false);
        };
        if slot.proto != Proto::Tcp {
            return Err(Error::FrameNotAllowed(FrameType::Data));
        }
        if *connection < amount || slot.recv_window < amount {
            return Err(Error::FlowControl);
        }
        *connection -= amount;
        slot.recv_window -= amount;
        Ok(true)
    }

    fn restore_receive(&self, stream_id: u32, amount: u32) -> (u32, u32) {
        let mut connection = self.recv_connection.lock().expect("recv_connection 锁");
        let connection_grant = amount.min(self.connection_recv_initial.saturating_sub(*connection));
        *connection += connection_grant;
        drop(connection);

        let mut streams = self.streams.lock().expect("streams 锁");
        let stream_grant = match streams.get_mut(&stream_id) {
            Some(slot) => {
                let grant = amount.min(self.stream_recv_initial.saturating_sub(slot.recv_window));
                slot.recv_window += grant;
                grant
            }
            None => 0,
        };
        (stream_grant, connection_grant)
    }

    fn insert_stream(
        &self,
        stream_id: u32,
        proto: Proto,
        tx: mpsc::UnboundedSender<StreamEvent>,
    ) -> bool {
        let mut streams = self.streams.lock().expect("streams 锁");
        if streams.contains_key(&stream_id) {
            return false;
        }
        streams.insert(
            stream_id,
            StreamSlot {
                tx,
                proto,
                recv_window: self.stream_recv_initial,
            },
        );
        drop(streams);
        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn remove_stream(&self, stream_id: u32) {
        let removed = self.streams.lock().expect("streams 锁").remove(&stream_id);
        if removed.is_some() {
            self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
        self.stream_notify.notify_waiters();
    }

    fn try_admission(self: &Arc<Self>, stream_id: u32, amount: u32) -> Option<BudgetLease> {
        self.admission.try_lease(amount).map(|lease| BudgetLease {
            lease: Some(lease),
            notify: self.admission_notify.clone(),
            credit: Some(ReceiveCredit {
                data: Arc::downgrade(self),
                stream_id,
                amount,
            }),
        })
    }

    async fn acquire_admission(self: &Arc<Self>, stream_id: u32, amount: u32) -> BudgetLease {
        loop {
            let notified = self.admission_notify.notified();
            if let Some(lease) = self.admission.try_lease(amount) {
                return BudgetLease {
                    lease: Some(lease),
                    notify: self.admission_notify.clone(),
                    credit: Some(ReceiveCredit {
                        data: Arc::downgrade(self),
                        stream_id,
                        amount,
                    }),
                };
            }
            notified.await;
        }
    }

    fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        self.connection.send(frame_type, stream_id, payload)
    }

    fn try_send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) {
        self.connection.try_send(frame_type, stream_id, payload)
    }

    fn close_streams(&self) {
        let mut streams = self.streams.lock().expect("streams 锁");
        let count = streams.len() as u32;
        for (_, slot) in streams.drain() {
            let _ = slot.tx.unbounded_send(StreamEvent::Closed);
        }
        drop(streams);
        if count > 0 {
            self.stats
                .active_streams
                .fetch_sub(count, Ordering::Relaxed);
            self.active_streams.fetch_sub(count, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct BudgetLease {
    lease: Option<AdmissionLease>,
    notify: Arc<Notify>,
    /// 该帧从连接接收窗口扣除的字节。租约无论因写出成功还是被丢弃而
    /// 析构，都把连接级（流仍在册时也含流级）信用回填并发送 `WindowUpdate`。
    credit: Option<ReceiveCredit>,
}

#[derive(Debug)]
struct ReceiveCredit {
    data: Weak<DataConnection>,
    stream_id: u32,
    amount: u32,
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        drop(self.lease.take());
        self.notify.notify_waiters();
        if let Some(credit) = self.credit.take()
            && let Some(data) = credit.data.upgrade()
        {
            let (stream_grant, connection_grant) =
                data.restore_receive(credit.stream_id, credit.amount);
            if stream_grant > 0 {
                data.send(
                    FrameType::WindowUpdate,
                    credit.stream_id,
                    encode_window_update(stream_grant).to_vec(),
                );
            }
            if connection_grant > 0 {
                data.send(
                    FrameType::WindowUpdate,
                    0,
                    encode_window_update(connection_grant).to_vec(),
                );
            }
        }
    }
}

async fn data_loop_inner(
    config: Arc<Config>,
    data: Arc<DataConnection>,
    mut read: FramedRead,
    mut open: SessionRead,
    shutdown: Arc<Notify>,
) -> Result<DataExit> {
    let mut ping = time::interval(CONTROL_PING);
    let mut last_rx = Instant::now();

    // 专用帧读取任务：读取 future 由本任务持有，不会在 select! 中被取消
    // （compio 提交的 op 被 drop 时会取消，可能丢失已就绪的帧）。每读完一帧
    // 才请求下一帧，保持准入背压：处理方等待配额时不会再读入新帧。
    let (req_tx, mut req_rx) = mpsc::unbounded::<()>();
    let (frame_tx, mut frame_rx) = mpsc::unbounded::<CoreResult<Frame>>();
    // 循环只通过 return 退出；函数返回时 JoinHandle 被 drop，取消读取任务。
    let _reader = spawn_connection(async move {
        while req_rx.recv().await.is_ok() {
            let frame = read_frame(&mut read, &mut open).await;
            let stop = frame.is_err();
            if frame_tx.unbounded_send(frame).is_err() || stop {
                break;
            }
        }
    });
    let mut read_pending = false;

    let exit;
    loop {
        let shutdown_notified = shutdown.notified();
        let closed_notified = data.connection.notify.notified();
        if data.connection.closed.load(Ordering::Relaxed) {
            exit = DataExit::Retired;
            break;
        }
        if !read_pending {
            if req_tx.unbounded_send(()).is_err() {
                exit = DataExit::Retired;
                break;
            }
            read_pending = true;
        }
        select_biased! {
            _ = shutdown_notified.fuse() => {
                exit = DataExit::Retired;
                break;
            }
            _ = closed_notified.fuse() => {
                exit = DataExit::Retired;
                break;
            }
            _ = ping.tick().fuse() => {
                if last_rx.elapsed() > CONTROL_IDLE {
                    return Err(Error::Malformed("数据连接空闲超时").into());
                }
                let token = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|value| value.as_nanos() as u64)
                    .unwrap_or(0);
                if let Ok(frame) = (Ping { token }).to_frame(FrameType::Ping) {
                    data.try_send(FrameType::Ping, 0, frame.payload().to_vec());
                }
            }
            frame = frame_rx.recv().fuse() => {
                read_pending = false;
                let Ok(Ok(frame)) = frame else {
                    exit = DataExit::Closed;
                    break;
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::Open => {
                        let open_frame = Open::decode(frame.payload())?;
                        let stream_id = frame.stream_id();
                        // ADR-0013：Open 之后、OpenAck 之前对端可以发送最多 64 KiB
                        // Data，客户端必须先按 Open 建流状态并缓冲。因此在这里
                        // （连接目标之前）就登记流并建好事件通道，后续 Data 由
                        // 主循环正常入队；连接失败/拒绝时 remove_stream 并丢弃缓冲
                        // （BudgetLease 析构会归还窗口信用）。
                        let (tx, rx) = mpsc::unbounded::<StreamEvent>();
                        if !data.insert_stream(stream_id, Proto::Tcp, tx) {
                            data.send(
                                FrameType::Close,
                                stream_id,
                                Close::rst(Status::ProtocolError).encode().to_vec(),
                            );
                            continue;
                        }
                        let data = data.clone();
                        let config = config.clone();
                        let connection = data.connection.clone();
                        spawn_connection(async move {
                            if let Err(error) =
                                handle_open(config, data, open_frame, stream_id, rx).await
                            {
                                eprintln!(
                                    "conn={} stream={stream_id} 打开流失败：{error:#}",
                                    connection.id
                                );
                                connection.send(
                                    FrameType::Close,
                                    stream_id,
                                    Close::rst(Status::Internal).encode().to_vec(),
                                );
                            }
                        }).detach();
                    }
                    FrameType::Data => {
                        let stream_id = frame.stream_id();
                        match data.consume_receive(stream_id, frame.payload().len() as u32) {
                            Ok(false) => continue,
                            Ok(true) => {}
                            Err(error) => {
                                send_connection_goaway(&data.connection, GoAwayCode::ProtocolError, &error.to_string());
                                return Err(error.into());
                            }
                        }
                        let lease = data
                            .acquire_admission(stream_id, frame.payload().len() as u32)
                            .await;
                        if let Some(tx) = data.stream_tx(stream_id)
                            && tx.unbounded_send(StreamEvent::Data {
                                bytes: frame.payload().to_vec(),
                                lease,
                            }).is_err()
                        {
                            data.remove_stream(stream_id);
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            if let Err(error) = data.grant_connection(delta) {
                                send_connection_goaway(&data.connection, GoAwayCode::ProtocolError, "连接窗口超过上限");
                                return Err(error.into());
                            }
                        } else if let Some(tx) = data.stream_tx(frame.stream_id()) {
                            let _ = tx.unbounded_send(StreamEvent::WindowUpdate(delta));
                        }
                    }
                    FrameType::Close => {
                        let close = Close::decode(frame.payload())?;
                        let tx = {
                            let mut streams = data.streams.lock().expect("streams 锁");
                            if close.is_rst() {
                                let removed = streams
                                    .remove(&frame.stream_id())
                                    .map(|slot| slot.tx);
                                // RST 直接移除流状态；活跃流计数必须同步扣减，
                                // 否则中继稍后 remove_stream 找不到槽位而漏减，
                                // 导致 auto 扩缩统计偏高。
                                if removed.is_some() {
                                    data.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
                                    data.active_streams.fetch_sub(1, Ordering::Relaxed);
                                }
                                removed
                            } else {
                                streams.get(&frame.stream_id()).map(|slot| slot.tx.clone())
                            }
                        };
                        if let Some(tx) = tx {
                            let _ = tx.unbounded_send(StreamEvent::Close(close));
                        }
                    }
                    FrameType::Ping => {
                        let ping = Ping::decode(frame.payload())?;
                        if let Ok(pong) = ping.to_frame(FrameType::Pong) {
                            data.try_send(FrameType::Pong, 0, pong.payload().to_vec());
                        }
                    }
                    FrameType::Pong => {}
                    FrameType::GoAway => {
                        let goaway =
                            srcp_core::session::GoAway::decode(frame.payload())?;
                        exit = data_goaway_exit(goaway.code);
                        break;
                    }
                    other => {
                        let goaway = srcp_core::session::GoAway {
                            code: GoAwayCode::ProtocolError,
                            reason: format!("数据连接不允许 {other:?}"),
                        };
                        if let Ok(frame) = goaway.to_frame() {
                            data.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
                        }
                        bail!("数据连接收到非法帧 {other:?}");
                    }
                }
            }
        }
    }
    Ok(exit)
}

fn send_connection_goaway(connection: &Connection, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
    }
}

async fn handle_open(
    config: Arc<Config>,
    data: Arc<DataConnection>,
    open: Open,
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<StreamEvent>,
) -> Result<()> {
    let Some(tunnel) = config.tunnel(&open.user, &open.tunnel) else {
        send_open_error(&data, stream_id, Status::UnknownTunnel).await;
        return Ok(());
    };
    if open.proto != tunnel.proto {
        send_open_error(&data, stream_id, Status::BadProto).await;
        return Ok(());
    }
    if open.proto == Proto::Udp {
        send_open_error(&data, stream_id, Status::BadProto).await;
        return Ok(());
    }

    // 出口 PP：先构造头再连目标，构造失败直接拒绝；目标连上后、回
    // OpenAck 之前写出，目标服务看到的就是带真实源/目的地址的 PP 头。
    let mut proxy_header = Vec::new();
    if tunnel.proxy_protocol.is_enabled() {
        let source = open.src_addr.to_socket_addr();
        let Some(destination) = normalize_destination(source, open.dst_addr.to_socket_addr())
        else {
            send_open_error(&data, stream_id, Status::ProtocolError).await;
            return Ok(());
        };
        if let Err(error) = srcp_proxy::encode(
            tunnel.proxy_protocol,
            ProxyKind::Stream,
            source,
            destination,
            &mut proxy_header,
        ) {
            eprintln!(
                "conn={} stream={stream_id} 构造 PROXY 头失败：{error}（src={source}, dst={destination}）",
                data.connection.id
            );
            send_open_error(&data, stream_id, Status::ProtocolError).await;
            return Ok(());
        }
    }

    let mut target =
        match time::timeout(OPEN_TIMEOUT, compio::net::TcpStream::connect(tunnel.target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                eprintln!(
                    "conn={} stream={stream_id} 连接目标 {} 失败：{error}",
                    data.connection.id, tunnel.target
                );
                send_open_error(&data, stream_id, Status::TargetUnreachable).await;
                return Ok(());
            }
            Err(_) => {
                eprintln!(
                    "conn={} stream={stream_id} 连接目标 {} 超时",
                    data.connection.id, tunnel.target
                );
                send_open_error(&data, stream_id, Status::TargetTimeout).await;
                return Ok(());
            }
        };

    if !proxy_header.is_empty() {
        let write_result = time::timeout(OPEN_TIMEOUT, target.write_all(proxy_header)).await;
        let failed = match write_result {
            Ok(compio::BufResult(Ok(()), _)) => false,
            Ok(compio::BufResult(Err(error), _)) => {
                eprintln!(
                    "conn={} stream={stream_id} 写 PROXY 头失败：{error}",
                    data.connection.id
                );
                true
            }
            Err(_) => {
                eprintln!(
                    "conn={} stream={stream_id} 写 PROXY 头超时",
                    data.connection.id
                );
                true
            }
        };
        if failed {
            send_open_error(&data, stream_id, Status::TargetUnreachable).await;
            return Ok(());
        }
    }

    let ack = OpenAck { status: Status::Ok };
    if !data.send(FrameType::OpenAck, stream_id, ack.encode().to_vec()) {
        data.remove_stream(stream_id);
        return Ok(());
    }

    stream_relay(data, stream_id, target, rx).await;
    Ok(())
}

/// 归一化 IPv4-mapped 地址；目的 IP 未指定时按源地址族补全。
/// 与 Tokio 客户端一致：源/目的地址族不一致（或 mapped 归一化后不一致）
/// 时无法构造 PP 头，返回 `None`。
fn normalize_destination(source: SocketAddr, destination: SocketAddr) -> Option<SocketAddr> {
    let source_ip = normalize_ip(source.ip());
    let destination_ip = normalize_ip(destination.ip());
    let destination_ip = if destination_ip.is_unspecified() {
        if source_ip.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        }
    } else {
        destination_ip
    };
    if source_ip.is_ipv4() != destination_ip.is_ipv4() {
        return None;
    }
    Some(SocketAddr::new(destination_ip, destination.port()))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(value) => value.to_ipv4_mapped().map_or(IpAddr::V6(value), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

async fn send_open_error(data: &DataConnection, stream_id: u32, status: Status) {
    // 与 Tokio 客户端的失败序列一致：先回 OpenAck{status}，再回 Close{RST,status}。
    let ack = OpenAck { status };
    data.send(FrameType::OpenAck, stream_id, ack.encode().to_vec());
    data.send(
        FrameType::Close,
        stream_id,
        Close::rst(status).encode().to_vec(),
    );
    data.remove_stream(stream_id);
}

/// 目标 socket 的读取请求与结果。
enum TargetChunk {
    Data(Vec<u8>),
    Eof,
    Err,
}

/// 目标 socket 的写入命令。
enum TargetWrite {
    Data { bytes: Vec<u8>, lease: BudgetLease },
    Shutdown,
}

async fn stream_relay(
    data: Arc<DataConnection>,
    stream_id: u32,
    target: compio::net::TcpStream,
    mut rx: mpsc::UnboundedReceiver<StreamEvent>,
) {
    let (mut target_read, mut target_write) = target.into_split();
    let (req_tx, mut req_rx) = mpsc::unbounded::<usize>();
    let (chunk_tx, mut chunk_rx) = mpsc::unbounded::<TargetChunk>();
    let (write_tx, mut write_rx) = mpsc::unbounded::<TargetWrite>();

    // 专用 reader 任务：只有中继按当前流控额度（流/连接窗口与 max_frame）
    // 发出读取请求时才读目标 socket。读取 future 由本任务持有，不会随
    // select! 其它分支获胜被取消，规避 compio 提交的 op 被 drop 时取消
    // 而丢失已就绪数据的问题；每次读取大小受额度约束，因此不会超发数据帧。
    let reader = spawn_connection(async move {
        while let Ok(limit) = req_rx.recv().await {
            let buf = vec![0u8; limit];
            let compio::BufResult(io_result, buf) = target_read.read(buf).await;
            let (chunk, stop) = match io_result {
                Ok(0) => (TargetChunk::Eof, true),
                Ok(n) => (TargetChunk::Data(buf[..n].to_vec()), false),
                Err(_) => (TargetChunk::Err, true),
            };
            if chunk_tx.unbounded_send(chunk).is_err() {
                break;
            }
            if stop {
                // EOF/错误后读端不再发请求；保持 chunk_tx 存活（挂起），
                // 否则 chunk_rx 的 Closed 事件会被中继误判为读错误并 reset。
                futures_util::future::pending::<()>().await;
            }
        }
    });

    // 专用 writer 任务：把收到的数据顺序写入目标 socket。中继循环因此不再
    // 阻塞在 socket 写上，避免「中继忙着写目标、target 回显又阻塞在写」的
    // 双向背压死锁。写完并释放准入 lease 后再归还接收信用，保证背压语义：
    // 目标越慢，未消化数据越占住窗口，对端不会无限超发。
    // writer 写失败时立即通知中继，避免中继继续从目标读数据并静默丢弃，
    // 也避免流状态与准入额度滞留到 300 s 空闲超时。
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_notify = Arc::new(Notify::new());
    let writer_failed_flag = writer_failed.clone();
    let writer_notify_flag = writer_notify.clone();
    let writer = spawn_connection(async move {
        while let Ok(command) = write_rx.recv().await {
            match command {
                TargetWrite::Data { bytes, lease } => {
                    if let Err(error) = target_write.write_all(bytes).await.0 {
                        eprintln!("写目标失败：{error}");
                        writer_failed_flag.store(true, Ordering::Relaxed);
                        writer_notify_flag.notify_waiters();
                        break;
                    }
                    drop(lease);
                }
                TargetWrite::Shutdown => {
                    let _ = target_write.shutdown().await;
                    break;
                }
            }
        }
    });

    let mut send_credits = data.stream_window;
    let mut local_done = false;
    let mut remote_done = false;
    let mut reset = false;
    let mut remote_rst = false;
    let mut close_status = Status::Canceled;
    let mut last_activity = Instant::now();
    let mut read_pending = false;
    // 已从目标读到、但因连接窗口被其它流占用而暂未发出的数据。保留它并暂停
    // 新的读取（不超发），等 window_notify 唤醒后重试，而不是误重置流。
    let mut pending: Option<Vec<u8>> = None;

    loop {
        let closed_notified = data.connection.notify.notified();
        let window_notified = data.window_notify.notified();
        let writer_notified = writer_notify.notified();
        if local_done && remote_done {
            break;
        }
        if writer_failed.load(Ordering::Relaxed) {
            reset = true;
            break;
        }
        if data.connection.closed.load(Ordering::Relaxed) {
            reset = true;
            break;
        }
        if let Some(bytes) = pending.take() {
            let n = bytes.len() as u32;
            if data.try_take_connection(n) {
                send_credits = send_credits.saturating_sub(n);
                if !data.send(FrameType::Data, stream_id, bytes) {
                    reset = true;
                    break;
                }
            } else {
                pending = Some(bytes);
            }
        }

        let limit = if read_pending || local_done || pending.is_some() {
            0
        } else {
            usize::try_from(
                send_credits
                    .min(data.connection_available())
                    .min(data.connection.max_frame),
            )
            .unwrap_or(0)
            .min(READ_CHUNK)
        };
        if limit > 0 {
            if req_tx.unbounded_send(limit).is_err() {
                reset = true;
                break;
            }
            read_pending = true;
        }

        select_biased! {
            chunk = chunk_rx.recv().fuse() => {
                read_pending = false;
                match chunk {
                    Ok(TargetChunk::Data(bytes)) => {
                        last_activity = Instant::now();
                        let n = bytes.len() as u32;
                        if data.try_take_connection(n) {
                            send_credits = send_credits.saturating_sub(n);
                            if !data.send(FrameType::Data, stream_id, bytes) {
                                reset = true;
                                break;
                            }
                        } else {
                            // 连接窗口被其它流暂时占用：先存下数据，等窗口归还
                            // 后重试；保留数据块不会超出已读取的额度。
                            pending = Some(bytes);
                        }
                    }
                    Ok(TargetChunk::Eof) => {
                        last_activity = Instant::now();
                        local_done = true;
                        if !data.send(FrameType::Close, stream_id, Close::fin().encode().to_vec()) {
                            break;
                        }
                    }
                    Ok(TargetChunk::Err) | Err(_) => {
                        reset = true;
                        break;
                    }
                }
            }
            _ = closed_notified.fuse() => {
                reset = true;
                break;
            }
            _ = writer_notified.fuse() => {
                // writer 失败路径会置 writer_failed 并 notify；回到循环顶部统一处理。
            }
            _ = window_notified.fuse() => {}
            _ = time::sleep_until(last_activity + STREAM_IDLE).fuse() => {
                close_status = Status::IdleTimeout;
                reset = true;
                break;
            }
            event = rx.recv().fuse() => {
                match event {
                    Ok(StreamEvent::Data { bytes, lease }) => {
                        last_activity = Instant::now();
                        if write_tx
                            .unbounded_send(TargetWrite::Data { bytes, lease })
                            .is_err()
                        {
                            reset = true;
                            break;
                        }
                    }
                    Ok(StreamEvent::WindowUpdate(delta)) => {
                        match send_credits.checked_add(delta) {
                            Some(next) if next <= MAX_STREAM_WINDOW => send_credits = next,
                            _ => {
                                eprintln!(
                                    "conn={} stream={stream_id} 流窗口超过上限",
                                    data.connection.id
                                );
                                send_connection_goaway(
                                    &data.connection,
                                    GoAwayCode::ProtocolError,
                                    "流窗口超过上限",
                                );
                                close_status = Status::ProtocolError;
                                reset = true;
                                break;
                            }
                        }
                    }
                    Ok(StreamEvent::Close(close)) => {
                        if close.is_rst() {
                            // 对端 RST：立即释放，取消 writer（丢弃双向缓冲），
                            // 不再回应 RST，也不等待 writer 排空。
                            remote_rst = true;
                            reset = true;
                            break;
                        }
                        remote_done = true;
                        let _ = write_tx.unbounded_send(TargetWrite::Shutdown);
                    }
                    Ok(StreamEvent::Closed) | Err(_) => {
                        reset = true;
                        break;
                    }
                }
            }
        }
    }

    // 关闭写入通道并等待 writer 排空；先等排空再释放读任务，避免最后几块
    // 数据在 drop(writer) 时被取消丢失。异常路径直接取消即可。
    drop(write_tx);
    if reset {
        drop(reader);
        drop(writer);
    } else {
        drop(reader);
        let _ = writer.await;
    }
    if reset && !local_done && !remote_rst {
        data.send(
            FrameType::Close,
            stream_id,
            Close::rst(close_status).encode().to_vec(),
        );
    }
    data.remove_stream(stream_id);
}

struct ReconnectBackoff {
    next: Duration,
}

impl ReconnectBackoff {
    fn new() -> Self {
        Self {
            next: RECONNECT_MIN,
        }
    }

    fn reset(&mut self) {
        self.next = RECONNECT_MIN;
    }

    /// 指数退避 1 s → 60 s，带 ±20% 抖动（与 Tokio 客户端一致）。
    fn next_delay(&mut self) -> Duration {
        let base = self.next;
        self.next = (self.next * 2).min(RECONNECT_MAX);
        let mut bytes = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut bytes);
        let unit = u64::from_be_bytes(bytes) as f64 / u64::MAX as f64;
        let factor = 0.8 + 0.4 * unit;
        Duration::from_secs_f64(base.as_secs_f64() * factor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_backoff_grows_with_jitter_and_resets() {
        let mut backoff = ReconnectBackoff::new();
        let first = backoff.next_delay();
        assert!(first >= Duration::from_millis(800), "{first:?}");
        assert!(first <= Duration::from_millis(1200), "{first:?}");
        let second = backoff.next_delay();
        assert!(second >= Duration::from_millis(1600), "{second:?}");
        assert!(second <= Duration::from_millis(2400), "{second:?}");
        for _ in 0..10 {
            backoff.next_delay();
        }
        let capped = backoff.next_delay();
        assert!(capped >= Duration::from_secs(48), "{capped:?}");
        assert!(capped <= Duration::from_secs(72), "{capped:?}");
        backoff.reset();
        let reset = backoff.next_delay();
        assert!(reset >= Duration::from_millis(800), "{reset:?}");
        assert!(reset <= Duration::from_millis(1200), "{reset:?}");
    }

    #[test]
    fn data_goaway_exit_distinguishes_scale_down() {
        assert_eq!(data_goaway_exit(GoAwayCode::ScaleDown), DataExit::Retired);
        for code in [
            GoAwayCode::AuthFailed,
            GoAwayCode::Overload,
            GoAwayCode::ProtocolError,
            GoAwayCode::Normal,
        ] {
            assert_eq!(data_goaway_exit(code), DataExit::Failed);
        }
    }

    /// 回归：控制连接退避只在「注册后稳定存活 ≥ 10 s」时重置；未注册或
    /// 注册后立即断开必须继续沿用当前退避档位（避免固定 1 s 重连风暴）。
    #[test]
    fn control_backoff_resets_only_after_registered_stability() {
        let now = Instant::now();
        assert!(!control_backoff_should_reset(None, now));
        assert!(!control_backoff_should_reset(Some(now), now));
        assert!(!control_backoff_should_reset(
            Some(now - Duration::from_secs(1)),
            now
        ));
        assert!(control_backoff_should_reset(
            Some(now - DATA_CONNECTION_STABLE),
            now
        ));
        assert!(control_backoff_should_reset(
            Some(now - Duration::from_secs(11)),
            now
        ));
    }

    fn test_data_connection() -> (
        Arc<DataConnection>,
        mpsc::UnboundedReceiver<WriterMessage>,
        Arc<AtomicBool>,
        Arc<Notify>,
    ) {
        let (tx, rx) = mpsc::unbounded();
        let closed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let active_streams = Arc::new(AtomicU32::new(0));
        let connection = Arc::new(Connection {
            id: 1,
            tx,
            closed: closed.clone(),
            notify: notify.clone(),
            max_frame: 16 * 1024,
            draining: AtomicBool::new(false),
            active_streams: active_streams.clone(),
            pending_bytes: Arc::new(AtomicU64::new(0)),
        });
        let data = Arc::new(DataConnection {
            connection,
            streams: Mutex::new(HashMap::new()),
            stream_window: 256 * 1024,
            connection_send: Mutex::new(8 * 1024 * 1024),
            connection_max: MAX_CONNECTION_WINDOW,
            window_notify: Notify::new(),
            stream_notify: Notify::new(),
            stats: Arc::new(PoolStats::default()),
            active_streams,
            recv_connection: Mutex::new(8 * 1024 * 1024),
            connection_recv_initial: 8 * 1024 * 1024,
            stream_recv_initial: 256 * 1024,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
        });
        (data, rx, closed, notify)
    }

    fn window_updates(rx: &mut mpsc::UnboundedReceiver<WriterMessage>) -> Vec<(u32, u32)> {
        let mut updates = Vec::new();
        while let Ok(WriterMessage::Frame(outbound)) = rx.try_recv() {
            if outbound.frame_type == FrameType::WindowUpdate {
                updates.push((
                    outbound.stream_id,
                    decode_window_update(&outbound.payload).expect("解码 WindowUpdate"),
                ));
            }
        }
        updates
    }

    /// 回归：流被重置/丢弃时，已从连接接收窗口扣除的字节必须通过
    /// `BudgetLease::drop` 回填并发出 `WindowUpdate`，避免慢目标/重置导致
    /// 连接接收窗口永久泄漏，最终拖死同连接上的其它流。
    #[test]
    fn dropped_client_data_lease_restores_receive_window() {
        let (data, mut rx, _closed, _notify) = test_data_connection();
        let (stream_tx, _stream_rx) = mpsc::unbounded();
        assert!(data.insert_stream(7, Proto::Tcp, stream_tx));
        let amount = 100 * 1024u32;
        assert!(data.consume_receive(7, amount).expect("窗口足够"));
        let lease = data.try_admission(7, amount).expect("准入足够");
        assert_eq!(
            *data.recv_connection.lock().unwrap(),
            8 * 1024 * 1024 - amount
        );

        // 模拟对端 RST：流已移除，中继取消 writer 并丢弃尚未写出的 lease。
        data.remove_stream(7);
        drop(lease);
        assert_eq!(*data.recv_connection.lock().unwrap(), 8 * 1024 * 1024);
        assert_eq!(data.admission.used(), 0);
        let updates = window_updates(&mut rx);
        let connection_grant: u32 = updates
            .iter()
            .filter(|(id, _)| *id == 0)
            .map(|(_, delta)| *delta)
            .sum();
        assert_eq!(connection_grant, amount, "连接级窗口应回填 {amount} 字节");
        assert!(
            updates.iter().all(|(id, _)| *id != 7),
            "流已移除，不再回填流级窗口"
        );
    }

    #[test]
    fn destination_uses_source_family_when_unspecified() {
        let source = "198.51.100.9:40000".parse().expect("源");
        let destination = "0.0.0.0:5353".parse().expect("目的");
        let normalized = normalize_destination(source, destination).expect("归一化");
        assert_eq!(normalized, "0.0.0.0:5353".parse().expect("期望"));

        let source = "[2001:db8::9]:40000".parse().expect("源");
        let destination = "[::]:5353".parse().expect("目的");
        let normalized = normalize_destination(source, destination).expect("归一化");
        assert_eq!(normalized, "[::]:5353".parse().expect("期望"));
    }

    #[test]
    fn destination_normalizes_ipv4_mapped() {
        let source = "[::ffff:198.51.100.9]:40000".parse().expect("源");
        let destination = "203.0.113.7:443".parse().expect("目的");
        let normalized = normalize_destination(source, destination).expect("归一化");
        assert_eq!(normalized, "203.0.113.7:443".parse().expect("期望"));
    }

    #[test]
    fn destination_rejects_family_mismatch() {
        let source = "198.51.100.9:40000".parse().expect("源");
        let destination = "[2001:db8::7]:443".parse().expect("目的");
        assert!(normalize_destination(source, destination).is_none());
    }

    #[test]
    fn stream_accounting_returns_to_zero_and_duplicate_remove_is_idempotent() {
        let (data, _rx, _closed, _notify) = test_data_connection();
        let (tx1, _rx1) = mpsc::unbounded();
        let (tx2, _rx2) = mpsc::unbounded();
        assert!(data.insert_stream(1, Proto::Tcp, tx1));
        assert!(data.insert_stream(2, Proto::Tcp, tx2));
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 2);
        assert_eq!(data.active_streams.load(Ordering::Relaxed), 2);

        data.remove_stream(1);
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 1);
        assert_eq!(data.active_streams.load(Ordering::Relaxed), 1);
        // 重复移除（例如 RST 已清槽后中继收尾再调一次）不得重复扣减。
        data.remove_stream(1);
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 1);

        data.close_streams();
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(data.active_streams.load(Ordering::Relaxed), 0);
        data.close_streams();
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn connection_send_tracks_and_writer_releases_pending_data_bytes() {
        let (tx, mut rx) = mpsc::unbounded::<WriterMessage>();
        let pending = Arc::new(AtomicU64::new(0));
        let connection = Connection {
            id: 9,
            tx,
            closed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            max_frame: 16 * 1024,
            draining: AtomicBool::new(false),
            active_streams: Arc::new(AtomicU32::new(0)),
            pending_bytes: pending.clone(),
        };
        // 只有 Data 计入待发送字节；非 Data 帧不计入。
        assert!(connection.send(FrameType::Ping, 0, vec![0u8; 8]));
        assert!(connection.send(FrameType::Data, 1, vec![0u8; 100]));
        connection.try_send(FrameType::Data, 1, vec![0u8; 40]);
        connection.try_send(FrameType::Close, 1, vec![0u8; 5]);
        assert_eq!(pending.load(Ordering::Relaxed), 140);
        while let Ok(message) = rx.try_recv() {
            take_pending(&pending, &message);
        }
        assert_eq!(pending.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn pool_state_tracks_peak_load_and_skips_draining_candidates() {
        let pool = PoolState::new(32 * 1024 * 1024);
        let make = |id: u64, active: u32, pending: u64| {
            let (tx, _rx) = mpsc::unbounded::<WriterMessage>();
            Arc::new(Connection {
                id,
                tx,
                closed: Arc::new(AtomicBool::new(false)),
                notify: Arc::new(Notify::new()),
                max_frame: 16 * 1024,
                draining: AtomicBool::new(false),
                active_streams: Arc::new(AtomicU32::new(active)),
                pending_bytes: Arc::new(AtomicU64::new(pending)),
            })
        };
        let busy = make(1, 5, 4 * 1024 * 1024);
        let idle = make(2, 1, 1024);
        pool.register(busy.clone());
        pool.register(idle.clone());
        assert_eq!(pool.max_active_streams(), 5);
        assert_eq!(pool.max_pending_bytes(), 4 * 1024 * 1024);
        // 活跃流最少且不超过阈值的连接是缩容候选。
        let candidate = pool.pick_draining_candidate(4).expect("应有候选");
        assert!(Arc::ptr_eq(&candidate, &idle));
        assert!(pool.pick_draining_candidate(0).is_none());
        // 已排空的连接不再被选为候选。
        idle.draining.store(true, Ordering::Relaxed);
        assert!(pool.pick_draining_candidate(4).is_none());
        // 注销后不再参与峰值统计。
        pool.unregister(&busy);
        assert_eq!(pool.max_active_streams(), 1);
        assert_eq!(pool.max_pending_bytes(), 1024);
        // shutdown_all 关闭所有在册连接。
        pool.shutdown_all();
        assert!(idle.closed.load(Ordering::Relaxed));
    }

    #[test]
    fn reaper_removes_only_finished_slot_tasks() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let mut pool: Vec<compio::runtime::JoinHandle<()>> = Vec::new();
            pool.push(spawn_connection(async {}));
            pool.push(spawn_connection(async {
                futures_util::future::pending::<()>().await;
            }));
            time::sleep(Duration::from_millis(30)).await;
            reap_finished_data_tasks(&mut pool).await;
            assert_eq!(pool.len(), 1, "只应移除已结束的任务");
            assert!(!pool[0].is_finished(), "仍在运行的任务应保留");
            drop(pool);
        });
    }

    #[test]
    fn pool_connection_guard_unregisters_closes_and_releases_streams_on_drop() {
        let (data, _rx, closed, _notify) = test_data_connection();
        let pool = Arc::new(PoolState::new(32 * 1024 * 1024));
        pool.register(data.connection.clone());
        let (stream_tx, _stream_rx) = mpsc::unbounded();
        assert!(data.insert_stream(5, Proto::Tcp, stream_tx));
        assert_eq!(pool.max_active_streams(), 1);

        let guard = PoolConnectionGuard {
            pool: pool.clone(),
            connection: data.connection.clone(),
            data: data.clone(),
        };
        drop(guard);
        assert!(
            !pool
                .connections
                .lock()
                .unwrap()
                .iter()
                .any(|c| Arc::ptr_eq(c, &data.connection)),
            "守卫 drop 应注销连接"
        );
        assert!(closed.load(Ordering::Relaxed), "守卫 drop 应关闭连接");
        assert_eq!(data.stats.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(data.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(data.admission.used(), 0);
    }

    #[test]
    fn key_fallback_only_for_pre_auth_key_failures() {
        let io: anyhow::Error = Error::Malformed("握手 I/O 失败").into();
        assert!(handshake_error_allows_key_fallback(&io));
        let peer: anyhow::Error = Error::PeerClosed.into();
        assert!(handshake_error_allows_key_fallback(&peer));
        let unauthorized: anyhow::Error = Error::HandshakeRejected {
            status: Status::Unauthorized,
            reason: String::new(),
        }
        .into();
        assert!(handshake_error_allows_key_fallback(&unauthorized));
        for status in [
            Status::BadMac,
            Status::BadVersion,
            Status::NoSuite,
            Status::UnsupportedCaps,
            Status::Malformed,
            Status::Internal,
        ] {
            let rejected: anyhow::Error = Error::HandshakeRejected {
                status,
                reason: String::new(),
            }
            .into();
            assert!(
                !handshake_error_allows_key_fallback(&rejected),
                "{status:?} 不应换钥匙重试"
            );
        }
        let version: anyhow::Error = Error::UnsupportedVersion {
            got: 2,
            supported: 1,
        }
        .into();
        assert!(!handshake_error_allows_key_fallback(&version));
        let token: anyhow::Error = Error::UnknownToken.into();
        assert!(!handshake_error_allows_key_fallback(&token));
    }
}
