//! P1 客户端运行时：控制连接注册/重连、数据连接池与 TCP 目标转发。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::AeadAlgorithm;
use srcp_core::flow::{
    Admission, AdmissionLease, Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW,
    decode_window_update,
};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    ClientConfig, ClientEstablished, ClientHandshake, MAX_HANDSHAKE_PAYLOAD,
};
use srcp_core::session::{
    Attach, Open, OpenAck, Ping, Register, RegisterAck, RegisterEntry, SessionCodec, SessionRead,
    SessionWrite,
};
use srcp_core::udp::{DatagramReassembler, MAX_REASSEMBLY_BYTES, ReassemblyBudget, fragments};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_transport::{
    FramedRead, FramedStream, FramedWrite, KcpConnector, QuicClientOptions, QuicConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::time::{interval, timeout};

use srcp_proxy::Protocol as ProxyKind;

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

/// 控制连接和数据连接共用的拨号器。
enum Dialer {
    Tcp,
    Quic(Arc<QuicConnector>),
    Kcp(Arc<KcpConnector>),
}

/// 启动客户端运行时。
pub fn run(config: Config) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 Tokio 运行时失败")?;
    runtime.block_on(serve(config))
}

async fn serve(config: Config) -> Result<()> {
    let config = Arc::new(config);
    // 控制与数据连接共用一个 QUIC Endpoint/ClientConfig，TLS session
    // resumption 缓存才能跨连接复用（ADR-0016）；KCP 也共用一个 UDP socket，
    // 通过 conv 在同一 4 元组上复用。
    let dialer = match config.transport {
        Transport::Tcp => Arc::new(Dialer::Tcp),
        Transport::Quic => Arc::new(Dialer::Quic(Arc::new(
            QuicConnector::new(config.server, quic_options(&config))
                .context("创建 QUIC 客户端连接器失败")?,
        ))),
        Transport::Kcp => Arc::new(Dialer::Kcp(Arc::new(
            KcpConnector::new(config.server, config.kcp)
                .await
                .context("创建 KCP 客户端连接器失败")?,
        ))),
    };
    let mut backoff = ReconnectBackoff::new();
    loop {
        let registered_at = Arc::new(Mutex::new(None::<Instant>));
        let outcome = run_session(config.clone(), registered_at.clone(), dialer.clone()).await;
        match outcome {
            Ok(()) => return Ok(()),
            Err(error) => {
                // 退避重置以「注册完成后稳定存活 ≥ 10 s」为准（与数据连接槽
                // 一致）：若只按是否注册过重置，服务端刚注册即断开会让客户端
                // 永远停在 0.8–1.2 s 重试，形成固定频率的重连风暴。
                let registered_stable = registered_at.lock().ok().and_then(|at| *at);
                if control_backoff_should_reset(registered_stable, Instant::now()) {
                    backoff.reset();
                }
                let delay = backoff.next_delay();
                eprintln!(
                    "控制会话结束：{error:#}；{:.1} s 后重连",
                    delay.as_secs_f64()
                );
                tokio::time::sleep(delay).await;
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
    println!(
        "已连接 {}，suite={:?}，max_frame={}，zstd={}",
        config.server,
        established.suite,
        max_frame,
        established.caps.has_zstd()
    );

    let (seal, control_open) = cipher.split();
    let (control_tx, control_rx) = mpsc::channel(256);
    let control_closed = Arc::new(AtomicBool::new(false));
    let control_notify = Arc::new(Notify::new());
    let control = Arc::new(Connection {
        id: 0,
        tx: control_tx,
        closed: control_closed.clone(),
        notify: control_notify.clone(),
        max_frame,
        draining: AtomicBool::new(false),
        active_streams: Arc::new(AtomicU32::new(0)),
        pending_bytes: Arc::new(AtomicU64::new(0)),
    });
    let _control_writer = srcp_transport::spawn_connection(writer_task(
        control_write,
        seal,
        control_rx,
        control_closed,
        control_notify,
        control.pending_bytes.clone(),
    ));

    let shutdown = Arc::new(Notify::new());
    serve_inner(
        config,
        shutdown,
        control_read,
        control_open,
        control,
        established.buffer_bytes,
        registered_at,
        dialer,
    )
    .await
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

    /// 指数退避 1 s → 60 s，带 ±20% 抖动。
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
    // 时回退到下一把；QUIC/KCP 仍只用第一把（QUIC 的其余公钥只作证书 pin）。
    let keys: &[srcp_core::crypto::PublicKey] = if config.transport == Transport::Tcp {
        &config.public_keys
    } else {
        std::slice::from_ref(&config.public_key)
    };
    let mut last_error: Option<anyhow::Error> = None;
    for (index, key) in keys.iter().enumerate() {
        let stream = match config.transport {
            Transport::Tcp => timeout(timeout_duration, srcp_transport::connect(config.server))
                .await
                .map_err(|_| anyhow::anyhow!("连接服务端 {} 超时", config.server))?
                .with_context(|| format!("连接服务端 {} 失败", config.server))?,
            Transport::Quic => {
                let Dialer::Quic(connector) = dialer else {
                    anyhow::bail!("QUIC 连接器未初始化");
                };
                let stream = timeout(timeout_duration, connector.connect(config.server))
                    .await
                    .map_err(|_| anyhow::anyhow!("QUIC 连接服务端 {} 超时", config.server))?
                    .with_context(|| format!("QUIC 连接服务端 {} 失败", config.server))?;
                srcp_transport::Stream::quic(stream)
            }
            Transport::Kcp => {
                let Dialer::Kcp(connector) = dialer else {
                    anyhow::bail!("KCP 连接器未初始化");
                };
                let stream = connector
                    .connect()
                    .with_context(|| format!("KCP 连接服务端 {} 失败", config.server))?;
                srcp_transport::Stream::kcp(stream)
            }
        };
        let quic_info = stream.quic_info().cloned();
        let kcp_info = stream.kcp_info().cloned();
        let mut framed = FramedStream::new(stream);
        let (established, codec) = match client_handshake(&mut framed, config, *key).await {
            Ok(value) => value,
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
        };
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
        if let Some(info) = kcp_info {
            println!(
                "KCP 已连接 {}，conv={}，key_id={}，local={}",
                config.server,
                info.conv,
                key.key_id_hex(),
                info.local
            );
        }
        let (read, write) = framed.into_split();
        return Ok((established, codec, read, write));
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
    timeout(
        HANDSHAKE_TIMEOUT,
        framed.read_frame(MAX_HANDSHAKE_PAYLOAD as u32),
    )
    .await
    .map_err(|_| Error::Malformed("握手超时"))?
    .map_err(|_| Error::Malformed("握手 I/O 失败"))
}

async fn write_handshake(framed: &mut FramedStream, frame: &Frame) -> CoreResult<()> {
    timeout(HANDSHAKE_TIMEOUT, framed.write_frame(frame))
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

struct Outbound {
    frame_type: FrameType,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

enum WriterMessage {
    Frame(Outbound),
    Shutdown,
}

struct Connection {
    id: u64,
    tx: mpsc::Sender<WriterMessage>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    max_frame: u32,
    draining: AtomicBool,
    active_streams: Arc<AtomicU32>,
    /// 已入队但尚未交给写任务的 `Data` 字节数，用于 `auto` 扩容。
    /// 写任务通过 Arc 持有计数而不是整个 Connection，避免
    /// “写任务 → Connection → tx → 通道吊住写任务”的自持环。
    pending_bytes: Arc<AtomicU64>,
}

impl Connection {
    async fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        self.send_with_flags(frame_type, 0, stream_id, payload)
            .await
    }

    async fn send_with_flags(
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
            .send(WriterMessage::Frame(Outbound {
                frame_type,
                flags,
                stream_id,
                payload,
            }))
            .await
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
            .try_send(WriterMessage::Frame(Outbound {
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
        let _ = self.tx.try_send(WriterMessage::Shutdown);
        self.notify.notify_waiters();
    }

    fn pending_bytes(&self) -> u64 {
        self.pending_bytes.load(Ordering::Relaxed)
    }
}

async fn write_message(
    write: &mut FramedWrite,
    seal: &mut SessionWrite,
    message: WriterMessage,
) -> bool {
    match message {
        WriterMessage::Frame(frame) => {
            match seal.seal(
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
            }
        }
        WriterMessage::Shutdown => false,
    }
}

async fn writer_task(
    mut write: FramedWrite,
    mut seal: SessionWrite,
    mut rx: mpsc::Receiver<WriterMessage>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    pending: Arc<AtomicU64>,
) {
    loop {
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
        tokio::select! {
            _ = notify.notified() => {}
            message = rx.recv() => {
                match message {
                    Some(message) => {
                        take_pending(&pending, &message);
                        if !write_message(&mut write, &mut seal, message).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    let _ = write.shutdown().await;
}

fn take_pending(pending: &AtomicU64, message: &WriterMessage) {
    if let WriterMessage::Frame(frame) = message
        && frame.frame_type == FrameType::Data
    {
        pending.fetch_sub(frame.payload.len() as u64, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_inner(
    config: Arc<Config>,
    shutdown: Arc<Notify>,
    mut control_read: FramedRead,
    mut control_open: SessionRead,
    control: Arc<Connection>,
    buffer_bytes: u32,
    registered_at: Arc<Mutex<Option<Instant>>>,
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

    let mut control_task = tokio::spawn(control_loop(
        control_read,
        control_open,
        control.clone(),
        shutdown.clone(),
    ));

    let requested = match config.data_connections {
        DataConnections::Fixed(value) => value,
        DataConnections::Auto => config.pool.min.max(1),
    };
    let cap = max_data_connections.max(1);
    let mut desired = requested.min(cap).max(1);
    let auto = matches!(config.data_connections, DataConnections::Auto);
    let min_desired = config.pool.min.max(1).min(cap);
    let max_desired = config.pool.max.max(min_desired).min(cap);
    let mut low_since: Option<Instant> = None;
    let mut scale_tick = interval(config.pool.scale_cooldown.max(Duration::from_secs(1)));
    scale_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if requested > cap {
        eprintln!("data_connections={requested} 超过服务端上限 {cap}，实际使用 {desired} 条");
    }

    let pool_state = Arc::new(PoolState::new(buffer_bytes));
    let stats = pool_state.stats.clone();
    let mut pool = tokio::task::JoinSet::new();
    for _ in 0..desired {
        spawn_data_task(
            &mut pool,
            config.clone(),
            session_id,
            attach_token,
            shutdown.clone(),
            stats.clone(),
            pool_state.clone(),
            dialer.clone(),
        );
    }

    let outcome = loop {
        tokio::select! {
            _ = shutdown.notified() => break Ok(()),
            result = &mut control_task => {
                break match result {
                    Ok(Ok(())) => Err(anyhow::anyhow!("控制连接已关闭")),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(anyhow::anyhow!("控制任务异常：{error}")),
                };
            }
            _ = scale_tick.tick(), if auto => {
                let active = stats.active_streams.load(Ordering::Relaxed);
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
                        shutdown.clone(),
                        stats.clone(),
                        pool_state.clone(),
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
                    let since = low_since.get_or_insert_with(Instant::now);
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
                            connection.try_send(
                                FrameType::GoAway,
                                0,
                                frame.payload().to_vec(),
                            );
                        }
                        let forced = connection.clone();
                        let forced_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            // 会话退出时不再需要补shutdown，避免任务吊住 Connection。
                            tokio::select! {
                                _ = forced_shutdown.notified() => {}
                                _ = tokio::time::sleep(Duration::from_secs(35)) => {
                                    forced.shutdown();
                                }
                            }
                        });
                        desired -= 1;
                        low_since = None;
                        println!("连接池缩容到 {desired} 条（活跃流 {active}）");
                    }
                } else {
                    low_since = None;
                }
            }
            joined = pool.join_next() => {
                match joined {
                    None => break Err(anyhow::anyhow!("数据连接池已空")),
                    Some(Ok(())) => {}
                    Some(Err(error)) => eprintln!("数据连接任务异常：{error}"),
                }
                // 任务自身负责失败退避与重连；这里只补建正常退出（如缩容）的槽位。
                while pool.len() < usize::from(desired) {
                    spawn_data_task(
                        &mut pool,
                        config.clone(),
                        session_id,
                        attach_token,
                        shutdown.clone(),
                        stats.clone(),
                        pool_state.clone(),
                        dialer.clone(),
                    );
                }
            }
        }
    };

    shutdown.notify_waiters();
    // 显式关闭所有连接：被 abort 的任务不会再执行自己的 shutdown 路径，
    // 写任务依赖显式 shutdown 或 Connection 释放（tx 关闭）才能退出。
    control.shutdown();
    pool_state.shutdown_all();
    control_task.abort();
    pool.abort_all();
    outcome
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataExit {
    /// 连接被正常关闭或缩容，任务应退出，不再补建。
    Retired,
    /// 连接曾成功建立，随后正常断开；稳定运行后重置退避。
    Closed,
    /// 握手、Attach 或协议失败，保留当前退避并继续重试。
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

#[allow(clippy::too_many_arguments)]
fn spawn_data_task(
    pool: &mut tokio::task::JoinSet<()>,
    config: Arc<Config>,
    session_id: u64,
    attach_token: [u8; 16],
    shutdown: Arc<Notify>,
    stats: Arc<PoolStats>,
    pool_state: Arc<PoolState>,
    dialer: Arc<Dialer>,
) {
    pool.spawn(async move {
        // 每个池槽独立维护退避，避免一条坏连接拖慢其余连接。
        let mut backoff = ReconnectBackoff::new();
        loop {
            let started = Instant::now();
            match run_data_connection(
                config.clone(),
                session_id,
                attach_token,
                shutdown.clone(),
                stats.clone(),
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
            tokio::select! {
                _ = shutdown.notified() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });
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
    let (established, data_cipher, data_read, data_write) =
        connect_handshake(&config, &dialer).await?;
    let (data_seal, data_open) = data_cipher.split();
    let data_max = data_open.max_frame();
    let (data_tx, data_rx) = mpsc::channel(256);
    let data_closed = Arc::new(AtomicBool::new(false));
    let data_notify = Arc::new(Notify::new());
    let active_streams = Arc::new(AtomicU32::new(0));
    let connection_id = pool_state.next_connection_id();
    let data_connection = Arc::new(Connection {
        id: connection_id,
        tx: data_tx,
        closed: data_closed.clone(),
        notify: data_notify.clone(),
        max_frame: data_max,
        draining: AtomicBool::new(false),
        active_streams: active_streams.clone(),
        pending_bytes: Arc::new(AtomicU64::new(0)),
    });
    println!(
        "数据连接 conn={connection_id} 已建立，来自 {}",
        config.server
    );
    let _data_writer = srcp_transport::spawn_connection(writer_task(
        data_write,
        data_seal,
        data_rx,
        data_closed,
        data_notify,
        data_connection.pending_bytes.clone(),
    ));

    let attach = Attach {
        session_id,
        attach_token,
    };
    if !data_connection
        .send(FrameType::Attach, 0, attach.encode().to_vec())
        .await
    {
        data_connection.shutdown();
        bail!("发送 Attach 失败");
    }
    pool_state.register(data_connection.clone());

    let result = data_loop(
        config,
        data_connection.clone(),
        data_read,
        data_open,
        shutdown,
        established.stream_window,
        established.connection_window,
        stats,
        active_streams,
        pool_state.admission.clone(),
        pool_state.admission_notify.clone(),
        pool_state.reassembly_budget.clone(),
    )
    .await;
    pool_state.unregister(&data_connection);
    println!("数据连接 conn={connection_id} 已关闭");
    result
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
        if !connection
            .send(
                frame.frame_type(),
                frame.stream_id(),
                frame.payload().to_vec(),
            )
            .await
        {
            bail!("发送 Register 失败");
        }
        let ack = timeout(Duration::from_secs(10), read_frame(read, open))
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
    // RegisterAck 比同批 Register 多出约 27 字节的会话字段；为 ack 预留空间，
    // 避免 max_frame=1 KiB 时请求刚好塞满、响应却超限。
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
    let mut ping = interval(CONTROL_PING);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_rx = Instant::now();
    let rng = SystemRandom::new();

    loop {
        if connection.closed.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = ping.tick() => {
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
            frame = read_frame(&mut read, &mut open) => {
                let frame = frame?;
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
                    // 与 Compio 客户端一致：控制连接收到 GoAway 视为会话结束，
                    // 回到 serve 的退避重连循环，而不是当作正常退出结束进程。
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
    connection.shutdown();
    Ok(())
}

#[derive(Debug)]
enum StreamEvent {
    Data { bytes: Vec<u8>, lease: BudgetLease },
    Datagram { bytes: Vec<u8>, lease: BudgetLease },
    WindowUpdate(u32),
    Close(Close),
    Closed,
}

#[derive(Default)]
struct PoolStats {
    active_streams: AtomicU32,
}

struct PoolState {
    stats: Arc<PoolStats>,
    connections: Mutex<Vec<Arc<Connection>>>,
    next_id: AtomicU64,
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
    reassembly_budget: Arc<ReassemblyBudget>,
}

impl PoolState {
    fn new(buffer_bytes: u32) -> Self {
        Self {
            stats: Arc::new(PoolStats::default()),
            connections: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            admission: Arc::new(Admission::new(buffer_bytes)),
            admission_notify: Arc::new(Notify::new()),
            reassembly_budget: Arc::new(ReassemblyBudget::new(MAX_REASSEMBLY_BYTES)),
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
            .map(|connection| connection.pending_bytes())
            .max()
            .unwrap_or(0)
    }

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

struct DataConnection {
    connection: Arc<Connection>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    stream_window: u32,
    connection_send: Mutex<u32>,
    connection_max: u32,
    window_notify: Notify,
    stats: Arc<PoolStats>,
    active_streams: Arc<AtomicU32>,
    recv_connection: Mutex<u32>,
    connection_recv_initial: u32,
    stream_recv_initial: u32,
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
    /// 该客户端所有 UDP 流共享的分片重组预算。
    reassembly_budget: Arc<ReassemblyBudget>,
    /// 因重组预算不足而丢弃的数据报数量。
    reassembly_dropped: AtomicU64,
}

struct StreamSlot {
    tx: mpsc::Sender<StreamEvent>,
    proto: Proto,
    recv_window: u32,
    reassembly: Option<DatagramReassembler>,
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

    fn stream_tx(&self, stream_id: u32) -> Option<mpsc::Sender<StreamEvent>> {
        self.streams
            .lock()
            .expect("streams 锁")
            .get(&stream_id)
            .map(|slot| slot.tx.clone())
    }

    /// 消费接收窗口。流不存在时返回 `Ok(false)`：迟到 Data（流已关闭/移除）
    /// 或未知流丢弃、不记账，不因此杀死整条连接。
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

    fn insert_stream(&self, stream_id: u32, proto: Proto, tx: mpsc::Sender<StreamEvent>) -> bool {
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
                reassembly: (proto == Proto::Udp).then(DatagramReassembler::new),
            },
        );
        drop(streams);
        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn stream_proto(&self, stream_id: u32) -> Option<Proto> {
        self.streams
            .lock()
            .expect("streams 锁")
            .get(&stream_id)
            .map(|slot| slot.proto)
    }

    /// 推进一个 `Datagram` 分片；收齐时返回完整数据报。
    fn push_datagram(
        &self,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
    ) -> CoreResult<Option<Vec<u8>>> {
        let mut streams = self.streams.lock().expect("streams 锁");
        let Some(slot) = streams.get_mut(&stream_id) else {
            // 迟到 Datagram（流已关闭/移除）：丢弃；`Ok(None)` 表示无数据报可投递。
            return Ok(None);
        };
        if slot.proto != Proto::Udp {
            return Err(Error::FrameNotAllowed(FrameType::Datagram));
        }
        let Some(reassembly) = slot.reassembly.as_mut() else {
            return Err(Error::InvalidStreamState("UDP 流缺少重组器"));
        };
        let first = flags & srcp_core::frame::flags::DATAGRAM_FIRST != 0;
        let last = flags & srcp_core::frame::flags::DATAGRAM_LAST != 0;

        // 残片先记账再写入；预算不足时丢弃整个数据报（ADR-0018）。
        let before = reassembly.buffered() as u64;
        let result = reassembly.push(first, last, payload);
        let after = reassembly.buffered() as u64;
        match after.cmp(&before) {
            std::cmp::Ordering::Greater => {
                if !self.reassembly_budget.try_grow(after - before) {
                    reassembly.discard_partial();
                    self.reassembly_budget.release(before);
                    self.reassembly_dropped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
            }
            std::cmp::Ordering::Less => self.reassembly_budget.release(before - after),
            std::cmp::Ordering::Equal => {}
        }
        result
    }

    fn release_reassembly(&self, slot: &StreamSlot) {
        if let Some(reassembly) = slot.reassembly.as_ref() {
            self.reassembly_budget.release(reassembly.buffered() as u64);
        }
    }

    /// 取走并清零因重组预算丢弃的数据报数。
    fn take_reassembly_dropped(&self) -> u64 {
        self.reassembly_dropped.swap(0, Ordering::Relaxed)
    }

    fn remove_stream(&self, stream_id: u32) {
        let removed = self.streams.lock().expect("streams 锁").remove(&stream_id);
        if let Some(slot) = removed {
            self.release_reassembly(&slot);
            self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// 对端 `Close{RST}` 直接移除流状态：返回事件通道用于投递 `Close`，并一次性
    /// 释放 UDP 重组预算、扣减全局/连接活跃流计数（重复调用幂等）。
    fn take_stream_on_rst(&self, stream_id: u32) -> Option<mpsc::Sender<StreamEvent>> {
        let slot = self
            .streams
            .lock()
            .expect("streams 锁")
            .remove(&stream_id)?;
        self.release_reassembly(&slot);
        self.stats.active_streams.fetch_sub(1, Ordering::Relaxed);
        self.active_streams.fetch_sub(1, Ordering::Relaxed);
        Some(slot.tx)
    }

    fn close_streams(&self) {
        let mut streams = self.streams.lock().expect("streams 锁");
        let count = streams.len() as u32;
        for (_, slot) in streams.drain() {
            self.release_reassembly(&slot);
            let _ = slot.tx.try_send(StreamEvent::Closed);
        }
        drop(streams);
        if count > 0 {
            self.stats
                .active_streams
                .fetch_sub(count, Ordering::Relaxed);
            self.active_streams.fetch_sub(count, Ordering::Relaxed);
        }
    }

    fn try_admission(&self, amount: u32) -> Option<BudgetLease> {
        self.admission.try_lease(amount).map(|lease| BudgetLease {
            lease: Some(lease),
            notify: self.admission_notify.clone(),
        })
    }

    async fn acquire_admission(&self, amount: u32) -> BudgetLease {
        loop {
            let notified = self.admission_notify.notified();
            if let Some(lease) = self.admission.try_lease(amount) {
                return BudgetLease {
                    lease: Some(lease),
                    notify: self.admission_notify.clone(),
                };
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
struct BudgetLease {
    lease: Option<AdmissionLease>,
    notify: Arc<Notify>,
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        drop(self.lease.take());
        self.notify.notify_waiters();
    }
}

#[allow(clippy::too_many_arguments)]
async fn data_loop(
    config: Arc<Config>,
    connection: Arc<Connection>,
    read: FramedRead,
    open: SessionRead,
    shutdown: Arc<Notify>,
    stream_window: u32,
    connection_window: u32,
    stats: Arc<PoolStats>,
    active_streams: Arc<AtomicU32>,
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
    reassembly_budget: Arc<ReassemblyBudget>,
) -> Result<DataExit> {
    let data = Arc::new(DataConnection {
        connection: connection.clone(),
        streams: Mutex::new(HashMap::new()),
        stream_window,
        connection_send: Mutex::new(connection_window),
        connection_max: MAX_CONNECTION_WINDOW,
        window_notify: Notify::new(),
        stats,
        active_streams,
        recv_connection: Mutex::new(connection_window),
        connection_recv_initial: connection_window,
        stream_recv_initial: stream_window,
        admission,
        admission_notify,
        reassembly_budget,
        reassembly_dropped: AtomicU64::new(0),
    });
    let result = data_loop_inner(
        config,
        connection.clone(),
        data.clone(),
        read,
        open,
        shutdown,
    )
    .await;
    connection.shutdown();
    data.close_streams();
    let reassembly_dropped = data.take_reassembly_dropped();
    if reassembly_dropped > 0 {
        println!(
            "数据连接 conn={} 重组预算丢弃 {reassembly_dropped} 个数据报（当前占用 {} B）",
            connection.id,
            data.reassembly_budget.used()
        );
    }
    if connection.draining.load(Ordering::Relaxed) {
        // 缩容/主动下线：服务端关闭后不再补建该槽位。
        return Ok(DataExit::Retired);
    }
    result
}

async fn data_loop_inner(
    config: Arc<Config>,
    connection: Arc<Connection>,
    data: Arc<DataConnection>,
    mut read: FramedRead,
    mut open: SessionRead,
    shutdown: Arc<Notify>,
) -> Result<DataExit> {
    let exit;
    loop {
        if connection.closed.load(Ordering::Relaxed) {
            exit = DataExit::Retired;
            break;
        }
        tokio::select! {
            _ = shutdown.notified() => {
                exit = DataExit::Retired;
                break;
            }
            _ = connection.notify.notified() => {
                exit = DataExit::Retired;
                break;
            }
            frame = read_frame(&mut read, &mut open) => {
                let Ok(frame) = frame else {
                    exit = DataExit::Closed;
                    break;
                };
                match frame.frame_type() {
                    FrameType::Open => {
                        let open_frame = Open::decode(frame.payload())?;
                        let data = data.clone();
                        let config = config.clone();
                        let stream_id = frame.stream_id();
                        let connection = data.connection.clone();
                        srcp_transport::spawn_connection(async move {
                            if let Err(error) = handle_open(
                                config,
                                data,
                                open_frame,
                                stream_id,
                            ).await {
                                eprintln!(
                                    "conn={} stream={stream_id} 打开流失败：{error:#}",
                                    connection.id
                                );
                                let _ = connection
                                    .send(
                                        FrameType::Close,
                                        stream_id,
                                        Close::rst(Status::Internal).encode().to_vec(),
                                    )
                                    .await;
                            }
                        });
                    }
                    FrameType::Data => {
                        let stream_id = frame.stream_id();
                        match data.consume_receive(
                            stream_id,
                            frame.payload().len() as u32,
                        ) {
                            // 迟到 Data（流已关闭/移除）：丢弃，不因此杀死整条连接。
                            Ok(false) => continue,
                            Ok(true) => {}
                            Err(error) => {
                                send_connection_goaway(
                                    &connection,
                                    GoAwayCode::ProtocolError,
                                    &error.to_string(),
                                );
                                return Err(error.into());
                            }
                        }
                        let lease =
                            data.acquire_admission(frame.payload().len() as u32).await;
                        if let Some(tx) = data.stream_tx(stream_id)
                            && tx
                                .send(StreamEvent::Data {
                                    bytes: frame.payload().to_vec(),
                                    lease,
                                })
                                .await
                                .is_err()
                        {
                            data.remove_stream(stream_id);
                        }
                    }
                    FrameType::Datagram => {
                        let stream_id = frame.stream_id();
                        match data.push_datagram(
                            stream_id,
                            frame.header().flags(),
                            frame.payload(),
                        ) {
                            Ok(Some(bytes)) => {
                                if let Some(tx) = data.stream_tx(stream_id) {
                                    let Some(lease) =
                                        data.try_admission(bytes.len() as u32)
                                    else {
                                        continue;
                                    };
                                    if let Err(error) = tx.try_send(StreamEvent::Datagram {
                                        bytes,
                                        lease,
                                    }) && matches!(
                                        error,
                                        mpsc::error::TrySendError::Closed(_)
                                    ) {
                                        data.remove_stream(stream_id);
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                send_connection_goaway(
                                    &connection,
                                    GoAwayCode::ProtocolError,
                                    &error.to_string(),
                                );
                                return Err(error.into());
                            }
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            if let Err(error) = data.grant_connection(delta) {
                                send_connection_goaway(
                                    &connection,
                                    GoAwayCode::ProtocolError,
                                    "连接窗口超过上限",
                                );
                                return Err(error.into());
                            }
                        } else if data.stream_proto(frame.stream_id()) == Some(Proto::Udp) {
                            let error = Error::FrameNotAllowed(FrameType::WindowUpdate);
                            send_connection_goaway(
                                &connection,
                                GoAwayCode::ProtocolError,
                                "UDP 流不接受 WindowUpdate",
                            );
                            return Err(error.into());
                        } else if let Some(tx) = data.stream_tx(frame.stream_id()) {
                            let _ = tx.try_send(StreamEvent::WindowUpdate(delta));
                        }
                    }
                    FrameType::Close => {
                        let close = Close::decode(frame.payload())?;
                        let tx = if close.is_rst() {
                            // RST 直接移除流状态：统一经 helper 扣减活跃流计数并
                            // 释放 UDP 重组预算（否则中继稍后 remove_stream 找不到
                            // 槽位，预算会永久泄漏、计数会偏高）。
                            data.take_stream_on_rst(frame.stream_id())
                        } else {
                            data.stream_tx(frame.stream_id())
                        };
                        if let Some(tx) = tx {
                            let _ = tx.try_send(StreamEvent::Close(close));
                        }
                    }
                    FrameType::Ping => {
                        let ping = Ping::decode(frame.payload())?;
                        if let Ok(pong) = ping.to_frame(FrameType::Pong) {
                            connection.try_send(FrameType::Pong, 0, pong.payload().to_vec());
                        }
                    }
                    FrameType::Pong => {}
                    FrameType::GoAway => {
                        let goaway = srcp_core::session::GoAway::decode(frame.payload())?;
                        exit = data_goaway_exit(goaway.code);
                        break;
                    }
                    other => {
                        let goaway = srcp_core::session::GoAway {
                            code: GoAwayCode::ProtocolError,
                            reason: format!("数据连接不允许 {other:?}"),
                        };
                        if let Ok(frame) = goaway.to_frame() {
                            connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
                        }
                        bail!("数据连接收到非法帧 {other:?}");
                    }
                }
            }
        }
    }

    Ok(exit)
}

async fn handle_open(
    config: Arc<Config>,
    data: Arc<DataConnection>,
    open: Open,
    stream_id: u32,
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
        return handle_open_udp(data, open, stream_id, tunnel).await;
    }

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

    let mut target = match timeout(OPEN_TIMEOUT, TcpStream::connect(tunnel.target)).await {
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

    if !proxy_header.is_empty()
        && let Err(error) = target.write_all(&proxy_header).await
    {
        eprintln!(
            "conn={} stream={stream_id} 写 PROXY 头失败：{error}",
            data.connection.id
        );
        send_open_error(&data, stream_id, Status::TargetUnreachable).await;
        return Ok(());
    }

    let (tx, rx) = mpsc::channel(64);
    if !data.insert_stream(stream_id, Proto::Tcp, tx) {
        let _ = data
            .connection
            .send(
                FrameType::Close,
                stream_id,
                Close::rst(Status::ProtocolError).encode().to_vec(),
            )
            .await;
        return Ok(());
    }

    let ack = OpenAck { status: Status::Ok };
    if !data
        .connection
        .send(FrameType::OpenAck, stream_id, ack.encode().to_vec())
        .await
    {
        data.remove_stream(stream_id);
        return Ok(());
    }

    stream_relay(data, stream_id, target, rx).await;
    Ok(())
}

async fn handle_open_udp(
    data: Arc<DataConnection>,
    open: Open,
    stream_id: u32,
    tunnel: &crate::config::Tunnel,
) -> Result<()> {
    let bind = if tunnel.target.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!(
                "conn={} stream={stream_id} 绑定 UDP socket 失败：{error}",
                data.connection.id
            );
            send_open_error(&data, stream_id, Status::TargetUnreachable).await;
            return Ok(());
        }
    };
    if let Err(error) = socket.connect(tunnel.target).await {
        eprintln!(
            "conn={} stream={stream_id} connect UDP 目标 {} 失败：{error}",
            data.connection.id, tunnel.target
        );
        send_open_error(&data, stream_id, Status::TargetUnreachable).await;
        return Ok(());
    }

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
            ProxyKind::Datagram,
            source,
            destination,
            &mut proxy_header,
        ) {
            eprintln!(
                "conn={} stream={stream_id} 构造 UDP PROXY 头失败：{error}（src={source}, dst={destination}）",
                data.connection.id
            );
            send_open_error(&data, stream_id, Status::ProtocolError).await;
            return Ok(());
        }
    }
    let max_business = tunnel
        .udp
        .max_datagram
        .min(srcp_core::udp::MAX_DATAGRAM.saturating_sub(proxy_header.len()));

    let (tx, rx) = mpsc::channel(64);
    if !data.insert_stream(stream_id, Proto::Udp, tx) {
        let _ = data
            .connection
            .send(
                FrameType::Close,
                stream_id,
                Close::rst(Status::ProtocolError).encode().to_vec(),
            )
            .await;
        return Ok(());
    }

    let ack = OpenAck { status: Status::Ok };
    if !data
        .connection
        .send(FrameType::OpenAck, stream_id, ack.encode().to_vec())
        .await
    {
        data.remove_stream(stream_id);
        return Ok(());
    }

    udp_relay(
        data,
        stream_id,
        socket,
        proxy_header,
        rx,
        tunnel.udp,
        max_business,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn udp_relay(
    data: Arc<DataConnection>,
    stream_id: u32,
    socket: UdpSocket,
    proxy_header: Vec<u8>,
    mut rx: mpsc::Receiver<StreamEvent>,
    udp: crate::config::UdpConfig,
    max_business: usize,
) {
    let mut buf = vec![0u8; srcp_core::udp::MAX_DATAGRAM];
    let mut last_activity = Instant::now();
    let mut close_status: Option<Status> = None;
    // 每流计数：`in` 是目标→隧道，`out` 是隧道→目标。
    let mut in_datagrams = 0u64;
    let mut in_bytes = 0u64;
    let mut out_datagrams = 0u64;
    let mut out_bytes = 0u64;
    let mut dropped_oversize = 0u64;

    loop {
        if data.connection.closed.load(Ordering::Relaxed) {
            break;
        }
        let deadline = last_activity + udp.idle_timeout;
        tokio::select! {
            _ = data.connection.notify.notified() => break,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                close_status = Some(Status::IdleTimeout);
                break;
            }
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Datagram { bytes, lease }) => {
                        last_activity = Instant::now();
                        if bytes.len() > max_business {
                            dropped_oversize += 1;
                            drop(lease);
                            continue;
                        }
                        let mut out = Vec::with_capacity(proxy_header.len() + bytes.len());
                        out.extend_from_slice(&proxy_header);
                        out.extend_from_slice(&bytes);
                        if out.len() > srcp_core::udp::MAX_DATAGRAM {
                            dropped_oversize += 1;
                            drop(lease);
                            continue;
                        }
                        drop(lease);
                        if let Err(error) = socket.send(&out).await {
                            eprintln!(
                                "conn={} stream={stream_id} 写 UDP 目标 {} 失败：{error}",
                                data.connection.id, socket.peer_addr().map_or_else(|_| "?".to_owned(), |addr| addr.to_string())
                            );
                            close_status = Some(Status::TargetUnreachable);
                            break;
                        }
                        out_datagrams += 1;
                        out_bytes += out.len() as u64;
                    }
                    Some(StreamEvent::Close(_)) => break,
                    Some(StreamEvent::Closed) | None => break,
                    Some(StreamEvent::Data { .. }) => {
                        close_status = Some(Status::ProtocolError);
                        break;
                    }
                    Some(StreamEvent::WindowUpdate(_)) => {}
                }
            }
            result = socket.recv(&mut buf) => {
                match result {
                    Ok(n) => {
                        last_activity = Instant::now();
                        if n > max_business {
                            dropped_oversize += 1;
                            continue;
                        }
                        if !send_datagram(&data.connection, stream_id, &buf[..n], data.connection.max_frame).await {
                            break;
                        }
                        in_datagrams += 1;
                        in_bytes += n as u64;
                    }
                    Err(error) => {
                        eprintln!(
                            "conn={} stream={stream_id} 读 UDP 目标失败：{error}",
                            data.connection.id
                        );
                        close_status = Some(Status::TargetUnreachable);
                        break;
                    }
                }
            }
        }
    }

    if let Some(status) = close_status
        && !data.connection.closed.load(Ordering::Relaxed)
    {
        let _ = data
            .connection
            .send(
                FrameType::Close,
                stream_id,
                Close::rst(status).encode().to_vec(),
            )
            .await;
    }
    if dropped_oversize > 0 {
        println!(
            "conn={} stream={stream_id} UDP 流关闭：收 {in_datagrams} 报/{in_bytes} B，发 {out_datagrams} 报/{out_bytes} B，超长丢弃 {dropped_oversize}",
            data.connection.id
        );
    }
    data.remove_stream(stream_id);
}

async fn send_datagram(
    connection: &Connection,
    stream_id: u32,
    payload: &[u8],
    max_frame: u32,
) -> bool {
    let Ok(parts) = fragments(payload, max_frame as usize) else {
        return false;
    };
    for part in parts {
        if !connection
            .send_with_flags(
                FrameType::Datagram,
                part.flags(),
                stream_id,
                part.payload.to_vec(),
            )
            .await
        {
            return false;
        }
    }
    true
}

/// 归一化 IPv4-mapped 地址；目的 IP 未指定时按源地址族补全。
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

fn send_connection_goaway(connection: &Connection, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
    }
}

async fn send_open_error(data: &DataConnection, stream_id: u32, status: Status) {
    let ack = OpenAck { status };
    let _ = data
        .connection
        .send(FrameType::OpenAck, stream_id, ack.encode().to_vec())
        .await;
    let _ = data
        .connection
        .send(
            FrameType::Close,
            stream_id,
            Close::rst(status).encode().to_vec(),
        )
        .await;
}

async fn stream_relay(
    data: Arc<DataConnection>,
    stream_id: u32,
    target: TcpStream,
    mut rx: mpsc::Receiver<StreamEvent>,
) {
    let (mut target_read, mut target_write) = target.into_split();
    let mut send_credits = data.stream_window;
    let mut local_done = false;
    let mut remote_done = false;
    let mut buf = vec![0u8; 16 * 1024];
    let mut reset = false;
    let mut close_status = Status::Canceled;
    let mut last_activity = Instant::now();

    loop {
        if local_done && remote_done {
            break;
        }
        if data.connection.closed.load(Ordering::Relaxed) {
            reset = true;
            break;
        }
        let limit = usize::try_from(
            send_credits
                .min(data.connection_available())
                .min(data.connection.max_frame),
        )
        .unwrap_or(0)
        .min(buf.len());
        tokio::select! {
            _ = data.connection.notify.notified() => {
                reset = true;
                break;
            }
            _ = data.window_notify.notified(), if data.connection_available() == 0 => {}
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(
                last_activity + STREAM_IDLE,
            )) => {
                close_status = Status::IdleTimeout;
                reset = true;
                break;
            }
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Data { bytes, lease }) => {
                        last_activity = Instant::now();
                        if let Err(error) = target_write.write_all(&bytes).await {
                            eprintln!(
                                "conn={} stream={stream_id} 写目标失败：{error}",
                                data.connection.id
                            );
                            reset = true;
                            break;
                        }
                        let amount = bytes.len() as u32;
                        drop(lease);
                        let (stream_grant, connection_grant) =
                            data.restore_receive(stream_id, amount);
                        if stream_grant > 0 {
                            let _ = data
                                .connection
                                .send(
                                    FrameType::WindowUpdate,
                                    stream_id,
                                    srcp_core::flow::encode_window_update(stream_grant).to_vec(),
                                )
                                .await;
                        }
                        if connection_grant > 0 {
                            let _ = data
                                .connection
                                .send(
                                    FrameType::WindowUpdate,
                                    0,
                                    srcp_core::flow::encode_window_update(connection_grant)
                                        .to_vec(),
                                )
                                .await;
                        }
                    }
                    Some(StreamEvent::WindowUpdate(delta)) => {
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
                    Some(StreamEvent::Close(close)) => {
                        if close.is_rst() {
                            break;
                        }
                        remote_done = true;
                        let _ = target_write.shutdown().await;
                    }
                    Some(StreamEvent::Datagram { .. }) => {
                        close_status = Status::ProtocolError;
                        reset = true;
                        break;
                    }
                    Some(StreamEvent::Closed) | None => {
                        reset = true;
                        break;
                    }
                }
            }
            result = target_read.read(&mut buf[..limit]), if !local_done && limit > 0 => {
                match result {
                    Ok(0) => {
                        last_activity = Instant::now();
                        local_done = true;
                        if !data
                            .connection
                            .send(FrameType::Close, stream_id, Close::fin().encode().to_vec())
                            .await
                        {
                            break;
                        }
                    }
                    Ok(n) => {
                        last_activity = Instant::now();
                        if !data.try_take_connection(n as u32) {
                            reset = true;
                            break;
                        }
                        send_credits = send_credits.saturating_sub(n as u32);
                        if !data
                            .connection
                            .send(FrameType::Data, stream_id, buf[..n].to_vec())
                            .await
                        {
                            reset = true;
                            break;
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "conn={} stream={stream_id} 读目标失败：{error}",
                            data.connection.id
                        );
                        reset = true;
                        break;
                    }
                }
            }
        }
    }

    if reset && !local_done {
        let _ = data
            .connection
            .send(
                FrameType::Close,
                stream_id,
                Close::rst(close_status).encode().to_vec(),
            )
            .await;
    }
    data.remove_stream(stream_id);
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn reconnect_backoff_grows_with_jitter_and_resets() {
        let mut backoff = ReconnectBackoff::new();
        let first = backoff.next_delay();
        assert!(first >= Duration::from_millis(800) && first <= Duration::from_millis(1200));
        let second = backoff.next_delay();
        assert!(second >= Duration::from_millis(1600) && second <= Duration::from_millis(2400));
        for _ in 0..16 {
            backoff.next_delay();
        }
        let capped = backoff.next_delay();
        assert!(capped <= Duration::from_millis(72_000));
        backoff.reset();
        let reset = backoff.next_delay();
        assert!(reset >= Duration::from_millis(800) && reset <= Duration::from_millis(1200));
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

    fn connection(id: u64) -> Arc<DataConnection> {
        let (tx, _rx) = mpsc::channel(1);
        let conn = Arc::new(Connection {
            id,
            tx,
            closed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            max_frame: 16 * 1024,
            draining: AtomicBool::new(false),
            active_streams: Arc::new(AtomicU32::new(0)),
            pending_bytes: Arc::new(AtomicU64::new(0)),
        });
        Arc::new(DataConnection {
            connection: conn,
            streams: Mutex::new(HashMap::new()),
            stream_window: MAX_STREAM_WINDOW,
            connection_send: Mutex::new(MAX_CONNECTION_WINDOW),
            connection_max: MAX_CONNECTION_WINDOW,
            window_notify: Notify::new(),
            stats: Arc::new(PoolStats::default()),
            active_streams: Arc::new(AtomicU32::new(0)),
            recv_connection: Mutex::new(MAX_CONNECTION_WINDOW),
            connection_recv_initial: MAX_CONNECTION_WINDOW,
            stream_recv_initial: MAX_STREAM_WINDOW,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
            reassembly_budget: Arc::new(ReassemblyBudget::new(MAX_REASSEMBLY_BYTES)),
            reassembly_dropped: AtomicU64::new(0),
        })
    }

    /// P2（迟到 Data 容忍）客户端镜像：未知流与已移除流的 Data/Datagram
    /// 丢弃而非协议错误，且不污染重组预算或活动流计数。
    #[test]
    fn late_frames_for_unknown_streams_are_tolerated() {
        let connection = connection(1);
        // 从未存在过的流：Data 容忍（Ok(false)），Datagram 容忍（Ok(None)）。
        assert!(!connection.consume_receive(999, 1).expect("未知流应容忍"));
        assert_eq!(
            connection
                .push_datagram(999, srcp_core::udp::datagram_flags(true, true), b"x")
                .expect("未知流应容忍"),
            None
        );
        assert_eq!(connection.reassembly_budget.used(), 0);

        // 真实迟到场景：流被移除后，对端仍可能发来该流的帧。
        let (tx, _rx) = mpsc::channel(1);
        let tcp_stream = 7;
        assert!(connection.insert_stream(tcp_stream, Proto::Tcp, tx));
        connection.remove_stream(tcp_stream);
        assert!(
            !connection
                .consume_receive(tcp_stream, 1)
                .expect("已移除流的迟到 Data 应容忍")
        );

        let (tx, _rx) = mpsc::channel(1);
        let udp_stream = 8;
        assert!(connection.insert_stream(udp_stream, Proto::Udp, tx));
        connection.remove_stream(udp_stream);
        assert_eq!(
            connection
                .push_datagram(udp_stream, srcp_core::udp::datagram_flags(true, true), b"x")
                .expect("已移除流的迟到 Datagram 应容忍"),
            None
        );
        // 迟到帧不污染重组预算，也不计活动流。
        assert_eq!(connection.reassembly_budget.used(), 0);
        assert_eq!(connection.active_streams.load(Ordering::Relaxed), 0);
    }

    /// 回归：对端 RST 直接移除 UDP 流时，必须同时释放未重组完的分片预算
    /// 并扣减活跃流计数（中继稍后的 remove_stream 找不到槽位，不能替它补）。
    #[test]
    fn rst_removes_udp_stream_releases_reassembly_budget_and_counts() {
        let connection = connection(1);
        let (tx, _rx) = mpsc::channel(4);
        let stream_id = 7;
        assert!(connection.insert_stream(stream_id, Proto::Udp, tx));
        assert_eq!(connection.active_streams.load(Ordering::Relaxed), 1);
        assert_eq!(connection.stats.active_streams.load(Ordering::Relaxed), 1);
        // 只收到 FIRST 分片，尚未收齐；预算与残片都应被占用。
        let partial = connection
            .push_datagram(
                stream_id,
                srcp_core::udp::datagram_flags(true, false),
                b"partial-datagram",
            )
            .expect("首片应进入重组");
        assert!(partial.is_none());
        assert!(connection.reassembly_budget.used() > 0);

        assert!(connection.take_stream_on_rst(stream_id).is_some());
        assert_eq!(
            connection.reassembly_budget.used(),
            0,
            "RST 必须归还重组预算"
        );
        assert_eq!(connection.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(connection.stats.active_streams.load(Ordering::Relaxed), 0);
        // 幂等：槽位已移除后再次调用不得重复扣减或下溢。
        assert!(connection.take_stream_on_rst(stream_id).is_none());
        assert_eq!(connection.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(connection.stats.active_streams.load(Ordering::Relaxed), 0);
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
