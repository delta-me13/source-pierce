//! P0 客户端运行时：控制连接注册、单数据连接与 TCP 目标转发。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::AeadAlgorithm;
use srcp_core::flow::{Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW, decode_window_update};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    ClientConfig, ClientEstablished, ClientHandshake, MAX_HANDSHAKE_PAYLOAD,
};
use srcp_core::session::{
    Attach, Open, OpenAck, Ping, Register, RegisterAck, RegisterEntry, SessionCipher, SessionOpen,
    SessionSeal,
};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_transport::{FramedRead, FramedStream, FramedWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::time::{interval, timeout};

use srcp_proxy::Protocol as ProxyKind;

use crate::config::{Config, DataConnections};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_PING: Duration = Duration::from_secs(30);
const CONTROL_IDLE: Duration = Duration::from_secs(90);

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
    let shutdown = Arc::new(Notify::new());

    let (established, cipher, control_read, control_write) = connect_handshake(&config).await?;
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
    let control = Arc::new(Connection {
        tx: control_tx,
        closed: Arc::new(AtomicBool::new(false)),
        notify: Arc::new(Notify::new()),
        max_frame,
        draining: AtomicBool::new(false),
        active_streams: Arc::new(AtomicU32::new(0)),
    });
    let _control_writer = srcp_transport::spawn_connection(writer_task(
        control_write,
        seal,
        control_rx,
        control.clone(),
    ));

    serve_inner(config, shutdown, control_read, control_open, control).await
}

async fn connect_handshake(
    config: &Config,
) -> Result<(ClientEstablished, SessionCipher, FramedRead, FramedWrite)> {
    let stream = timeout(Duration::from_secs(10), TcpStream::connect(config.server))
        .await
        .map_err(|_| anyhow::anyhow!("连接服务端 {} 超时", config.server))?
        .with_context(|| format!("连接服务端 {} 失败", config.server))?;
    let mut framed = FramedStream::new(stream);
    let (established, cipher) = client_handshake(&mut framed, config).await?;
    let (read, write) = framed.into_split();
    Ok((established, cipher, read, write))
}

async fn client_handshake(
    framed: &mut FramedStream,
    config: &Config,
) -> Result<(ClientEstablished, SessionCipher)> {
    let mut caps = Caps::NONE;
    if config.zstd {
        caps = Caps::from_bits(caps::ZSTD);
    }
    let mut handshake = ClientHandshake::new(ClientConfig {
        public_key: config.public_key,
        token: config.token.clone(),
        transport: Transport::Tcp,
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
    let keys = established
        .session_keys
        .take()
        .ok_or_else(|| anyhow::anyhow!("TCP 握手未产生会话密钥"))?;
    let cipher = SessionCipher::new(
        keys,
        true,
        established.suite,
        established.max_frame,
        established.caps.has_zstd(),
    )?;
    Ok((established, cipher))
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

async fn read_frame(read: &mut FramedRead, open: &mut SessionOpen) -> CoreResult<Frame> {
    let max = open
        .max_frame()
        .saturating_add(srcp_core::crypto::AEAD_OVERHEAD as u32);
    let frame = read
        .read_frame(max)
        .await
        .map_err(|_| Error::Malformed("读帧失败"))?;
    open.open_frame(&frame)
}

struct Outbound {
    frame_type: FrameType,
    stream_id: u32,
    payload: Vec<u8>,
}

enum WriterMessage {
    Frame(Outbound),
    Shutdown,
}

struct Connection {
    tx: mpsc::Sender<WriterMessage>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    max_frame: u32,
    draining: AtomicBool,
    active_streams: Arc<AtomicU32>,
}

impl Connection {
    async fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx
            .send(WriterMessage::Frame(Outbound {
                frame_type,
                stream_id,
                payload,
            }))
            .await
            .is_ok()
    }

    fn try_send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) {
        let _ = self.tx.try_send(WriterMessage::Frame(Outbound {
            frame_type,
            stream_id,
            payload,
        }));
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.tx.try_send(WriterMessage::Shutdown);
        self.notify.notify_waiters();
    }
}

async fn write_message(
    write: &mut FramedWrite,
    seal: &mut SessionSeal,
    message: WriterMessage,
) -> bool {
    match message {
        WriterMessage::Frame(frame) => {
            match seal.seal(frame.frame_type, 0, frame.stream_id, &frame.payload) {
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
    mut seal: SessionSeal,
    mut rx: mpsc::Receiver<WriterMessage>,
    connection: Arc<Connection>,
) {
    loop {
        // 先排空已入队的帧（例如 GoAway），再真正关闭。
        if connection.closed.load(Ordering::Relaxed) {
            while let Ok(message) = rx.try_recv() {
                if !write_message(&mut write, &mut seal, message).await {
                    break;
                }
            }
            break;
        }
        tokio::select! {
            _ = connection.notify.notified() => {}
            message = rx.recv() => {
                match message {
                    Some(message) => {
                        if !write_message(&mut write, &mut seal, message).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    connection.closed.store(true, Ordering::Relaxed);
    connection.notify.notify_waiters();
    let _ = write.shutdown().await;
}

async fn serve_inner(
    config: Arc<Config>,
    shutdown: Arc<Notify>,
    mut control_read: FramedRead,
    mut control_open: SessionOpen,
    control: Arc<Connection>,
) -> Result<()> {
    let entries: Vec<RegisterEntry> = config
        .tunnels
        .iter()
        .map(|tunnel| RegisterEntry {
            user: tunnel.user.clone(),
            name: tunnel.name.clone(),
            proto: Proto::Tcp,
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

    let pool_state = Arc::new(PoolState::default());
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
            false,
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
                let _queue_hint = config.pool.scale_up_queue_bytes;
                if peak >= config.pool.scale_up_streams && desired < max_desired {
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
                        false,
                    );
                    println!("连接池扩容到 {desired} 条（活跃流 {active}）");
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
                        desired -= 1;
                        low_since = None;
                        println!("连接池缩容到 {desired} 条（活跃流 {active}）");
                    }
                } else {
                    low_since = None;
                }
            }
            joined = pool.join_next() => {
                if joined.is_none() {
                    break Err(anyhow::anyhow!("数据连接池已空"));
                }
                if let Some(Err(error)) = joined {
                    eprintln!("数据连接任务异常：{error}");
                }
                while pool.len() < usize::from(desired) {
                    spawn_data_task(
                        &mut pool,
                        config.clone(),
                        session_id,
                        attach_token,
                        shutdown.clone(),
                        stats.clone(),
                        pool_state.clone(),
                        true,
                    );
                }
            }
        }
    };

    shutdown.notify_waiters();
    control_task.abort();
    pool.abort_all();
    outcome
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
    delay: bool,
) {
    pool.spawn(async move {
        if delay {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if let Err(error) = run_data_connection(
            config,
            session_id,
            attach_token,
            shutdown,
            stats,
            pool_state,
        )
        .await
        {
            eprintln!("数据连接结束：{error:#}");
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
) -> Result<()> {
    let (established, data_cipher, data_read, data_write) = connect_handshake(&config).await?;
    let (data_seal, data_open) = data_cipher.split();
    let data_max = data_open.max_frame();
    let (data_tx, data_rx) = mpsc::channel(256);
    let data_closed = Arc::new(AtomicBool::new(false));
    let data_notify = Arc::new(Notify::new());
    let active_streams = Arc::new(AtomicU32::new(0));
    let data_connection = Arc::new(Connection {
        tx: data_tx,
        closed: data_closed.clone(),
        notify: data_notify.clone(),
        max_frame: data_max,
        draining: AtomicBool::new(false),
        active_streams: active_streams.clone(),
    });
    let _data_writer = srcp_transport::spawn_connection(writer_task(
        data_write,
        data_seal,
        data_rx,
        data_connection.clone(),
    ));

    let attach = Attach {
        session_id,
        attach_token,
    };
    if !data_connection
        .send(FrameType::Attach, 0, attach.encode().to_vec())
        .await
    {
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
    )
    .await;
    pool_state.unregister(&data_connection);
    result
}

async fn register_all(
    read: &mut FramedRead,
    open: &mut SessionOpen,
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
    mut open: SessionOpen,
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
                    FrameType::GoAway => break,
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
    Data(Vec<u8>),
    WindowUpdate(u32),
    Close(Close),
    Closed,
}

#[derive(Default)]
struct PoolStats {
    active_streams: AtomicU32,
}

#[derive(Default)]
struct PoolState {
    stats: Arc<PoolStats>,
    connections: Mutex<Vec<Arc<Connection>>>,
}

impl PoolState {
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

    fn max_active_streams(&self) -> u32 {
        self.connections
            .lock()
            .expect("connections 锁")
            .iter()
            .map(|connection| connection.active_streams.load(Ordering::Relaxed))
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
    streams: Mutex<HashMap<u32, mpsc::Sender<StreamEvent>>>,
    stream_window: u32,
    connection_send: Mutex<u32>,
    connection_max: u32,
    window_notify: Notify,
    stats: Arc<PoolStats>,
    active_streams: Arc<AtomicU32>,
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

    fn grant_connection(&self, delta: u32) {
        let mut window = self.connection_send.lock().expect("connection_send 锁");
        *window = window.saturating_add(delta).min(self.connection_max);
        drop(window);
        self.window_notify.notify_waiters();
    }

    fn insert_stream(&self, stream_id: u32, tx: mpsc::Sender<StreamEvent>) -> bool {
        let mut streams = self.streams.lock().expect("streams 锁");
        if streams.contains_key(&stream_id) {
            return false;
        }
        streams.insert(stream_id, tx);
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
    }

    fn close_streams(&self) {
        let mut streams = self.streams.lock().expect("streams 锁");
        let count = streams.len() as u32;
        for (_, tx) in streams.drain() {
            let _ = tx.try_send(StreamEvent::Closed);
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

#[allow(clippy::too_many_arguments)]
async fn data_loop(
    config: Arc<Config>,
    connection: Arc<Connection>,
    read: FramedRead,
    open: SessionOpen,
    shutdown: Arc<Notify>,
    stream_window: u32,
    connection_window: u32,
    stats: Arc<PoolStats>,
    active_streams: Arc<AtomicU32>,
) -> Result<()> {
    let data = Arc::new(DataConnection {
        connection: connection.clone(),
        streams: Mutex::new(HashMap::new()),
        stream_window,
        connection_send: Mutex::new(connection_window),
        connection_max: MAX_CONNECTION_WINDOW,
        window_notify: Notify::new(),
        stats,
        active_streams,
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
    result
}

async fn data_loop_inner(
    config: Arc<Config>,
    connection: Arc<Connection>,
    data: Arc<DataConnection>,
    mut read: FramedRead,
    mut open: SessionOpen,
    shutdown: Arc<Notify>,
) -> Result<()> {
    loop {
        if connection.closed.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = connection.notify.notified() => break,
            frame = read_frame(&mut read, &mut open) => {
                let Ok(frame) = frame else {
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
                                eprintln!("打开流 {stream_id} 失败：{error:#}");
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
                        let tx = data.streams.lock().expect("streams 锁").get(&frame.stream_id()).cloned();
                        if let Some(tx) = tx
                            && tx
                                .send(StreamEvent::Data(frame.payload().to_vec()))
                                .await
                                .is_err()
                        {
                            data.remove_stream(frame.stream_id());
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            data.grant_connection(delta);
                        } else if let Some(tx) = data
                            .streams
                            .lock()
                            .expect("streams 锁")
                            .get(&frame.stream_id())
                            .cloned()
                        {
                            let _ = tx.try_send(StreamEvent::WindowUpdate(delta));
                        }
                    }
                    FrameType::Close => {
                        let close = Close::decode(frame.payload())?;
                        let tx = data
                            .streams
                            .lock()
                            .expect("streams 锁")
                            .get(&frame.stream_id())
                            .cloned();
                        if close.is_rst() {
                            data.remove_stream(frame.stream_id());
                        }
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
                    FrameType::GoAway => break,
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

    Ok(())
}

async fn handle_open(
    config: Arc<Config>,
    data: Arc<DataConnection>,
    open: Open,
    stream_id: u32,
) -> Result<()> {
    if open.proto != Proto::Tcp {
        send_open_error(&data, stream_id, Status::BadProto).await;
        return Ok(());
    }
    let Some(tunnel) = config.tunnel(&open.user, &open.tunnel) else {
        send_open_error(&data, stream_id, Status::UnknownTunnel).await;
        return Ok(());
    };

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
                "流 {stream_id} 构造 PROXY 头失败：{error}（src={source}, dst={destination}）"
            );
            send_open_error(&data, stream_id, Status::ProtocolError).await;
            return Ok(());
        }
    }

    let mut target = match timeout(OPEN_TIMEOUT, TcpStream::connect(tunnel.target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            eprintln!("连接目标 {} 失败：{error}", tunnel.target);
            send_open_error(&data, stream_id, Status::TargetUnreachable).await;
            return Ok(());
        }
        Err(_) => {
            send_open_error(&data, stream_id, Status::TargetTimeout).await;
            return Ok(());
        }
    };

    if !proxy_header.is_empty()
        && let Err(error) = target.write_all(&proxy_header).await
    {
        eprintln!("流 {stream_id} 写 PROXY 头失败：{error}");
        send_open_error(&data, stream_id, Status::TargetUnreachable).await;
        return Ok(());
    }

    let (tx, rx) = mpsc::channel(64);
    if !data.insert_stream(stream_id, tx) {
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
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Data(bytes)) => {
                        if let Err(error) = target_write.write_all(&bytes).await {
                            eprintln!("写目标失败：{error}");
                            reset = true;
                            break;
                        }
                        let delta = bytes.len() as u32;
                        let _ = data
                            .connection
                            .send(
                                FrameType::WindowUpdate,
                                stream_id,
                                srcp_core::flow::encode_window_update(delta).to_vec(),
                            )
                            .await;
                        let _ = data
                            .connection
                            .send(
                                FrameType::WindowUpdate,
                                0,
                                srcp_core::flow::encode_window_update(delta).to_vec(),
                            )
                            .await;
                    }
                    Some(StreamEvent::WindowUpdate(delta)) => {
                        send_credits = send_credits.saturating_add(delta).min(MAX_STREAM_WINDOW);
                    }
                    Some(StreamEvent::Close(close)) => {
                        if close.is_rst() {
                            break;
                        }
                        remote_done = true;
                        let _ = target_write.shutdown().await;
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
                        eprintln!("读目标失败：{error}");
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
                Close::rst(Status::Canceled).encode().to_vec(),
            )
            .await;
    }
    data.remove_stream(stream_id);
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
