//! P0 服务端运行时：控制连接、单数据连接、公网 TCP 入口与转发。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::{AeadAlgorithm, constant_time_eq};
use srcp_core::flow::{Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW, decode_window_update};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    HandshakeError, MAX_HANDSHAKE_PAYLOAD, ServerConfig, ServerHandshake, decode_hello,
};
use srcp_core::session::{
    Attach, MAX_TUNNELS, Open, Ping, Register, RegisterAck, RegisterAckEntry, SessionCipher,
    SessionOpen, SessionSeal,
};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_transport::{FramedRead, FramedStream, FramedWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::time::{interval, timeout};

use crate::config::{Config, Identity, Token, Tunnel};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_PING: Duration = Duration::from_secs(30);
const CONTROL_IDLE: Duration = Duration::from_secs(90);
const REPLAY_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
const MAX_FRAME: u32 = 64 * 1024;

/// 启动服务端运行时。
pub fn run(config: Config) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 Tokio 运行时失败")?;
    runtime.block_on(serve(config))
}

async fn serve(config: Config) -> Result<()> {
    let app = Arc::new(App::new(config));

    // ADR-0014：公网隧道端口在启动时预绑定，失败即启动失败。
    let mut tunnel_listeners = Vec::new();
    for tunnel in &app.config.tunnels {
        let address = SocketAddr::new(tunnel.bind, tunnel.remote_port);
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("预绑定隧道端口 {address} 失败"))?;
        println!(
            "隧道 {}/{} tcp:{} (client_id={})",
            tunnel.user, tunnel.name, tunnel.remote_port, tunnel.client_id
        );
        tunnel_listeners.push((Arc::new(tunnel.clone()), listener));
    }

    // 同一 TCP 地址的多个 identity 合并到一个监听器。
    let mut groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    for identity in &app.config.identities {
        if let Some(address) = identity.listen_tcp {
            groups.entry(address).or_default().push(identity.clone());
        }
    }
    if groups.is_empty() {
        anyhow::bail!("没有可监听的 TCP 控制地址");
    }

    let mut control_listeners = Vec::new();
    for (address, identities) in groups {
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("绑定控制端口 {address} 失败"))?;
        println!(
            "控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        control_listeners.push((address, listener, identities));
    }

    for (tunnel, listener) in tunnel_listeners {
        let app = app.clone();
        tokio::spawn(async move {
            run_tunnel_listener(app, tunnel, listener).await;
        });
    }

    for (address, listener, identities) in control_listeners {
        let app = app.clone();
        let allowed: Arc<HashSet<[u8; 16]>> = Arc::new(
            identities
                .iter()
                .map(|identity| identity.public.key_id())
                .collect(),
        );
        tokio::spawn(async move {
            run_control_listener(app, address, listener, allowed).await;
        });
    }

    tokio::signal::ctrl_c().await.context("等待 Ctrl+C 失败")?;
    println!("收到 Ctrl+C，停止服务端");
    Ok(())
}

type ReplayCache = HashMap<([u8; 16], [u8; 32]), Instant>;

struct App {
    config: Config,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    replay: Mutex<ReplayCache>,
    next_session: AtomicU64,
    next_data_connection: AtomicU64,
    rng: SystemRandom,
}

impl App {
    fn new(config: Config) -> Self {
        let rng = SystemRandom::new();
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            next_data_connection: AtomicU64::new(1),
            rng,
        }
    }

    fn identity_for(&self, key_id: &[u8; 16]) -> Option<Arc<Identity>> {
        self.config.identity_by_key_id(key_id).cloned()
    }

    fn token_for(&self, token_id: &[u8; 16]) -> Option<Arc<Token>> {
        self.config.token_by_id(token_id).cloned()
    }

    fn check_replay(&self, token_id: [u8; 16], nonce: [u8; 32]) -> bool {
        let mut cache = self.replay.lock().expect("replay 锁");
        cache.retain(|_, at| at.elapsed() < REPLAY_TTL);
        if cache.contains_key(&(token_id, nonce)) {
            return true;
        }
        cache.insert((token_id, nonce), Instant::now());
        false
    }

    fn create_session(&self, client_id: &str) -> Arc<Session> {
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let mut attach_token = [0u8; 16];
        // SystemRandom 失败等同于致命错误；用 UUID 风格的回退避免静默零 token。
        if self.rng.fill(&mut attach_token).is_err() {
            attach_token.copy_from_slice(&id.to_be_bytes());
            attach_token[8..].copy_from_slice(&id.to_le_bytes());
        }
        let session = Arc::new(Session {
            id: id.max(1),
            client_id: client_id.to_owned(),
            attach_token,
            closed: AtomicBool::new(false),
            data: Mutex::new(DataPool::default()),
            max_data_connections: self.config.max_data_connections_per_client,
        });
        self.sessions
            .lock()
            .expect("sessions 锁")
            .insert(session.id, session.clone());
        session
    }

    fn next_data_connection_id(&self) -> u64 {
        self.next_data_connection
            .fetch_add(1, Ordering::Relaxed)
            .max(1)
    }

    fn remove_session(&self, id: u64) {
        self.sessions.lock().expect("sessions 锁").remove(&id);
    }

    fn session(&self, id: u64) -> Option<Arc<Session>> {
        self.sessions.lock().expect("sessions 锁").get(&id).cloned()
    }

    fn session_for_client(&self, client_id: &str) -> Option<Arc<Session>> {
        let sessions = self.sessions.lock().expect("sessions 锁");
        sessions
            .values()
            .filter(|session| {
                session.client_id == client_id
                    && !session.closed.load(Ordering::Relaxed)
                    && session.has_data()
            })
            .max_by_key(|session| session.id)
            .cloned()
    }
}

#[derive(Default)]
struct DataPool {
    connections: Vec<Arc<DataConnection>>,
    next: usize,
}

enum AttachOutcome {
    Ok,
    Closed,
    Full,
}

struct Session {
    id: u64,
    client_id: String,
    attach_token: [u8; 16],
    closed: AtomicBool,
    data: Mutex<DataPool>,
    max_data_connections: u16,
}

impl Session {
    fn has_data(&self) -> bool {
        !self.data.lock().expect("data 锁").connections.is_empty()
    }

    fn add_data(&self, connection: Arc<DataConnection>) -> AttachOutcome {
        if self.closed.load(Ordering::Relaxed) {
            return AttachOutcome::Closed;
        }
        let mut pool = self.data.lock().expect("data 锁");
        if pool.connections.len() >= usize::from(self.max_data_connections) {
            return AttachOutcome::Full;
        }
        pool.connections.push(connection);
        AttachOutcome::Ok
    }

    fn remove_data(&self, connection_id: u64) {
        let mut pool = self.data.lock().expect("data 锁");
        pool.connections
            .retain(|connection| connection.id != connection_id);
        if pool.next >= pool.connections.len() {
            pool.next = 0;
        }
    }

    /// 选择活跃流最少的数据连接；并列时从上次位置轮询。
    fn choose_data(&self) -> Option<Arc<DataConnection>> {
        let mut pool = self.data.lock().expect("data 锁");
        let candidates: Vec<_> = pool
            .connections
            .iter()
            .filter(|connection| {
                !connection.draining.load(Ordering::Relaxed)
                    && !connection.closed.load(Ordering::Relaxed)
            })
            .cloned()
            .collect();
        let min = candidates
            .iter()
            .map(|connection| connection.active_streams())
            .min()?;
        let len = candidates.len();
        for offset in 0..len {
            let index = (pool.next + offset) % len;
            let connection = candidates[index].clone();
            if connection.active_streams() == min {
                pool.next = (index + 1) % len;
                return Some(connection);
            }
        }
        None
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let connections = self.data.lock().expect("data 锁").connections.clone();
        for connection in connections {
            connection.shutdown();
        }
    }
}

#[derive(Debug)]
enum Outbound {
    Frame {
        frame_type: FrameType,
        stream_id: u32,
        payload: Vec<u8>,
    },
    Shutdown,
}

struct DataConnection {
    id: u64,
    tx: mpsc::Sender<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    next_stream: AtomicU32,
    streams: Mutex<HashMap<u32, mpsc::Sender<StreamEvent>>>,
    max_frame: u32,
    stream_window: u32,
    connection_send: Mutex<u32>,
    connection_max: u32,
    window_notify: Notify,
    stream_notify: Notify,
    draining: AtomicBool,
}

impl DataConnection {
    fn active_streams(&self) -> usize {
        self.streams.lock().expect("streams 锁").len()
    }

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

    fn allocate(&self, tx: mpsc::Sender<StreamEvent>) -> Option<u32> {
        let mut current = self.next_stream.load(Ordering::Relaxed);
        loop {
            if current >= MAX_STREAM_ID {
                return None;
            }
            let next = current + 1;
            match self.next_stream.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.streams.lock().expect("streams 锁").insert(next, tx);
                    return Some(next);
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn remove_stream(&self, stream_id: u32) {
        self.streams.lock().expect("streams 锁").remove(&stream_id);
        self.stream_notify.notify_waiters();
    }

    async fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx
            .send(Outbound::Frame {
                frame_type,
                stream_id,
                payload,
            })
            .await
            .is_ok()
    }

    fn try_send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) {
        let _ = self.tx.try_send(Outbound::Frame {
            frame_type,
            stream_id,
            payload,
        });
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.tx.try_send(Outbound::Shutdown);
        self.notify.notify_waiters();
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    fn close_streams(&self) {
        let mut streams = self.streams.lock().expect("streams 锁");
        for (_, tx) in streams.drain() {
            let _ = tx.try_send(StreamEvent::Closed);
        }
    }
}

#[derive(Debug)]
enum StreamEvent {
    OpenAck(Status),
    Data(Vec<u8>),
    WindowUpdate(u32),
    Close(Close),
    Closed,
}

async fn run_control_listener(
    app: Arc<App>,
    address: SocketAddr,
    listener: tokio::net::TcpListener,
    allowed: Arc<HashSet<[u8; 16]>>,
) {
    loop {
        match srcp_transport::accept(&listener).await {
            Ok((stream, peer)) => {
                let app = app.clone();
                let allowed = allowed.clone();
                srcp_transport::spawn_connection(async move {
                    if let Err(error) = handle_connection(app, stream, peer, address, allowed).await
                    {
                        eprintln!("连接 {peer} -> {address} 结束：{error:#}");
                    }
                });
            }
            Err(error) => {
                eprintln!("控制监听 {address} accept 失败：{error}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

struct ServerLink {
    token: Arc<Token>,
    identity: Arc<Identity>,
    cipher: SessionCipher,
    stream_window: u32,
    connection_window: u32,
}

async fn handle_connection(
    app: Arc<App>,
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    allowed: Arc<HashSet<[u8; 16]>>,
) -> Result<()> {
    let mut framed = FramedStream::new(stream);
    let link = match server_handshake(&app, &mut framed, &allowed).await {
        Ok(value) => value,
        Err(error) => {
            send_handshake_error(&mut framed, &error).await;
            return Err(anyhow::anyhow!("握手失败：{error}"));
        }
    };

    let (mut read, write) = framed.into_split();
    let (seal, mut open) = link.cipher.split();
    let max_frame = open.max_frame();
    let (tx, rx) = mpsc::channel(256);
    let closed = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let _writer = srcp_transport::spawn_connection(writer_task(
        write,
        seal,
        rx,
        closed.clone(),
        notify.clone(),
    ));

    let first = match timeout(Duration::from_secs(10), read_frame(&mut read, &mut open)).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(error)) => {
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("读取首帧失败：{error}"));
        }
        Err(_) => {
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("等待首帧超时"));
        }
    };

    match first.frame_type() {
        FrameType::Register => {
            handle_control(
                app,
                read,
                open,
                tx,
                closed,
                notify,
                link.token,
                link.identity,
                first,
                peer,
                local,
                max_frame,
            )
            .await
        }
        FrameType::Attach => {
            handle_data(
                app,
                read,
                open,
                tx,
                closed,
                notify,
                link.token,
                first,
                peer,
                max_frame,
                link.stream_window,
                link.connection_window,
            )
            .await
        }
        other => {
            let goaway = srcp_core::session::GoAway {
                code: GoAwayCode::ProtocolError,
                reason: format!("首帧必须是 Register 或 Attach，收到 {other:?}"),
            };
            if let Ok(frame) = goaway.to_frame() {
                let _ = tx
                    .send(Outbound::Frame {
                        frame_type: frame.frame_type(),
                        stream_id: 0,
                        payload: frame.payload().to_vec(),
                    })
                    .await;
            }
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            Err(anyhow::anyhow!("非法首帧"))
        }
    }
}

async fn server_handshake(
    app: &Arc<App>,
    framed: &mut FramedStream,
    allowed: &HashSet<[u8; 16]>,
) -> CoreResult<ServerLink> {
    let hello_frame = read_handshake(framed).await?;
    // 版本是 Hello 的前 2 字节；在解析完整 v1 布局之前先判断，
    // 才能对未来版本回版本无关的 HandshakeError{bad_version}。
    if hello_frame.payload().len() < 2 {
        return Err(Error::Malformed("Hello 缺少版本字段"));
    }
    let version = u16::from_be_bytes([hello_frame.payload()[0], hello_frame.payload()[1]]);
    if version != srcp_core::handshake::PROTOCOL_VERSION {
        return Err(Error::UnsupportedVersion {
            got: version,
            supported: srcp_core::handshake::PROTOCOL_VERSION,
        });
    }
    let hello = decode_hello(&hello_frame)?;

    if !allowed.contains(&hello.key_id) {
        return Err(Error::UnknownIdentity);
    }
    let identity = app
        .identity_for(&hello.key_id)
        .ok_or(Error::UnknownIdentity)?;
    let token = app.token_for(&hello.token_id).ok_or(Error::UnknownToken)?;
    if !token.enabled {
        return Err(Error::UnknownToken);
    }
    if token.identity != identity.id {
        return Err(Error::IdentityMismatch);
    }
    if app.check_replay(hello.token_id, hello.client_nonce) {
        return Err(Error::HandshakeRejected {
            status: Status::BadMac,
            reason: "重复的 client_nonce".to_owned(),
        });
    }

    let mut handshake = ServerHandshake::new(ServerConfig {
        transport: Transport::Tcp,
        caps: Caps::from_bits(caps::ZSTD),
        required_caps: Caps::NONE,
        suites: vec![AeadAlgorithm::preferred(), other_suite()],
        max_frame: MAX_FRAME,
        stream_window: app.config.stream_window,
        connection_window: app.config.connection_window,
        buffer_bytes: app.config.max_client_buffer_bytes,
    })?;
    let rng = SystemRandom::new();
    let ack = handshake.accept(&hello_frame, &identity.key, &token.secret, &rng)?;
    write_handshake(framed, &ack).await?;

    let auth_frame = read_handshake(framed).await?;
    let (auth_ack, mut established) = handshake.finish(&auth_frame)?;
    write_handshake(framed, &auth_ack).await?;

    let keys = established
        .session_keys
        .take()
        .ok_or(Error::BadEcdhKey(0))?;
    let zstd = established.caps.has_zstd();
    let cipher = SessionCipher::new(keys, false, established.suite, established.max_frame, zstd)?;
    Ok(ServerLink {
        token,
        identity,
        cipher,
        stream_window: established.stream_window,
        connection_window: established.connection_window,
    })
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

async fn send_handshake_error(framed: &mut FramedStream, error: &Error) {
    let diagnostic = HandshakeError::from_error(error);
    if let Ok(frame) = diagnostic.to_frame() {
        let _ = timeout(Duration::from_secs(2), framed.write_frame(&frame)).await;
    }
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

async fn write_outbound(
    write: &mut FramedWrite,
    seal: &mut SessionSeal,
    outbound: Outbound,
) -> bool {
    match outbound {
        Outbound::Frame {
            frame_type,
            stream_id,
            payload,
        } => match seal.seal(frame_type, 0, stream_id, &payload) {
            Ok(frame) => write.write_frame(&frame).await.is_ok(),
            Err(error) => {
                eprintln!("加密失败：{error}");
                false
            }
        },
        Outbound::Shutdown => false,
    }
}

async fn writer_task(
    mut write: FramedWrite,
    mut seal: SessionSeal,
    mut rx: mpsc::Receiver<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
) {
    loop {
        // 先排空已入队的帧（例如 GoAway），再真正关闭。
        if closed.load(Ordering::Relaxed) {
            while let Ok(outbound) = rx.try_recv() {
                if !write_outbound(&mut write, &mut seal, outbound).await {
                    break;
                }
            }
            break;
        }
        tokio::select! {
            _ = notify.notified() => {}
            message = rx.recv() => {
                match message {
                    Some(outbound) => {
                        if !write_outbound(&mut write, &mut seal, outbound).await {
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

#[allow(clippy::too_many_arguments)]
async fn handle_control(
    app: Arc<App>,
    mut read: FramedRead,
    mut open: SessionOpen,
    tx: mpsc::Sender<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    token: Arc<Token>,
    _identity: Arc<Identity>,
    first: Frame,
    peer: SocketAddr,
    local: SocketAddr,
    _max_frame: u32,
) -> Result<()> {
    let mut session: Option<Arc<Session>> = None;
    let mut registered: HashSet<(String, String)> = HashSet::new();
    let mut initial = Some(first);

    let mut ping = interval(CONTROL_PING);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_rx = Instant::now();

    loop {
        tokio::select! {
            // `initial` 只能被消费一次；biased + 首分支保证首帧不会在
            // 与立即到期的 ping 定时器竞争时被静默丢弃。
            biased;
            frame = async {
                match initial.take() {
                    Some(frame) => Ok(frame),
                    None => read_frame(&mut read, &mut open).await,
                }
            } => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        eprintln!("控制连接 {peer} 读取失败：{error}");
                        break;
                    }
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::Register => {
                        let register = match Register::decode(frame.payload()) {
                            Ok(register) => register,
                            Err(error) => {
                                send_goaway(&tx, GoAwayCode::ProtocolError, &error.to_string()).await;
                                break;
                            }
                        };
                        let ack = register_batch(
                            &app,
                            &token,
                            &mut session,
                            &mut registered,
                            &register,
                        );
                        if let Ok(frame) = ack.to_frame()
                            && tx.send(Outbound::Frame {
                                frame_type: frame.frame_type(),
                                stream_id: 0,
                                payload: frame.payload().to_vec(),
                            }).await.is_err()
                        {
                            break;
                        }
                        if let Some(session) = &session {
                            println!(
                                "客户端 {} 注册完成，session={}，tunnels={}，来自 {peer} -> {local}",
                                token.client_id, session.id, registered.len()
                            );
                        }
                    }
                    FrameType::Ping => {
                        if let Ok(ping) = Ping::decode(frame.payload())
                            && let Ok(frame) = ping.to_frame(FrameType::Pong)
                        {
                            let _ = tx.try_send(Outbound::Frame {
                                frame_type: frame.frame_type(),
                                stream_id: 0,
                                payload: frame.payload().to_vec(),
                            });
                        }
                    }
                    FrameType::Pong => {}
                    FrameType::GoAway => break,
                    other => {
                        send_goaway(
                            &tx,
                            GoAwayCode::ProtocolError,
                            &format!("控制连接不允许 {other:?}"),
                        ).await;
                        break;
                    }
                }
            }
            _ = notify.notified() => break,
            _ = ping.tick() => {
                if last_rx.elapsed() > CONTROL_IDLE {
                    break;
                }
                let token = fastrand_u64(&app);
                let ping = Ping { token };
                if let Ok(frame) = ping.to_frame(FrameType::Ping)
                    && tx.send(Outbound::Frame {
                        frame_type: frame.frame_type(),
                        stream_id: 0,
                        payload: frame.payload().to_vec(),
                    }).await.is_err()
                {
                    break;
                }
            }
        }
    }

    if let Some(session) = &session {
        session.close();
        app.remove_session(session.id);
        println!(
            "客户端 {} session={} 控制连接关闭",
            token.client_id, session.id
        );
    }
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    Ok(())
}

fn register_batch(
    app: &Arc<App>,
    token: &Token,
    session: &mut Option<Arc<Session>>,
    registered: &mut HashSet<(String, String)>,
    register: &Register,
) -> RegisterAck {
    if let Some(existing) = session.as_ref()
        && existing.closed.load(Ordering::Relaxed)
    {
        app.remove_session(existing.id);
        *session = None;
        registered.clear();
    }

    let mut new_unique = 0usize;
    let mut seen = HashSet::new();
    for entry in &register.entries {
        let key = (entry.user.clone(), entry.name.clone());
        if !registered.contains(&key) && seen.insert(key) {
            new_unique += 1;
        }
    }
    if registered.len() + new_unique > MAX_TUNNELS {
        return RegisterAck {
            status: Status::TooManyTunnels,
            entries: Vec::new(),
            session_id: session.as_ref().map_or(0, |session| session.id),
            attach_token: session
                .as_ref()
                .map_or([0u8; 16], |session| session.attach_token),
            max_data_connections: 0,
        };
    }

    let mut entries = Vec::with_capacity(register.entries.len());
    for entry in &register.entries {
        let status = if !token.users.iter().any(|user| user == &entry.user) {
            Status::Unauthorized
        } else if entry.proto != Proto::Tcp {
            Status::BadProto
        } else if let Some(tunnel) = app
            .config
            .tunnel(&token.client_id, &entry.user, &entry.name)
        {
            if entry.remote_port != 0 && entry.remote_port != tunnel.remote_port {
                Status::PortConflict
            } else {
                Status::Ok
            }
        } else {
            Status::UnknownTunnel
        };

        if status.is_ok() {
            registered.insert((entry.user.clone(), entry.name.clone()));
        }
        entries.push(RegisterAckEntry {
            user: entry.user.clone(),
            name: entry.name.clone(),
            remote_port: app
                .config
                .tunnel(&token.client_id, &entry.user, &entry.name)
                .map_or(0, |tunnel| tunnel.remote_port),
            status,
        });
    }

    if session.is_none() && entries.iter().any(|entry| entry.status.is_ok()) {
        *session = Some(app.create_session(&token.client_id));
    }

    let (session_id, attach_token, max_data_connections) = match session {
        Some(session) => (
            session.id,
            session.attach_token,
            app.config.max_data_connections_per_client,
        ),
        None => (0, [0u8; 16], 0),
    };

    RegisterAck {
        status: Status::Ok,
        entries,
        session_id,
        attach_token,
        max_data_connections,
    }
}

async fn send_goaway(tx: &mpsc::Sender<Outbound>, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        let _ = tx
            .send(Outbound::Frame {
                frame_type: frame.frame_type(),
                stream_id: 0,
                payload: frame.payload().to_vec(),
            })
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_data(
    app: Arc<App>,
    mut read: FramedRead,
    mut open: SessionOpen,
    tx: mpsc::Sender<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    token: Arc<Token>,
    first: Frame,
    peer: SocketAddr,
    max_frame: u32,
    stream_window: u32,
    connection_window: u32,
) -> Result<()> {
    let attach = match Attach::decode(first.payload()) {
        Ok(attach) => attach,
        Err(error) => {
            send_goaway(&tx, GoAwayCode::AuthFailed, &error.to_string()).await;
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("非法 Attach：{error}"));
        }
    };

    let Some(session) = app.session(attach.session_id) else {
        send_goaway(&tx, GoAwayCode::AuthFailed, "session 不存在").await;
        closed.store(true, Ordering::Relaxed);
        notify.notify_waiters();
        return Err(anyhow::anyhow!("Attach 的 session 不存在"));
    };
    if session.closed.load(Ordering::Relaxed)
        || session.client_id != token.client_id
        || !constant_time_eq(&session.attach_token, &attach.attach_token)
    {
        send_goaway(&tx, GoAwayCode::AuthFailed, "Attach 凭证无效").await;
        closed.store(true, Ordering::Relaxed);
        notify.notify_waiters();
        return Err(anyhow::anyhow!("Attach 凭证无效"));
    }

    let connection = Arc::new(DataConnection {
        id: app.next_data_connection_id(),
        tx: tx.clone(),
        closed: closed.clone(),
        notify: notify.clone(),
        next_stream: AtomicU32::new(0),
        streams: Mutex::new(HashMap::new()),
        max_frame,
        stream_window,
        connection_send: Mutex::new(connection_window),
        connection_max: MAX_CONNECTION_WINDOW,
        window_notify: Notify::new(),
        stream_notify: Notify::new(),
        draining: AtomicBool::new(false),
    });
    match session.add_data(connection.clone()) {
        AttachOutcome::Ok => {}
        AttachOutcome::Closed => {
            send_goaway(&tx, GoAwayCode::AuthFailed, "session 已关闭").await;
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("Attach 的 session 已关闭"));
        }
        AttachOutcome::Full => {
            send_goaway(&tx, GoAwayCode::Overload, "数据连接数已达上限").await;
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("Attach 超过并发上限"));
        }
    }
    println!(
        "客户端 {} session={} 数据连接已绑定，来自 {peer}",
        token.client_id, session.id
    );

    let result = data_loop(&connection, &mut read, &mut open).await;

    connection.mark_closed();
    connection.close_streams();
    session.remove_data(connection.id);
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    result?;
    Ok(())
}

async fn data_loop(
    connection: &Arc<DataConnection>,
    read: &mut FramedRead,
    open: &mut SessionOpen,
) -> CoreResult<()> {
    let mut ping = interval(CONTROL_PING);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_rx = Instant::now();

    loop {
        tokio::select! {
            _ = connection.notify.notified() => return Ok(()),
            _ = ping.tick() => {
                if last_rx.elapsed() > CONTROL_IDLE {
                    return Err(Error::Malformed("数据连接空闲超时"));
                }
                let token = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|value| value.as_nanos() as u64)
                    .unwrap_or(0);
                if let Ok(frame) = (Ping { token }).to_frame(FrameType::Ping) {
                    connection.try_send(FrameType::Ping, 0, frame.payload().to_vec());
                }
            }
            frame = read_frame(read, open) => {
                let Ok(frame) = frame else {
                    break Ok(());
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::OpenAck => {
                        let ack = srcp_core::session::OpenAck::decode(frame.payload())?;
                        if let Some(tx) = connection.streams.lock().expect("streams 锁").get(&frame.stream_id()).cloned() {
                            let _ = tx.try_send(StreamEvent::OpenAck(ack.status));
                        }
                    }
                    FrameType::Data => {
                        let tx = connection.streams.lock().expect("streams 锁").get(&frame.stream_id()).cloned();
                        if let Some(tx) = tx
                            && tx
                                .send(StreamEvent::Data(frame.payload().to_vec()))
                                .await
                                .is_err()
                        {
                            connection.remove_stream(frame.stream_id());
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            connection.grant_connection(delta);
                        } else if let Some(tx) = connection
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
                        let tx = {
                            let mut streams = connection.streams.lock().expect("streams 锁");
                            if close.is_rst() {
                                streams.remove(&frame.stream_id())
                            } else {
                                streams.get(&frame.stream_id()).cloned()
                            }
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
                        if goaway.code == GoAwayCode::ScaleDown {
                            connection.draining.store(true, Ordering::Relaxed);
                            let deadline = Instant::now() + Duration::from_secs(30);
                            while connection.active_streams() > 0 {
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                if remaining.is_zero() {
                                    break;
                                }
                                let _ = timeout(
                                    remaining.min(Duration::from_secs(1)),
                                    connection.stream_notify.notified(),
                                )
                                .await;
                            }
                        }
                        return Ok(());
                    }
                    other => {
                        let goaway = srcp_core::session::GoAway {
                            code: GoAwayCode::ProtocolError,
                            reason: format!("数据连接不允许 {other:?}"),
                        };
                        if let Ok(frame) = goaway.to_frame() {
                            connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
                        }
                        return Err(Error::FrameNotAllowed(other));
                    }
                }
            }
        }
    }
}

async fn run_tunnel_listener(
    app: Arc<App>,
    tunnel: Arc<Tunnel>,
    listener: tokio::net::TcpListener,
) {
    let local = listener.local_addr().ok();
    loop {
        match srcp_transport::accept(&listener).await {
            Ok((stream, peer)) => {
                let Some(session) = app.session_for_client(&tunnel.client_id) else {
                    drop(stream);
                    continue;
                };
                let app = app.clone();
                let tunnel = tunnel.clone();
                srcp_transport::spawn_connection(async move {
                    if let Err(error) =
                        handle_visitor(app, session, tunnel, stream, peer, local).await
                    {
                        eprintln!("访客 {peer} 结束：{error:#}");
                    }
                });
            }
            Err(error) => {
                eprintln!("隧道端口 accept 失败：{error}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle_visitor(
    _app: Arc<App>,
    session: Arc<Session>,
    tunnel: Arc<Tunnel>,
    stream: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
) -> Result<()> {
    let Some(connection) = session.choose_data() else {
        drop(stream);
        return Ok(());
    };
    let dst_addr = stream
        .local_addr()
        .ok()
        .or(local)
        .unwrap_or_else(|| SocketAddr::new(tunnel.bind, tunnel.remote_port));
    let (tx, mut rx) = mpsc::channel(64);
    let Some(stream_id) = connection.allocate(tx) else {
        // stream_id 耗尽后关闭数据连接，由客户端（P1 池）重建。
        connection.shutdown();
        drop(stream);
        return Ok(());
    };

    let open = Open {
        user: tunnel.user.clone(),
        tunnel: tunnel.name.clone(),
        proto: tunnel.proto,
        src_addr: peer.into(),
        dst_addr: dst_addr.into(),
    };
    if !connection
        .send(FrameType::Open, stream_id, open.encode()?)
        .await
    {
        connection.remove_stream(stream_id);
        return Ok(());
    }

    let first = timeout(OPEN_TIMEOUT, rx.recv()).await;
    match first {
        Ok(Some(StreamEvent::OpenAck(Status::Ok))) => {}
        Ok(Some(StreamEvent::OpenAck(status))) => {
            let _ = connection
                .send(
                    FrameType::Close,
                    stream_id,
                    Close::rst(status).encode().to_vec(),
                )
                .await;
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(Some(StreamEvent::Close(close))) => {
            let _ = close;
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(Some(_)) => {
            let _ = connection
                .send(
                    FrameType::Close,
                    stream_id,
                    Close::rst(Status::ProtocolError).encode().to_vec(),
                )
                .await;
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(None) | Err(_) => {
            let _ = connection
                .send(
                    FrameType::Close,
                    stream_id,
                    Close::rst(Status::TargetTimeout).encode().to_vec(),
                )
                .await;
            connection.remove_stream(stream_id);
            return Ok(());
        }
    }

    let (mut visitor_read, mut visitor_write) = stream.into_split();
    let mut send_credits = connection.stream_window;
    let mut local_done = false;
    let mut remote_done = false;
    let mut buf = vec![0u8; 16 * 1024];
    let mut reset = false;

    loop {
        if local_done && remote_done {
            break;
        }
        let limit = usize::try_from(
            send_credits
                .min(connection.connection_available())
                .min(connection.max_frame),
        )
        .unwrap_or(0)
        .min(buf.len());

        tokio::select! {
            _ = connection.notify.notified() => {
                reset = true;
                break;
            }
            _ = connection.window_notify.notified(), if connection.connection_available() == 0 => {}
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Data(data)) => {
                        if let Err(error) = visitor_write.write_all(&data).await {
                            eprintln!("写访客失败：{error}");
                            reset = true;
                            break;
                        }
                        let delta = data.len() as u32;
                        let _ = connection
                            .send(
                                FrameType::WindowUpdate,
                                stream_id,
                                srcp_core::flow::encode_window_update(delta).to_vec(),
                            )
                            .await;
                        let _ = connection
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
                        let _ = visitor_write.shutdown().await;
                    }
                    Some(StreamEvent::OpenAck(_)) => {}
                    Some(StreamEvent::Closed) | None => {
                        reset = true;
                        break;
                    }
                }
            }
            result = visitor_read.read(&mut buf[..limit]), if !local_done && limit > 0 => {
                match result {
                    Ok(0) => {
                        local_done = true;
                        let _ = connection
                            .send(
                                FrameType::Close,
                                stream_id,
                                Close::fin().encode().to_vec(),
                            )
                            .await;
                    }
                    Ok(n) => {
                        if !connection.try_take_connection(n as u32) {
                            reset = true;
                            break;
                        }
                        send_credits = send_credits.saturating_sub(n as u32);
                        if !connection.send(FrameType::Data, stream_id, buf[..n].to_vec()).await {
                            reset = true;
                            break;
                        }
                    }
                    Err(error) => {
                        eprintln!("读访客失败：{error}");
                        reset = true;
                        break;
                    }
                }
            }
        }
    }

    if reset && !local_done {
        let _ = connection
            .send(
                FrameType::Close,
                stream_id,
                Close::rst(Status::Canceled).encode().to_vec(),
            )
            .await;
    }
    connection.remove_stream(stream_id);
    Ok(())
}

fn fastrand_u64(app: &App) -> u64 {
    let mut bytes = [0u8; 8];
    let _ = app.rng.fill(&mut bytes);
    u64::from_be_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(id: u64) -> Arc<DataConnection> {
        let (tx, _rx) = mpsc::channel(1);
        Arc::new(DataConnection {
            id,
            tx,
            closed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            next_stream: AtomicU32::new(0),
            streams: Mutex::new(HashMap::new()),
            max_frame: 16 * 1024,
            stream_window: 256 * 1024,
            connection_send: Mutex::new(8 * 1024 * 1024),
            connection_max: MAX_CONNECTION_WINDOW,
            window_notify: Notify::new(),
            stream_notify: Notify::new(),
            draining: AtomicBool::new(false),
        })
    }

    fn session(max: u16) -> Session {
        Session {
            id: 1,
            client_id: "client".to_owned(),
            attach_token: [7u8; 16],
            closed: AtomicBool::new(false),
            data: Mutex::new(DataPool::default()),
            max_data_connections: max,
        }
    }

    #[test]
    fn attach_slots_are_concurrent_and_released() {
        let session = session(2);
        let first = connection(1);
        let second = connection(2);
        assert!(matches!(session.add_data(first.clone()), AttachOutcome::Ok));
        assert!(matches!(
            session.add_data(second.clone()),
            AttachOutcome::Ok
        ));
        assert!(matches!(
            session.add_data(connection(3)),
            AttachOutcome::Full
        ));

        session.remove_data(first.id);
        assert!(matches!(session.add_data(connection(3)), AttachOutcome::Ok));
        assert_eq!(session.data.lock().expect("data").connections.len(), 2);
    }

    #[test]
    fn choose_data_prefers_least_active_and_round_robins() {
        let session = session(2);
        let first = connection(1);
        let second = connection(2);
        session.add_data(first.clone());
        session.add_data(second.clone());

        let (tx, _rx) = mpsc::channel(1);
        first.allocate(tx);
        assert_eq!(session.choose_data().expect("选择").id, second.id);
        assert_eq!(session.choose_data().expect("选择").id, second.id);
    }

    #[test]
    fn draining_connections_are_not_selected() {
        let session = session(2);
        let first = connection(1);
        let second = connection(2);
        session.add_data(first.clone());
        session.add_data(second.clone());
        first.draining.store(true, Ordering::Relaxed);
        assert_eq!(session.choose_data().expect("选择").id, second.id);
        second.draining.store(true, Ordering::Relaxed);
        assert!(session.choose_data().is_none());
    }
}
