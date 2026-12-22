//! Compio 服务端运行时 —— P5：在 Tokio 之外打通第二个后端的 TCP/QUIC 链路。
//!
//! 范围（与 [ADR-0010](../../../docs/adr/0010-roadmap.md) 的 P5 对应）：
//!
//! - TCP 控制连接：握手、`Register`/`RegisterAck`、`Ping`/`Pong`、`GoAway`；
//! - QUIC 控制连接：同一控制面协议经 QUIC 承载，每条 QUIC 连接对应一条
//!   双向流；共享监听地址按 SNI 选择 identity 证书（ADR-0016/0019）；
//! - TCP 数据连接：握手、`Attach`、`Open`/`OpenAck`/`Data`/`WindowUpdate`/`Close`；
//! - QUIC 数据连接：每条数据连接一条 QUIC 连接 + 一条双向流（每次数据连接
//!   都重新做 TLS 与握手）；QUIC 下的数据连接池上限与 Tokio 版一致收敛到 16；
//! - TCP 隧道访客转发：`Open` → 客户端 → 内网目标，双向 `Data` 中继；
//! - 三层流控（流/连接窗口 + `WindowUpdate` 回填）与本地准入（`buffer_bytes`）。
//!
//! 已与 Tokio 共用运行时无关的握手限速器（[`crate::limiter`]）：半开握手槽、
//! 按 CIDR 聚合的失败封禁；数据连接首帧 `Attach` 失败同样记账；QUIC 控制
//! 监听复用同一限速器记录握手失败并按来源 IP 做准入。
//! 入口 PROXY protocol v1/v2（`trusted_proxies` 强制、可独立 `proxy_protocol_port`）
//! 已与 Tokio 对齐；解析出的源/目的地址进入 `Open.src_addr`/`Open.dst_addr`。
//!
//! 服务端 `GoAway{scale_down}` 排空与 Ctrl+C 优雅关闭（停止监听并广播
//! `GoAway{normal}`，有界排空 5 s）已与 Tokio 行为对齐。
//!
//! 暂未接入（留待 P5 后续批次，Tokio 后端 [runtime.rs](runtime.rs) 均已实现）：
//! UDP 隧道转发与 KCP 控制监听；UDP 隧道仍显式跳过并提示，KCP 配置由
//! `Config::validate_compio` 在启动前 fail-closed 拒绝。
//! 本文件与 Tokio 实现保持同构，便于逐项对齐。
//!
//! 与 Tokio 版的实现差异（Compio 约束所致）：
//!
//! - `futures-channel` 无界通道替代 `tokio::sync::mpsc`（无背压；内存上界由
//!   流控窗口与本地准入保证）；`recv()` 返回 `Result` 而非 `Option`。
//! - `futures-util` 的 `select!` 要求分支 future 实现 `FusedFuture`，因此所有
//!   分支都包一层 `.fuse()`；不支持 tokio 的 `if` 守卫，首帧在进入循环前处理。
//! - **IO op 被 drop 会被取消**（Compio 的 `Submit` 在 drop 时 `cancel`）：因此
//!   协议帧读取、中继的 socket 读/写都不能放进会被其它分支丢弃的 `select!`
//!   竞争里。帧读取放在专用任务里、由循环按需请求；访客/目标中继各有专用
//!   reader 与 writer 任务，中继循环只做信用与事件管理。这样既不会丢已就绪
//!   的数据/帧，也不会出现「中继阻塞在写、对端回显又阻塞在写」的双向背压死锁。
//! - `JoinHandle` drop 会取消任务（与 Tokio 相反）：后台任务用 `.detach()`；
//!   需要退出清理时保留句柄，drop 即可取消。
//! - 读取缓冲按值传递（Compio `IoBufMut`），帧层用堆上 `Vec` 避免大数组进入
//!   async 状态机撑爆栈（见 `srcp-transport` 的 compio 帧层）。
//! - `Notify` 为自实现（`srcp-transport`）：generation 广播，等待方每次循环
//!   **先创建 future 再检查条件**，避免漏掉「检查之后、select 之前」的唤醒。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use compio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use compio::runtime::Runtime;
use compio::time;
use futures_channel::mpsc;
use futures_util::{FutureExt, select_biased};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::{AeadAlgorithm, constant_time_eq};
use srcp_core::flow::{
    Admission, AdmissionLease, Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW,
    decode_window_update, encode_window_update,
};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    HandshakeError, MAX_HANDSHAKE_PAYLOAD, ServerConfig, ServerHandshake, decode_hello,
};
use srcp_core::session::{
    Attach, MAX_TUNNELS, Open, OpenAck, Ping, Register, RegisterAck, RegisterAckEntry,
    SessionCodec, SessionRead, SessionWrite,
};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_transport::{
    FramedRead, FramedStream, FramedWrite, Listener, Notify, QuicIdentity, QuicServerOptions,
    Stream, accept, bind_quic_server_with_admission, spawn_connection,
};

use crate::config::{Config, Identity, Token, Tunnel};
use crate::limiter::Limiter;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_PING: Duration = Duration::from_secs(30);
const CONTROL_IDLE: Duration = Duration::from_secs(90);
const STREAM_IDLE: Duration = Duration::from_secs(300);
const REPLAY_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
const MAX_FRAME: u32 = 64 * 1024;
const READ_CHUNK: usize = 16 * 1024;
/// 优雅关闭的有界排空窗口：停止接受新连接并发送 `GoAway{normal}` 后，
/// 给在途工作与通知帧一个有限时间再退出。
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);
/// 收到客户端 `GoAway{scale_down}` 后允许在途流继续完成的最长时间。
const DRAIN_AFTER_SCALE_DOWN: Duration = Duration::from_secs(30);

/// 启动 Compio 服务端运行时（单线程 thread-per-core）。
pub fn run(config: Config) -> Result<()> {
    let runtime = Runtime::new().context("创建 Compio 运行时失败")?;
    runtime.block_on(serve(config))
}

async fn serve(config: Config) -> Result<()> {
    config.validate_compio()?;
    let app = Arc::new(App::new(config));

    // ADR-0014：公网隧道端口在启动时预绑定，失败即启动失败。
    // 入口 PP 可以占用 remote_port 本身，或额外绑定一个 proxy_protocol_port。
    let mut tunnel_listeners = Vec::new();
    for tunnel in &app.config.tunnels {
        if tunnel.proto != Proto::Tcp {
            eprintln!(
                "隧道 {}/{} 是 UDP；Compio 后端暂不支持 UDP 隧道，已跳过",
                tunnel.user, tunnel.name
            );
            continue;
        }
        let tunnel = Arc::new(tunnel.clone());
        let primary_pp = tunnel.proxy_protocol.is_enabled() && tunnel.proxy_protocol_port.is_none();
        let listener = Listener::bind((tunnel.bind, tunnel.remote_port))
            .await
            .with_context(|| format!("绑定隧道端口 {}:{} 失败", tunnel.bind, tunnel.remote_port))?;
        println!(
            "隧道 {}/{} tcp:{} ({}) (client_id={})",
            tunnel.user,
            tunnel.name,
            tunnel.remote_port,
            if primary_pp { "pp" } else { "direct" },
            tunnel.client_id
        );
        tunnel_listeners.push((tunnel.clone(), listener, primary_pp));
        if let Some(port) = tunnel.proxy_protocol_port {
            let listener = Listener::bind((tunnel.bind, port))
                .await
                .with_context(|| format!("绑定隧道 PP 端口 {}:{} 失败", tunnel.bind, port))?;
            println!(
                "隧道 {}/{} tcp:{port} (pp) (client_id={})",
                tunnel.user, tunnel.name, tunnel.client_id
            );
            tunnel_listeners.push((tunnel, listener, true));
        }
    }

    // 同一地址的多个 identity 合并到一个监听器：按 Hello.key_id 选身份。
    // QUIC 共享地址的监听器按 SNI 选证书（ADR-0016/0019），同样按地址分组。
    let mut tcp_groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    let mut quic_groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    for identity in &app.config.identities {
        if let Some(address) = identity.listen_tcp {
            tcp_groups
                .entry(address)
                .or_default()
                .push(identity.clone());
        }
        if let Some(address) = identity.listen_quic {
            quic_groups
                .entry(address)
                .or_default()
                .push(identity.clone());
        }
    }
    if tcp_groups.is_empty() && quic_groups.is_empty() {
        bail!("没有可监听的 TCP/QUIC 控制地址");
    }

    let mut control_listeners = Vec::new();
    for (address, identities) in tcp_groups {
        let listener = Listener::bind(address)
            .await
            .with_context(|| format!("绑定 TCP 控制端口 {address} 失败"))?;
        println!(
            "TCP 控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        // `Listener::bind` 已返回统一的 `Listener` 枚举（TCP 变体）。
        control_listeners.push((listener, identities));
    }
    for (address, identities) in quic_groups {
        // QUIC 按 SNI 选择证书：每个 identity 用自身私钥生成（或读取外部）
        // 自签证书，再合并进同一地址的监听器。
        let mut certificates = Vec::with_capacity(identities.len());
        for identity in &identities {
            let cert = crate::cert::identity_cert(identity)?;
            println!(
                "QUIC 证书 identity={} SNI={} pin={}",
                identity.id,
                cert.server_name,
                crate::cert::pin_hex(identity)
            );
            certificates.push(QuicIdentity {
                server_name: cert.server_name,
                cert_der: cert.cert_der,
                key_der: cert.key_der,
            });
        }
        let limiter = app.limiter.clone();
        let admission = app.limiter.clone();
        let listener = bind_quic_server_with_admission(
            address,
            QuicServerOptions {
                identities: certificates,
                stream_window: app.config.stream_window,
                connection_window: app.config.connection_window,
            },
            Arc::new(move |peer| limiter.record_failure(peer.ip())),
            Arc::new(move |peer| !admission.is_blocked(peer.ip())),
        )
        .await
        .with_context(|| format!("绑定 QUIC 控制端口 {address} 失败"))?;
        println!(
            "QUIC 控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        control_listeners.push((Listener::Quic(listener), identities));
    }

    for (tunnel, listener, ingress_pp) in tunnel_listeners {
        let app = app.clone();
        spawn_connection(async move {
            run_tunnel_listener(app, tunnel, listener, ingress_pp).await;
        })
        .detach();
    }

    for (listener, identities) in control_listeners {
        let app = app.clone();
        let allowed: Arc<HashSet<[u8; 16]>> = Arc::new(
            identities
                .iter()
                .map(|identity| identity.public.key_id())
                .collect(),
        );
        spawn_connection(async move {
            run_control_listener(app, listener, allowed).await;
        })
        .detach();
    }

    println!("Compio 服务端已启动（TCP/QUIC）；按 Ctrl+C 优雅关闭");
    let (stop_tx, mut stop_rx) = mpsc::unbounded::<()>();
    ctrlc::set_handler(move || {
        let _ = stop_tx.unbounded_send(());
    })
    .context("安装 Ctrl+C 处理器失败")?;
    let _ = stop_rx.recv().await;
    println!("收到 Ctrl+C，优雅关闭：停止接受新连接并通知客户端");
    app.begin_shutdown();
    notify_sessions_goaway(&app);
    time::sleep(SHUTDOWN_DRAIN).await;
    println!("服务端已停止");
    Ok(())
}

type ReplayCache = HashMap<([u8; 16], [u8; 32]), Instant>;

/// 握手失败及其发生阶段。
///
/// 只有 `Auth` 的 MAC 验证失败（`BadMac`）才记账并回应 `HandshakeError`；
/// MAC 验证前的失败（畸形帧、未知身份/token、重放、超时等）不记账、不回应，
/// 与 Tokio 运行时一致（P0-2 止血版）。
struct HandshakeFailure {
    error: Error,
    mac_verified: bool,
}

impl HandshakeFailure {
    fn pre_mac(error: Error) -> Self {
        Self {
            error,
            mac_verified: false,
        }
    }

    fn post_mac(error: Error) -> Self {
        Self {
            error,
            mac_verified: true,
        }
    }
}

struct App {
    config: Config,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    replay: Mutex<ReplayCache>,
    limiter: Arc<Limiter>,
    next_session: AtomicU64,
    next_data_connection: AtomicU64,
    rng: SystemRandom,
    /// 优雅关闭信号：唤醒监听任务、数据连接与控制连接。
    shutdown: Arc<Notify>,
    /// 停止标志：与 `shutdown` 搭配，避免在通知之后才创建 `notified` 时漏掉停止请求。
    stopping: AtomicBool,
}

impl App {
    fn new(config: Config) -> Self {
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(HashMap::new()),
            limiter: Arc::new(Limiter::new()),
            next_session: AtomicU64::new(1),
            next_data_connection: AtomicU64::new(1),
            rng: SystemRandom::new(),
            shutdown: Arc::new(Notify::new()),
            stopping: AtomicBool::new(false),
        }
    }

    fn begin_shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.shutdown.notify_waiters();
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

    fn create_session(
        &self,
        client_id: &str,
        buffer_bytes: u32,
        max_data_connections: u16,
    ) -> Arc<Session> {
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let mut attach_token = [0u8; 16];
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
            max_data_connections,
            admission: Arc::new(Admission::new(buffer_bytes)),
            admission_notify: Arc::new(Notify::new()),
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
    /// 跨该客户端所有数据连接的本地准入配额（`buffer_bytes`）。
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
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
        flags: u8,
        stream_id: u32,
        payload: Vec<u8>,
    },
    Shutdown,
}

#[derive(Debug)]
enum StreamEvent {
    Data { bytes: Vec<u8>, lease: BudgetLease },
    WindowUpdate(u32),
    Close(Close),
    OpenAck(Status),
    Closed,
}

struct DataConnection {
    id: u64,
    tx: mpsc::UnboundedSender<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    next_stream: AtomicU32,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    max_frame: u32,
    stream_window: u32,
    connection_send: Mutex<u32>,
    connection_max: u32,
    window_notify: Notify,
    stream_notify: Notify,
    draining: AtomicBool,
    /// 本端接收窗口：对端已发送但尚未由本地写出的字节。
    recv_connection: Mutex<u32>,
    connection_recv_initial: u32,
    stream_recv_initial: u32,
    /// 该客户端所有数据连接共享的本地准入配额。
    admission: Arc<Admission>,
    admission_notify: Arc<Notify>,
}

struct StreamSlot {
    tx: mpsc::UnboundedSender<StreamEvent>,
    proto: Proto,
    recv_window: u32,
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

    /// 消费接收窗口。流不存在时返回 `Ok(false)`：迟到 Data 丢弃、不记账。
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

    /// 本地写出后归还接收窗口，返回实际可以回填的 (流, 连接) 增量。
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

    fn allocate(&self, tx: mpsc::UnboundedSender<StreamEvent>, proto: Proto) -> Option<u32> {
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
                    self.streams.lock().expect("streams 锁").insert(
                        next,
                        StreamSlot {
                            tx,
                            proto,
                            recv_window: self.stream_recv_initial,
                        },
                    );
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

    /// 非阻塞占用本地准入额度。
    fn try_admission(self: &Arc<Self>, stream_id: u32, amount: u32) -> Option<BudgetLease> {
        self.admission.try_lease(amount).map(|lease| BudgetLease {
            lease: Some(lease),
            notify: self.admission_notify.clone(),
            credit: Some(ReceiveCredit {
                connection: Arc::downgrade(self),
                stream_id,
                amount,
            }),
        })
    }

    /// 等待并占用本地准入额度；额度释放时由 `admission_notify` 唤醒。
    async fn acquire_admission(self: &Arc<Self>, stream_id: u32, amount: u32) -> BudgetLease {
        loop {
            let notified = self.admission_notify.notified();
            if let Some(lease) = self.admission.try_lease(amount) {
                return BudgetLease {
                    lease: Some(lease),
                    notify: self.admission_notify.clone(),
                    credit: Some(ReceiveCredit {
                        connection: Arc::downgrade(self),
                        stream_id,
                        amount,
                    }),
                };
            }
            notified.await;
        }
    }

    fn send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx
            .unbounded_send(Outbound::Frame {
                frame_type,
                flags: 0,
                stream_id,
                payload,
            })
            .is_ok()
    }

    fn try_send(&self, frame_type: FrameType, stream_id: u32, payload: Vec<u8>) {
        let _ = self.tx.unbounded_send(Outbound::Frame {
            frame_type,
            flags: 0,
            stream_id,
            payload,
        });
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.tx.unbounded_send(Outbound::Shutdown);
        self.notify.notify_waiters();
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    fn close_streams(&self) {
        let mut streams = self.streams.lock().expect("streams 锁");
        for (_, slot) in streams.drain() {
            let _ = slot.tx.unbounded_send(StreamEvent::Closed);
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
    connection: Weak<DataConnection>,
    stream_id: u32,
    amount: u32,
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        drop(self.lease.take());
        self.notify.notify_waiters();
        if let Some(credit) = self.credit.take()
            && let Some(connection) = credit.connection.upgrade()
        {
            let (stream_grant, connection_grant) =
                connection.restore_receive(credit.stream_id, credit.amount);
            if stream_grant > 0 {
                connection.send(
                    FrameType::WindowUpdate,
                    credit.stream_id,
                    encode_window_update(stream_grant).to_vec(),
                );
            }
            if connection_grant > 0 {
                connection.send(
                    FrameType::WindowUpdate,
                    0,
                    encode_window_update(connection_grant).to_vec(),
                );
            }
        }
    }
}

async fn run_control_listener(app: Arc<App>, listener: Listener, allowed: Arc<HashSet<[u8; 16]>>) {
    loop {
        if app.stopping.load(Ordering::SeqCst) {
            break;
        }
        let accepted = {
            let stopping = app.shutdown.notified();
            if app.stopping.load(Ordering::SeqCst) {
                break;
            }
            select_biased! {
                _ = stopping.fuse() => break,
                accepted = accept(&listener).fuse() => accepted,
            }
        };
        match accepted {
            Ok((stream, peer)) => {
                let app = app.clone();
                let allowed = allowed.clone();
                spawn_connection(async move {
                    if let Err(error) = handle_connection(app, stream, allowed).await {
                        eprintln!("控制连接 {peer} 结束：{error:#}");
                    }
                })
                .detach();
            }
            Err(error) => {
                eprintln!("控制监听 accept 失败：{error}");
                time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn run_tunnel_listener(
    app: Arc<App>,
    tunnel: Arc<Tunnel>,
    listener: Listener,
    ingress_pp: bool,
) {
    let local = listener.local_addr().ok();
    loop {
        if app.stopping.load(Ordering::SeqCst) {
            break;
        }
        let accepted = {
            let stopping = app.shutdown.notified();
            if app.stopping.load(Ordering::SeqCst) {
                break;
            }
            select_biased! {
                _ = stopping.fuse() => break,
                accepted = accept(&listener).fuse() => accepted,
            }
        };
        match accepted {
            Ok((mut stream, peer)) => {
                let Some(session) = app.session_for_client(&tunnel.client_id) else {
                    drop(stream);
                    continue;
                };
                let app = app.clone();
                let tunnel = tunnel.clone();
                if ingress_pp {
                    // 入口 PP：只有 trusted_proxies 中的来源才解析；头非法、
                    // 超时或非 Stream 协议直接断开，不进入隧道。解析出的
                    // source/destination 写入 Open，供客户端生成出口 PP。
                    let trusted = app.config.trusted_proxies.clone();
                    spawn_connection(async move {
                        let info = match read_proxy_header(&mut stream, &trusted, peer).await {
                            Ok(info) => info,
                            Err(error) => {
                                eprintln!(
                                    "隧道 {}/{} 入口 PP 解析失败（来源 {peer}）：{error:#}",
                                    tunnel.user, tunnel.name
                                );
                                return;
                            }
                        };
                        if info.source.ip() != peer.ip() {
                            eprintln!(
                                "隧道 {}/{} 入口 PP 声称源 {} 与 socket 源 {peer} 不一致",
                                tunnel.user, tunnel.name, info.source
                            );
                        }
                        let source = info.source;
                        let destination = info.destination;
                        if let Err(error) = handle_visitor(
                            app,
                            session,
                            tunnel,
                            stream,
                            source,
                            local,
                            Some(destination),
                        )
                        .await
                        {
                            eprintln!("访客 {source} 结束：{error:#}");
                        }
                    })
                    .detach();
                } else {
                    spawn_connection(async move {
                        if let Err(error) =
                            handle_visitor(app, session, tunnel, stream, peer, local, None).await
                        {
                            eprintln!("访客 {peer} 结束：{error:#}");
                        }
                    })
                    .detach();
                }
            }
            Err(error) => {
                eprintln!("隧道端口 accept 失败：{error}");
                time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// 读取入口 PROXY protocol 头（v1 或 v2）。
///
/// 信任边界：来源 socket 地址必须命中 `trusted_proxies`，否则不读取任何字节
/// 直接拒绝。读取总时长受 5 s 超时约束；返回的 `ProxyInfo` 已校验为
/// `Protocol::Stream`（TCP）。语义与 Tokio 版 `read_proxy_header` 一致。
async fn read_proxy_header(
    stream: &mut Stream,
    trusted: &crate::trust::TrustedProxies,
    peer: SocketAddr,
) -> Result<srcp_proxy::ProxyInfo> {
    if !trusted.contains(peer.ip()) {
        anyhow::bail!("源地址不在 trusted_proxies 中");
    }
    const SIGNATURE: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";
    let header = time::timeout(Duration::from_secs(5), async {
        // 注意：`[u8; N]` 是 Copy，必须使用 `read_exact` 返回的缓冲区（BufResult
        // 的第二个字段），传入的数组只是初值副本，写回不会落到原变量。
        let compio::BufResult(result, first) = stream.read_exact([0u8; 12]).await;
        result.context("读取 PP 首部失败")?;
        if &first == SIGNATURE {
            let compio::BufResult(result, fixed) = stream.read_exact([0u8; 4]).await;
            result.context("读取 PP v2 头失败")?;
            let length = u16::from_be_bytes([fixed[2], fixed[3]]) as usize;
            if 16 + length > srcp_proxy::MAX_HEADER_LEN {
                anyhow::bail!("PP v2 头超过 536 字节");
            }
            let compio::BufResult(result, rest) = stream.read_exact(vec![0u8; length]).await;
            result.context("读取 PP v2 地址失败")?;
            let mut header = Vec::with_capacity(16 + length);
            header.extend_from_slice(&first);
            header.extend_from_slice(&fixed);
            header.extend_from_slice(&rest);
            Ok(header)
        } else if first.starts_with(b"PROXY ") {
            let mut header = first.to_vec();
            while !header.ends_with(b"\r\n") {
                if header.len() >= srcp_proxy::v1::MAX_LEN {
                    anyhow::bail!("PP v1 头超过 107 字节");
                }
                let compio::BufResult(result, byte) = stream.read_exact([0u8; 1]).await;
                result.context("读取 PP v1 头失败")?;
                header.push(byte[0]);
            }
            Ok(header)
        } else {
            anyhow::bail!("不是 PROXY protocol 头")
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("读取 PP 头超时"))??;

    let version = if header.starts_with(SIGNATURE) {
        srcp_proxy::ProxyProtocol::V2
    } else {
        srcp_proxy::ProxyProtocol::V1
    };
    let info = srcp_proxy::parse(&header, version)?;
    if info.header_len != header.len() {
        anyhow::bail!("PP 头长度不一致");
    }
    if info.protocol != srcp_proxy::Protocol::Stream {
        anyhow::bail!("TCP 入口收到 Datagram PP 头");
    }
    Ok(info)
}

async fn handle_connection(
    app: Arc<App>,
    stream: Stream,
    allowed: Arc<HashSet<[u8; 16]>>,
) -> Result<()> {
    // 在包装成 FramedStream（会 move stream）之前捕获传输类型与 QUIC 元数据。
    let peer = stream.peer_addr();
    let local = stream.local_addr();
    let quic = stream.quic_info().cloned();
    let framed_transport = stream.transport();
    // 与 Tokio 版一致：未认证连接占用共享握手槽，认证完成（读取首帧前）
    // 即释放；槽位耗尽或封禁时直接拒绝，不发送任何握手错误帧。
    let Some(permit) = app.limiter.begin_handshake(peer.ip(), false) else {
        eprintln!("连接 {peer} 被握手限速拒绝");
        return Ok(());
    };
    let mut framed = FramedStream::new(stream);
    let link = match server_handshake(&app, &mut framed, &allowed, framed_transport).await {
        Ok(value) => value,
        Err(failure) => {
            let HandshakeFailure {
                error,
                mac_verified,
            } = failure;
            if mac_verified {
                app.limiter.record_failure(peer.ip());
                eprintln!("连接 {peer} 握手失败：{error}");
                send_handshake_error(&mut framed, &error).await;
                // 先优雅关闭写方向（QUIC 上 finish 并等待对端确认），再 drop；
                // 否则立即释放流会以 CONNECTION_CLOSE 丢弃刚写的 HandshakeError 尾帧。
                let _ = framed.shutdown().await;
            } else {
                eprintln!("连接 {peer} 握手预认证失败（不记账、不回应）：{error}");
            }
            return Err(anyhow::anyhow!("握手失败：{error}"));
        }
    };
    // 与 Tokio 版一致：QUIC 连接打印含 conn_id/SNI/ALPN 的专用日志，
    // TCP 连接保留通用已认证日志。
    if let Some(info) = &quic {
        println!(
            "QUIC 连接 {peer} 已认证：conn_id={}，identity={}，key_id={}，SNI={}，ALPN={}",
            info.conn_id,
            link.identity.id,
            link.identity.public.key_id_hex(),
            info.server_name.as_deref().unwrap_or("<none>"),
            info.alpn.as_deref().unwrap_or("<none>")
        );
    } else {
        println!(
            "连接 {peer} 已认证：identity={}，key_id={}",
            link.identity.id,
            link.identity.public.key_id_hex()
        );
    }

    let (mut read, write) = framed.into_split();
    let (seal, mut open) = link.codec.split();
    let max_frame = open.max_frame();
    let (tx, rx) = mpsc::unbounded::<Outbound>();
    let closed = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    spawn_connection(writer_task(write, seal, rx, closed.clone(), notify.clone())).detach();

    let first = match time::timeout(Duration::from_secs(10), read_frame(&mut read, &mut open)).await
    {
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
    drop(permit);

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
                link.buffer_bytes,
                framed_transport,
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
            send_outbound(
                &tx,
                FrameType::GoAway,
                0,
                0,
                srcp_core::session::GoAway {
                    code: GoAwayCode::ProtocolError,
                    reason: format!("首帧必须是 Register 或 Attach，收到 {other:?}"),
                }
                .to_frame()
                .map(|frame| frame.payload().to_vec())
                .unwrap_or_default(),
            );
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            Err(anyhow::anyhow!("非法首帧"))
        }
    }
}

struct ServerLink {
    token: Arc<Token>,
    identity: Arc<Identity>,
    codec: SessionCodec,
    stream_window: u32,
    connection_window: u32,
    buffer_bytes: u32,
}

async fn server_handshake(
    app: &Arc<App>,
    framed: &mut FramedStream,
    allowed: &HashSet<[u8; 16]>,
    transport: Transport,
) -> Result<ServerLink, HandshakeFailure> {
    let hello_frame = read_handshake(framed)
        .await
        .map_err(HandshakeFailure::pre_mac)?;
    if hello_frame.payload().len() < 2 {
        return Err(HandshakeFailure::pre_mac(Error::Malformed(
            "Hello 缺少版本字段",
        )));
    }
    let version = u16::from_be_bytes([hello_frame.payload()[0], hello_frame.payload()[1]]);
    if version != srcp_core::handshake::PROTOCOL_VERSION {
        return Err(HandshakeFailure::pre_mac(Error::UnsupportedVersion {
            got: version,
            supported: srcp_core::handshake::PROTOCOL_VERSION,
        }));
    }
    let hello = decode_hello(&hello_frame).map_err(HandshakeFailure::pre_mac)?;

    if !allowed.contains(&hello.key_id) {
        return Err(HandshakeFailure::pre_mac(Error::UnknownIdentity));
    }
    let identity = app
        .identity_for(&hello.key_id)
        .ok_or_else(|| HandshakeFailure::pre_mac(Error::UnknownIdentity))?;
    let token = app
        .token_for(&hello.token_id)
        .ok_or_else(|| HandshakeFailure::pre_mac(Error::UnknownToken))?;
    if !token.enabled {
        return Err(HandshakeFailure::pre_mac(Error::UnknownToken));
    }
    if token.identity != identity.id {
        return Err(HandshakeFailure::pre_mac(Error::IdentityMismatch));
    }
    if app.check_replay(hello.token_id, hello.client_nonce) {
        return Err(HandshakeFailure::pre_mac(Error::HandshakeRejected {
            status: Status::BadMac,
            reason: "重复的 client_nonce".to_owned(),
        }));
    }

    let mut handshake = ServerHandshake::new(ServerConfig {
        transport,
        caps: Caps::from_bits(caps::ZSTD),
        required_caps: Caps::NONE,
        suites: vec![AeadAlgorithm::preferred(), other_suite()],
        max_frame: MAX_FRAME,
        stream_window: app.config.stream_window,
        connection_window: app.config.connection_window,
        buffer_bytes: app.config.max_client_buffer_bytes,
    })
    .map_err(HandshakeFailure::pre_mac)?;
    let rng = SystemRandom::new();
    let ack = handshake
        .accept(&hello_frame, &identity.key, &token.secret, &rng)
        .map_err(HandshakeFailure::pre_mac)?;
    write_handshake(framed, &ack)
        .await
        .map_err(HandshakeFailure::pre_mac)?;

    let auth_frame = read_handshake(framed)
        .await
        .map_err(HandshakeFailure::pre_mac)?;
    let (auth_ack, mut established) = handshake.finish(&auth_frame).map_err(|error| {
        // 只有 MAC 验证本身（BadMac）算认证后失败；帧类型、解码等仍属预认证。
        if matches!(error, Error::BadMac) {
            HandshakeFailure::post_mac(error)
        } else {
            HandshakeFailure::pre_mac(error)
        }
    })?;
    write_handshake(framed, &auth_ack)
        .await
        .map_err(HandshakeFailure::pre_mac)?;

    let zstd = established.caps.has_zstd();
    let codec = match established.session_keys.take() {
        Some(keys) => {
            SessionCodec::sealed(keys, false, established.suite, established.max_frame, zstd)
                .map_err(HandshakeFailure::pre_mac)?
        }
        None => {
            SessionCodec::plain(established.max_frame, zstd).map_err(HandshakeFailure::pre_mac)?
        }
    };
    Ok(ServerLink {
        token,
        identity,
        codec,
        stream_window: established.stream_window,
        connection_window: established.connection_window,
        buffer_bytes: established.buffer_bytes,
    })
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

async fn send_handshake_error(framed: &mut FramedStream, error: &Error) {
    let diagnostic = HandshakeError::from_error(error);
    if let Ok(frame) = diagnostic.to_frame() {
        let _ = time::timeout(Duration::from_secs(2), framed.write_frame(&frame)).await;
    }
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

fn send_outbound(
    tx: &mpsc::UnboundedSender<Outbound>,
    frame_type: FrameType,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
) -> bool {
    tx.unbounded_send(Outbound::Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
    .is_ok()
}

async fn write_outbound(
    write: &mut FramedWrite,
    seal: &mut SessionWrite,
    outbound: Outbound,
) -> bool {
    match outbound {
        Outbound::Frame {
            frame_type,
            flags,
            stream_id,
            payload,
        } => match seal.seal(frame_type, flags, stream_id, &payload) {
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
    mut seal: SessionWrite,
    mut rx: mpsc::UnboundedReceiver<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
) {
    loop {
        // 先创建 notified future 再检查条件：若通知发生在检查之后、select
        // 创建 future 之前，generation 也已变化，future 会立即就绪。
        let notified = notify.notified();
        // 先排空已入队的帧（例如 GoAway），再真正关闭。
        if closed.load(Ordering::Relaxed) {
            while let Ok(outbound) = rx.try_recv() {
                if !write_outbound(&mut write, &mut seal, outbound).await {
                    break;
                }
            }
            break;
        }
        select_biased! {
            _ = notified.fuse() => {}
            message = rx.recv().fuse() => {
                match message {
                    Ok(outbound) => {
                        if !write_outbound(&mut write, &mut seal, outbound).await {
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

#[allow(clippy::too_many_arguments)]
async fn handle_control(
    app: Arc<App>,
    mut read: FramedRead,
    mut open: SessionRead,
    tx: mpsc::UnboundedSender<Outbound>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    token: Arc<Token>,
    _identity: Arc<Identity>,
    first: Frame,
    peer: SocketAddr,
    local: SocketAddr,
    _max_frame: u32,
    buffer_bytes: u32,
    transport: Transport,
) -> Result<()> {
    let mut session: Option<Arc<Session>> = None;
    let mut registered: HashSet<(String, String)> = HashSet::new();

    // 控制连接首帧必须是 Register（handle_connection 已分发），先处理它。
    let register = match Register::decode(first.payload()) {
        Ok(register) => register,
        Err(error) => {
            send_goaway(&tx, GoAwayCode::ProtocolError, &error.to_string());
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("非法 Register：{error}"));
        }
    };
    let ack = register_batch(
        &app,
        &token,
        &mut session,
        &mut registered,
        &register,
        buffer_bytes,
        transport,
    );
    if let Ok(frame) = ack.to_frame()
        && !send_outbound(&tx, frame.frame_type(), 0, 0, frame.payload().to_vec())
    {
        closed.store(true, Ordering::Relaxed);
        notify.notify_waiters();
        return Ok(());
    }
    if let Some(session) = &session {
        println!(
            "客户端 {} 注册完成，session={}，tunnels={}，来自 {peer} -> {local}",
            token.client_id,
            session.id,
            registered.len()
        );
    }

    let mut ping = time::interval(CONTROL_PING);
    let mut last_rx = Instant::now();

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
        let notified = notify.notified();
        if !read_pending {
            if req_tx.unbounded_send(()).is_err() {
                break;
            }
            read_pending = true;
        }
        select_biased! {
            frame = frame_rx.recv().fuse() => {
                read_pending = false;
                let frame = match frame {
                    Ok(Ok(frame)) => frame,
                    Ok(Err(Error::PeerClosed)) => break,
                    Ok(Err(error)) => {
                        eprintln!("控制连接 {peer} 读取失败：{error}");
                        break;
                    }
                    Err(_) => break,
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::Register => {
                        let register = match Register::decode(frame.payload()) {
                            Ok(register) => register,
                            Err(error) => {
                                send_goaway(&tx, GoAwayCode::ProtocolError, &error.to_string());
                                break;
                            }
                        };
                        let ack = register_batch(
                            &app,
                            &token,
                            &mut session,
                            &mut registered,
                            &register,
                            buffer_bytes,
                            transport,
                        );
                        if let Ok(frame) = ack.to_frame()
                            && !send_outbound(&tx, frame.frame_type(), 0, 0, frame.payload().to_vec())
                        {
                            break;
                        }
                    }
                    FrameType::Ping => {
                        if let Ok(ping) = Ping::decode(frame.payload())
                            && let Ok(frame) = ping.to_frame(FrameType::Pong)
                        {
                            send_outbound(&tx, frame.frame_type(), 0, 0, frame.payload().to_vec());
                        }
                    }
                    FrameType::Pong => {}
                    FrameType::GoAway => break,
                    other => {
                        send_goaway(
                            &tx,
                            GoAwayCode::ProtocolError,
                            &format!("控制连接不允许 {other:?}"),
                        );
                        break;
                    }
                }
            }
            _ = notified.fuse() => break,
            _ = ping.tick().fuse() => {
                if last_rx.elapsed() > CONTROL_IDLE {
                    break;
                }
                let token = fastrand_u64(&app);
                let ping = Ping { token };
                if let Ok(frame) = ping.to_frame(FrameType::Ping)
                    && !send_outbound(&tx, frame.frame_type(), 0, 0, frame.payload().to_vec())
                {
                    break;
                }
            }
        }
    }

    drop(reader);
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
    buffer_bytes: u32,
    transport: Transport,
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
        } else if let Some(tunnel) = app
            .config
            .tunnel(&token.client_id, &entry.user, &entry.name)
        {
            if entry.proto != tunnel.proto {
                Status::BadProto
            } else if entry.remote_port != 0 && entry.remote_port != tunnel.remote_port {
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

    // QUIC 每条数据连接 = 一条 QUIC 连接 + 一次 TLS/应用层握手，因此把池上限
    // 收敛到 16，与 Tokio 版一致（不能只靠 RegisterAck 下发给客户端）。
    let max_data_connections = if matches!(transport, Transport::Quic) {
        app.config.max_data_connections_per_client.min(16)
    } else {
        app.config.max_data_connections_per_client
    };
    if session.is_none() && entries.iter().any(|entry| entry.status.is_ok()) {
        *session = Some(app.create_session(&token.client_id, buffer_bytes, max_data_connections));
    }

    let (session_id, attach_token, max_data_connections) = match session {
        Some(session) => (
            session.id,
            session.attach_token,
            session.max_data_connections,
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

fn send_goaway(tx: &mpsc::UnboundedSender<Outbound>, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        send_outbound(tx, frame.frame_type(), 0, 0, frame.payload().to_vec());
    }
}

fn send_connection_goaway(connection: &DataConnection, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        connection.try_send(FrameType::GoAway, 0, frame.payload().to_vec());
    }
}

/// 优雅关闭：向每个活跃会话的数据连接发送 `GoAway{normal}`，让客户端尽早
/// 知晓服务端下线并按退避重连。best-effort：发送通道满时丢弃。
fn notify_sessions_goaway(app: &App) {
    let sessions: Vec<Arc<Session>> = app
        .sessions
        .lock()
        .expect("sessions 锁")
        .values()
        .cloned()
        .collect();
    for session in sessions {
        let connections = session.data.lock().expect("data 锁").connections.clone();
        for connection in connections {
            send_connection_goaway(&connection, GoAwayCode::Normal, "服务端优雅关闭");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_data(
    app: Arc<App>,
    read: FramedRead,
    open: SessionRead,
    tx: mpsc::UnboundedSender<Outbound>,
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
            app.limiter.record_failure(peer.ip());
            send_goaway(&tx, GoAwayCode::AuthFailed, &error.to_string());
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("非法 Attach：{error}"));
        }
    };

    let Some(session) = app.session(attach.session_id) else {
        app.limiter.record_failure(peer.ip());
        send_goaway(&tx, GoAwayCode::AuthFailed, "session 不存在");
        closed.store(true, Ordering::Relaxed);
        notify.notify_waiters();
        return Err(anyhow::anyhow!("Attach 的 session 不存在"));
    };
    if session.closed.load(Ordering::Relaxed)
        || session.client_id != token.client_id
        || !constant_time_eq(&session.attach_token, &attach.attach_token)
    {
        app.limiter.record_failure(peer.ip());
        send_goaway(&tx, GoAwayCode::AuthFailed, "Attach 凭证无效");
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
        recv_connection: Mutex::new(connection_window),
        connection_recv_initial: connection_window,
        stream_recv_initial: stream_window,
        admission: session.admission.clone(),
        admission_notify: session.admission_notify.clone(),
    });
    match session.add_data(connection.clone()) {
        AttachOutcome::Ok => {}
        AttachOutcome::Closed => {
            app.limiter.record_failure(peer.ip());
            send_goaway(&tx, GoAwayCode::AuthFailed, "session 已关闭");
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("Attach 的 session 已关闭"));
        }
        AttachOutcome::Full => {
            send_goaway(&tx, GoAwayCode::Overload, "数据连接数已达上限");
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("Attach 超过并发上限"));
        }
    }
    println!(
        "客户端 {} session={} conn={} 数据连接已绑定，来自 {peer}",
        token.client_id, session.id, connection.id
    );

    let result = data_loop(&connection, read, open)
        .await
        .with_context(|| format!("conn={} 数据连接结束", connection.id));

    connection.mark_closed();
    connection.close_streams();
    session.remove_data(connection.id);
    println!(
        "客户端 {} session={} conn={} 数据连接已释放（当前占用 {} B）",
        token.client_id,
        session.id,
        connection.id,
        connection.admission.used()
    );
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    result?;
    Ok(())
}

async fn data_loop(
    connection: &Arc<DataConnection>,
    read: FramedRead,
    open: SessionRead,
) -> CoreResult<()> {
    let mut ping = time::interval(CONTROL_PING);
    let mut last_rx = Instant::now();
    // `GoAway{scale_down}` 的排空截止时间：不能在该帧分支里阻塞等待，
    // 否则帧循环停止读取，已有流的 Close/Data/WindowUpdate 永远无法处理，
    // 排空必然拖满 30 s 后把在途流一并掐断。改为记录截止时间，由循环的
    // 独立分支在「活跃流清零或截止时间到」时退出。
    let mut drain_deadline: Option<Instant> = None;

    // 专用帧读取任务：读取 future 由本任务持有，不会在 select! 中被取消
    // （compio 提交的 op 被 drop 时会取消，可能丢失已就绪的帧）。每读完一帧
    // 才请求下一帧，保持准入背压：处理方等待配额时不会再读入新帧。
    let (req_tx, mut req_rx) = mpsc::unbounded::<()>();
    let (frame_tx, mut frame_rx) = mpsc::unbounded::<CoreResult<Frame>>();
    let mut read = read;
    let mut open = open;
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

    loop {
        let closed_notified = connection.notify.notified();
        if !read_pending {
            if req_tx.unbounded_send(()).is_err() {
                return Ok(());
            }
            read_pending = true;
        }
        select_biased! {
            _ = closed_notified.fuse() => return Ok(()),
            _ = drain_until(connection, drain_deadline).fuse() => return Ok(()),
            _ = ping.tick().fuse() => {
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
            frame = frame_rx.recv().fuse() => {
                read_pending = false;
                let Ok(Ok(frame)) = frame else {
                    return Ok(());
                };
                last_rx = Instant::now();
                match frame.frame_type() {
                    FrameType::OpenAck => {
                        let ack = OpenAck::decode(frame.payload())?;
                        if let Some(tx) = connection.stream_tx(frame.stream_id()) {
                            let _ = tx.unbounded_send(StreamEvent::OpenAck(ack.status));
                        }
                    }
                    FrameType::Data => {
                        let stream_id = frame.stream_id();
                        match connection.consume_receive(stream_id, frame.payload().len() as u32) {
                            // 迟到 Data（流已关闭/移除）：丢弃，不因此杀死整条连接。
                            Ok(false) => continue,
                            Ok(true) => {}
                            Err(error) => {
                                send_connection_goaway(connection, GoAwayCode::ProtocolError, &error.to_string());
                                return Err(error);
                            }
                        }
                        let lease = connection
                            .acquire_admission(stream_id, frame.payload().len() as u32)
                            .await;
                        if let Some(tx) = connection.stream_tx(stream_id)
                            && tx
                                .unbounded_send(StreamEvent::Data {
                                    bytes: frame.payload().to_vec(),
                                    lease,
                                })
                                .is_err()
                        {
                            connection.remove_stream(stream_id);
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            if let Err(error) = connection.grant_connection(delta) {
                                send_connection_goaway(connection, GoAwayCode::ProtocolError, "连接窗口超过上限");
                                return Err(error);
                            }
                        } else if let Some(tx) = connection.stream_tx(frame.stream_id()) {
                            let _ = tx.unbounded_send(StreamEvent::WindowUpdate(delta));
                        }
                    }
                    FrameType::Close => {
                        let close = Close::decode(frame.payload())?;
                        let tx = {
                            let mut streams = connection.streams.lock().expect("streams 锁");
                            if close.is_rst() {
                                streams.remove(&frame.stream_id()).map(|slot| slot.tx)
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
                            connection.try_send(FrameType::Pong, 0, pong.payload().to_vec());
                        }
                    }
                    FrameType::Pong => {}
                    FrameType::GoAway => {
                        let goaway = srcp_core::session::GoAway::decode(frame.payload())?;
                        if goaway.code == GoAwayCode::ScaleDown {
                            connection.draining.store(true, Ordering::Relaxed);
                            if connection.active_streams() == 0 {
                                return Ok(());
                            }
                            drain_deadline = Some(Instant::now() + DRAIN_AFTER_SCALE_DOWN);
                            continue;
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

/// `GoAway{scale_down}` 后的排空等待：活跃流全部结束即返回，最迟等到
/// `deadline`（30 s）。`None` 时永久挂起，让循环继续正常收发帧。
async fn drain_until(connection: &DataConnection, deadline: Option<Instant>) {
    let Some(deadline) = deadline else {
        futures_util::future::pending::<()>().await;
        return;
    };
    loop {
        if connection.active_streams() == 0 {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        // 轮询而非依赖单个通知：避免错过「检查之后、等待之前」的移除通知。
        let slice = (deadline - now).min(Duration::from_millis(50));
        time::sleep(slice).await;
    }
}

/// 访客 socket 的读取请求与结果。
enum VisitorChunk {
    Data(Vec<u8>),
    Eof,
    Err,
}

/// 访客 socket 的写入命令。
enum VisitorWrite {
    Data { bytes: Vec<u8>, lease: BudgetLease },
    Shutdown,
}

#[allow(clippy::too_many_arguments)]
async fn handle_visitor(
    _app: Arc<App>,
    session: Arc<Session>,
    tunnel: Arc<Tunnel>,
    stream: Stream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    dst_override: Option<SocketAddr>,
) -> Result<()> {
    let Some(connection) = session.choose_data() else {
        drop(stream);
        return Ok(());
    };
    // 入口 PP 解析到 destination 时优先使用（与 Tokio 一致）；否则取
    // accepted 的本地地址，最后回退到隧道配置。
    let dst_addr = dst_override
        .or(Some(stream.local_addr()))
        .or(local)
        .unwrap_or_else(|| SocketAddr::new(tunnel.bind, tunnel.remote_port));
    let (tx, mut rx) = mpsc::unbounded::<StreamEvent>();
    let Some(stream_id) = connection.allocate(tx, Proto::Tcp) else {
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
    if !connection.send(FrameType::Open, stream_id, open.encode()?) {
        connection.remove_stream(stream_id);
        return Ok(());
    }

    let first = time::timeout(OPEN_TIMEOUT, rx.recv()).await;
    match first {
        Ok(Ok(StreamEvent::OpenAck(Status::Ok))) => {}
        Ok(Ok(StreamEvent::OpenAck(status))) => {
            connection.send(
                FrameType::Close,
                stream_id,
                Close::rst(status).encode().to_vec(),
            );
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(Ok(StreamEvent::Close(_))) => {
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(Ok(_)) => {
            connection.send(
                FrameType::Close,
                stream_id,
                Close::rst(Status::ProtocolError).encode().to_vec(),
            );
            connection.remove_stream(stream_id);
            return Ok(());
        }
        Ok(Err(_)) | Err(_) => {
            connection.send(
                FrameType::Close,
                stream_id,
                Close::rst(Status::TargetTimeout).encode().to_vec(),
            );
            connection.remove_stream(stream_id);
            return Ok(());
        }
    }

    let (mut visitor_read, mut visitor_write) = stream.into_split();
    let (req_tx, mut req_rx) = mpsc::unbounded::<usize>();
    let (chunk_tx, mut chunk_rx) = mpsc::unbounded::<VisitorChunk>();
    let (write_tx, mut write_rx) = mpsc::unbounded::<VisitorWrite>();

    // 专用 reader 任务：只有中继按当前流控额度（流/连接窗口与 max_frame）
    // 发出读取请求时才读访客 socket。读取 future 由本任务持有，不会随
    // select! 其它分支获胜被取消，规避 compio 提交的 op 被 drop 时取消
    // 而丢失已就绪数据的问题；每次读取大小受额度约束，因此不会超发数据帧。
    let reader = spawn_connection(async move {
        while let Ok(limit) = req_rx.recv().await {
            let buf = vec![0u8; limit];
            let compio::BufResult(io_result, buf) = visitor_read.read(buf).await;
            let (chunk, stop) = match io_result {
                Ok(0) => (VisitorChunk::Eof, true),
                Ok(n) => (VisitorChunk::Data(buf[..n].to_vec()), false),
                Err(_) => (VisitorChunk::Err, true),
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

    // 专用 writer 任务：把收到的数据顺序写入访客 socket。中继循环因此不再
    // 阻塞在 socket 写上，避免「中继忙着写访客、访客侧又阻塞在写」的双向
    // 背压死锁。写完并释放准入 lease 后再归还接收信用。
    // writer 写失败时立即通知中继，避免继续读取访客并静默丢数据或滞留到空闲超时。
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_notify = Arc::new(Notify::new());
    let writer_failed_flag = writer_failed.clone();
    let writer_notify_flag = writer_notify.clone();
    let writer_data = connection.clone();
    let writer = spawn_connection(async move {
        while let Ok(command) = write_rx.recv().await {
            match command {
                VisitorWrite::Data { bytes, lease } => {
                    if let Err(error) = visitor_write.write_all(bytes).await.0 {
                        eprintln!("conn={} 写访客失败：{error}", writer_data.id);
                        writer_failed_flag.store(true, Ordering::Relaxed);
                        writer_notify_flag.notify_waiters();
                        break;
                    }
                    drop(lease);
                }
                VisitorWrite::Shutdown => {
                    let _ = visitor_write.shutdown().await;
                    break;
                }
            }
        }
    });

    let mut send_credits = connection.stream_window;
    let mut local_done = false;
    let mut remote_done = false;
    let mut reset = false;
    let mut remote_rst = false;
    let mut close_status = Status::Canceled;
    let mut last_activity = Instant::now();
    let mut read_pending = false;
    // 已从访客读到、但因连接窗口被其它流占用而暂未发出的数据。保留它并暂停
    // 新的读取（不超发），等 window_notify 唤醒后重试，而不是误重置流。
    let mut pending: Option<Vec<u8>> = None;

    loop {
        let closed_notified = connection.notify.notified();
        let window_notified = connection.window_notify.notified();
        let writer_notified = writer_notify.notified();
        if local_done && remote_done {
            break;
        }
        if writer_failed.load(Ordering::Relaxed) {
            reset = true;
            break;
        }
        if connection.closed.load(Ordering::Relaxed) {
            reset = true;
            break;
        }
        if let Some(bytes) = pending.take() {
            let n = bytes.len() as u32;
            if connection.try_take_connection(n) {
                send_credits = send_credits.saturating_sub(n);
                if !connection.send(FrameType::Data, stream_id, bytes) {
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
                    .min(connection.connection_available())
                    .min(connection.max_frame),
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
                    Ok(VisitorChunk::Data(bytes)) => {
                        last_activity = Instant::now();
                        let n = bytes.len() as u32;
                        if connection.try_take_connection(n) {
                            send_credits = send_credits.saturating_sub(n);
                            if !connection.send(FrameType::Data, stream_id, bytes) {
                                reset = true;
                                break;
                            }
                        } else {
                            // 连接窗口被其它流暂时占用：先存下数据，等窗口归还
                            // 后重试；保留数据块不会超出已读取的额度。
                            pending = Some(bytes);
                        }
                    }
                    Ok(VisitorChunk::Eof) => {
                        last_activity = Instant::now();
                        local_done = true;
                        connection.send(FrameType::Close, stream_id, Close::fin().encode().to_vec());
                    }
                    Ok(VisitorChunk::Err) | Err(_) => {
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
                            .unbounded_send(VisitorWrite::Data { bytes, lease })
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
                                    connection.id
                                );
                                send_connection_goaway(
                                    &connection,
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
                        let _ = write_tx.unbounded_send(VisitorWrite::Shutdown);
                    }
                    Ok(StreamEvent::OpenAck(_)) => {}
                    Ok(StreamEvent::Closed) | Err(_) => {
                        reset = true;
                        break;
                    }
                }
            }
        }
    }

    // 关闭写入通道并等待 writer 排空；正常路径先等排空再释放读任务，避免
    // 最后几块数据在 drop(writer) 时被取消丢失。异常路径直接取消即可。
    drop(write_tx);
    drop(reader);
    if reset {
        drop(writer);
    } else {
        let _ = writer.await;
    }
    if reset && !local_done && !remote_rst {
        connection.send(
            FrameType::Close,
            stream_id,
            Close::rst(close_status).encode().to_vec(),
        );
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

    use std::io::{self, Read, Write};
    use std::net::TcpStream as StdTcpStream;

    use srcp_core::crypto::{IdentityKey, PublicKey, TokenSecret};
    use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, STREAM_WINDOW};
    use srcp_core::frame::{FrameDecoder, HEADER_LEN};
    use srcp_core::handshake::{ClientConfig, ClientHandshake};
    use srcp_core::session::RegisterEntry;
    use srcp_transport::{QuicClientOptions, QuicConnector, bind_quic_server};

    use crate::trust::TrustedProxies;

    struct HandshakeFixture {
        app: Arc<App>,
        identity: Arc<Identity>,
        token: Arc<Token>,
        allowed: Arc<HashSet<[u8; 16]>>,
    }

    fn handshake_app() -> HandshakeFixture {
        let rng = SystemRandom::new();
        let (key, _) = IdentityKey::generate(&rng).expect("生成身份");
        let public = *key.public();
        let secret = TokenSecret::new(vec![0x5au8; 32]).expect("生成 token 秘密");
        let identity = Arc::new(Identity {
            id: "test-identity".to_owned(),
            key,
            public,
            listen_tcp: None,
            listen_kcp: None,
            listen_quic: None,
            cert: None,
        });
        let token = Arc::new(Token {
            client_id: "test-client".to_owned(),
            identity: identity.id.clone(),
            secret: secret.clone(),
            users: Vec::new(),
            enabled: true,
            token_id: secret.token_id(),
        });
        let mut allowed = HashSet::new();
        allowed.insert(public.key_id());
        let app = Arc::new(App::new(Config {
            public_listen: "127.0.0.1".parse().expect("回环地址"),
            identities: vec![identity.clone()],
            tokens: vec![token.clone()],
            tunnels: Vec::new(),
            max_data_connections_per_client: 1,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            max_client_buffer_bytes: DEFAULT_BUFFER_BYTES,
            trusted_proxies: TrustedProxies::default(),
            kcp: srcp_transport::KcpOptions::default(),
            kcp_cookie: true,
            kcp_cookie_ttl: Duration::from_secs(30),
        }));
        HandshakeFixture {
            app,
            identity,
            token,
            allowed: Arc::new(allowed),
        }
    }

    fn client_config(public_key: PublicKey, token: &TokenSecret) -> ClientConfig {
        ClientConfig {
            public_key,
            token: token.clone(),
            transport: Transport::Tcp,
            caps: Caps::from_bits(caps::ZSTD),
            required_caps: Caps::NONE,
            suites: vec![AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305],
            max_frame: 16 * 1024,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
        }
    }

    /// 最小回环客户端：在独立 std 线程中用阻塞 std TcpStream 与 Compio
    /// 服务端经真实 TCP 完成握手帧交互。
    struct LoopbackClient {
        stream: StdTcpStream,
        decoder: FrameDecoder,
    }

    impl LoopbackClient {
        fn connect(address: SocketAddr) -> Self {
            let stream = StdTcpStream::connect(address).expect("连接回环");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("设置读超时");
            Self {
                stream,
                decoder: FrameDecoder::new(),
            }
        }

        fn write_frame(&mut self, frame: &Frame) {
            self.stream.write_all(&frame.encode()).expect("写帧");
        }

        fn write_tampered_auth(&mut self, frame: &Frame) {
            let mut wire = frame.encode();
            wire[HEADER_LEN] ^= 1;
            self.stream.write_all(&wire).expect("写篡改 Auth");
        }

        fn read_frame(&mut self) -> io::Result<Frame> {
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(frame) = self
                    .decoder
                    .next(MAX_HANDSHAKE_PAYLOAD as u32)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                {
                    return Ok(frame);
                }
                let read = self.stream.read(&mut chunk)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "对端在帧边界前关闭连接",
                    ));
                }
                self.decoder.push(&chunk[..read]);
            }
        }
    }

    fn spawn_client<F>(address: SocketAddr, work: F) -> std::thread::JoinHandle<()>
    where
        F: FnOnce(LoopbackClient) + Send + 'static,
    {
        std::thread::spawn(move || work(LoopbackClient::connect(address)))
    }

    /// 回归保护：Compio 服务端握手成功路径在真实回环 TCP 上完整走通。
    #[test]
    fn compio_handshake_over_loopback_tcp_succeeds() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定回环端口");
            let address = listener.local_addr().expect("监听地址");
            let identity = fixture.identity.clone();
            let token = fixture.token.clone();
            let client = spawn_client(address, move |mut client| {
                let rng = SystemRandom::new();
                let mut handshake =
                    ClientHandshake::new(client_config(identity.public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello);
                let ack = client.read_frame().expect("读取 HelloAck");
                let auth = handshake.on_hello_ack(&ack).expect("Auth");
                client.write_frame(&auth);
                let auth_ack = client.read_frame().expect("读取 AuthAck");
                let established = handshake.on_auth_ack(&auth_ack).expect("客户端完成");
                assert!(established.session_keys.is_some());
                assert_eq!(established.max_frame, 16 * 1024);
            });
            let (stream, peer) = accept(&listener).await.expect("接受连接");
            let mut framed = FramedStream::new(stream);
            let link =
                server_handshake(&fixture.app, &mut framed, &fixture.allowed, Transport::Tcp)
                    .await
                    .unwrap_or_else(|failure| panic!("握手应成功：{}", failure.error));
            assert_eq!(link.identity.id, fixture.identity.id);
            assert_eq!(link.token.client_id, fixture.token.client_id);
            assert_eq!(link.stream_window, STREAM_WINDOW);
            assert_eq!(link.connection_window, CONNECTION_WINDOW);
            assert_eq!(link.buffer_bytes, DEFAULT_BUFFER_BYTES);
            let _ = peer;
            client.join().expect("客户端线程不应 panic");
        });
    }

    /// 回归（接线层）：篡改 `Auth` 的客户端经真实 `handle_connection` 路径
    /// 必须被记一次失败并只收到一个 `HandshakeError` 诊断帧；这覆盖
    /// `mac_verified` 分支的限速记账接线，避免只测 `server_handshake` 而漏掉
    /// 接线回归。
    #[test]
    fn compio_handle_connection_records_post_mac_failure_and_replies_once() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定回环端口");
            let address = listener.local_addr().expect("监听地址");
            let identity = fixture.identity.clone();
            let token = fixture.token.clone();
            let client = spawn_client(address, move |mut client| {
                let rng = SystemRandom::new();
                let mut handshake =
                    ClientHandshake::new(client_config(identity.public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello);
                let ack = client.read_frame().expect("读取 HelloAck");
                let auth = handshake.on_hello_ack(&ack).expect("Auth");
                client.write_tampered_auth(&auth);
                let error_frame = client.read_frame().expect("应收到 HandshakeError");
                assert_eq!(error_frame.frame_type(), FrameType::HandshakeError);
                let diagnostic =
                    HandshakeError::decode(error_frame.payload()).expect("解码 HandshakeError");
                assert_eq!(diagnostic.status, Status::BadMac);
                // 只应收到一个诊断帧，随后连接关闭（EOF）。
                let error = client.read_frame().expect_err("回应后应关闭连接");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            });
            let (stream, peer) = accept(&listener).await.expect("接受连接");
            let app = fixture.app.clone();
            let allowed = fixture.allowed.clone();
            let task =
                spawn_connection(async move { handle_connection(app, stream, allowed).await });
            let result = time::timeout(Duration::from_secs(5), task)
                .await
                .expect("handle_connection 应结束")
                .expect("任务不应被取消");
            assert!(result.is_err(), "篡改 Auth 的握手必须失败");
            client.join().expect("客户端线程不应 panic");
            assert!(
                fixture.app.limiter.failure_recorded(peer.ip()),
                "经 handle_connection 的 MAC 失败必须记账"
            );
            // 未达到封禁阈值：只记一次失败。
            assert!(!fixture.app.limiter.is_blocked(peer.ip()));
        });
    }

    /// 回归（接线层）：未知 identity 的预认证失败经 `handle_connection` 不记账、
    /// 不回应（客户端读到 EOF）。
    #[test]
    fn compio_handle_connection_does_not_record_pre_mac_failure() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定回环端口");
            let address = listener.local_addr().expect("监听地址");
            let rng = SystemRandom::new();
            let (other_key, _) = IdentityKey::generate(&rng).expect("生成另一个身份");
            let other_public = *other_key.public();
            let token = fixture.token.clone();
            let client = spawn_client(address, move |mut client| {
                let mut handshake =
                    ClientHandshake::new(client_config(other_public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello);
                let error = client.read_frame().expect_err("预认证失败不应收到回应帧");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            });
            let (stream, peer) = accept(&listener).await.expect("接受连接");
            let app = fixture.app.clone();
            let allowed = fixture.allowed.clone();
            let task =
                spawn_connection(async move { handle_connection(app, stream, allowed).await });
            let result = time::timeout(Duration::from_secs(5), task)
                .await
                .expect("handle_connection 应结束")
                .expect("任务不应被取消");
            assert!(result.is_err(), "未知 identity 必须握手失败");
            client.join().expect("客户端线程不应 panic");
            assert!(
                !fixture.app.limiter.failure_recorded(peer.ip()),
                "预认证失败不记账"
            );
        });
    }

    /// 预认证失败（未知 identity）：不记账、不回应，客户端读到 EOF。
    #[test]
    fn compio_pre_mac_failure_does_not_record_or_echo() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定回环端口");
            let address = listener.local_addr().expect("监听地址");
            let rng = SystemRandom::new();
            let (other_key, _) = IdentityKey::generate(&rng).expect("生成另一个身份");
            let other_public = *other_key.public();
            let token = fixture.token.clone();
            let client = spawn_client(address, move |mut client| {
                let mut handshake =
                    ClientHandshake::new(client_config(other_public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello);
                // 不回应：客户端只能读到连接关闭（EOF）。
                let error = client.read_frame().expect_err("不应收到回应帧");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            });
            let (stream, peer) = accept(&listener).await.expect("接受连接");
            let mut framed = FramedStream::new(stream);
            let failure =
                server_handshake(&fixture.app, &mut framed, &fixture.allowed, Transport::Tcp)
                    .await
                    .err()
                    .expect("未知身份应失败");
            assert!(!failure.mac_verified, "未知身份是 MAC 之前的失败");
            assert_eq!(failure.error, Error::UnknownIdentity);
            assert!(!fixture.app.limiter.failure_recorded(peer.ip()));
            drop(framed);
            client.join().expect("客户端线程不应 panic");
        });
    }

    /// MAC 之后的失败（篡改 Auth）：记一次失败，并单发一个 HandshakeError 诊断帧。
    #[test]
    fn compio_post_mac_failure_records_and_sends_single_error_frame() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定回环端口");
            let address = listener.local_addr().expect("监听地址");
            let identity = fixture.identity.clone();
            let token = fixture.token.clone();
            let client = spawn_client(address, move |mut client| {
                let rng = SystemRandom::new();
                let mut handshake =
                    ClientHandshake::new(client_config(identity.public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello);
                let ack = client.read_frame().expect("读取 HelloAck");
                let auth = handshake.on_hello_ack(&ack).expect("Auth");
                client.write_tampered_auth(&auth);
                let error_frame = client.read_frame().expect("应收到 HandshakeError");
                assert_eq!(error_frame.frame_type(), FrameType::HandshakeError);
                let diagnostic =
                    HandshakeError::decode(error_frame.payload()).expect("解码 HandshakeError");
                assert_eq!(diagnostic.status, Status::BadMac);
            });
            let (stream, peer) = accept(&listener).await.expect("接受连接");
            let mut framed = FramedStream::new(stream);
            let failure =
                server_handshake(&fixture.app, &mut framed, &fixture.allowed, Transport::Tcp)
                    .await
                    .err()
                    .expect("篡改 Auth 必须失败");
            assert!(failure.mac_verified, "BadMac 是 MAC 之后的失败");
            fixture.app.limiter.record_failure(peer.ip());
            send_handshake_error(&mut framed, &failure.error).await;
            assert!(fixture.app.limiter.failure_recorded(peer.ip()));
            assert!(!fixture.app.limiter.is_blocked(peer.ip()));
            drop(framed);
            client.join().expect("客户端线程不应 panic");
        });
    }

    fn shutdown_app() -> Arc<App> {
        let config = Config {
            public_listen: "127.0.0.1".parse().expect("回环地址"),
            identities: Vec::new(),
            tokens: Vec::new(),
            tunnels: Vec::new(),
            max_data_connections_per_client: 1,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            max_client_buffer_bytes: DEFAULT_BUFFER_BYTES,
            trusted_proxies: TrustedProxies::default(),
            kcp: srcp_transport::KcpOptions::default(),
            kcp_cookie: true,
            kcp_cookie_ttl: Duration::from_secs(30),
        };
        Arc::new(App::new(config))
    }

    /// 优雅关闭（与 Tokio 的 `control_listener_stops_on_shutdown` 对应）：
    /// 停止信号后两个监听循环都必须退出，不再接受新连接。
    #[test]
    fn compio_listeners_stop_on_shutdown() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let app = shutdown_app();
            let control = Listener::bind("127.0.0.1:0").await.expect("绑定控制端口");
            let tunnel = Listener::bind("127.0.0.1:0").await.expect("绑定隧道端口");
            let allowed: Arc<HashSet<[u8; 16]>> = Arc::new(HashSet::new());
            let tunnel_config = Arc::new(crate::config::Tunnel {
                client_id: "client".to_owned(),
                user: "alice".to_owned(),
                name: "echo".to_owned(),
                proto: Proto::Tcp,
                remote_port: tunnel.local_addr().expect("隧道地址").port(),
                bind: "127.0.0.1".parse().expect("回环地址"),
                proxy_protocol: srcp_proxy::ProxyProtocol::Off,
                proxy_protocol_port: None,
                udp: crate::config::UdpConfig::default(),
            });
            let control_task = spawn_connection({
                let app = app.clone();
                async move { run_control_listener(app, control, allowed).await }
            });
            let tunnel_task = spawn_connection({
                let app = app.clone();
                async move { run_tunnel_listener(app, tunnel_config, tunnel, false).await }
            });
            // 让监听任务进入 accept 分支并登记 shutdown 等待者。
            time::sleep(Duration::from_millis(50)).await;
            app.begin_shutdown();
            for (name, task) in [("控制", control_task), ("隧道", tunnel_task)] {
                time::timeout(Duration::from_secs(5), task)
                    .await
                    .unwrap_or_else(|_| panic!("{name}监听应在收到停止信号后退出"))
                    .expect("监听任务不应被取消");
            }
        });
    }

    /// 优雅关闭（与 Tokio 的 `notify_sessions_goaway_sends_normal_to_data_connections` 对应）：
    /// 每个活跃会话的数据连接都会收到 `GoAway{normal}`。
    #[test]
    fn compio_notify_sessions_goaway_sends_normal_to_data_connections() {
        let app = shutdown_app();
        let (tx, mut rx) = mpsc::unbounded();
        let connection = Arc::new(DataConnection {
            id: 1,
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
            recv_connection: Mutex::new(8 * 1024 * 1024),
            connection_recv_initial: 8 * 1024 * 1024,
            stream_recv_initial: 256 * 1024,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
        });
        let session = app.create_session("client", GIB_32, 1);
        assert!(matches!(session.add_data(connection), AttachOutcome::Ok));

        notify_sessions_goaway(&app);

        let outbound = rx.try_recv().expect("应收到 GoAway 帧");
        match outbound {
            Outbound::Frame {
                frame_type,
                stream_id,
                payload,
                ..
            } => {
                assert_eq!(frame_type, FrameType::GoAway);
                assert_eq!(stream_id, 0);
                let goaway = srcp_core::session::GoAway::decode(&payload).expect("解码 GoAway");
                assert_eq!(goaway.code, GoAwayCode::Normal);
            }
            Outbound::Shutdown => panic!("优雅关闭应发 GoAway 帧而非 Shutdown"),
        }
    }

    const GIB_32: u32 = 32 * 1024 * 1024;

    /// 构造一份带 1 个已授权 TCP 隧道的最小 App，用于 `register_batch` 回归。
    fn register_app(max_data_connections: u16) -> (Arc<App>, Arc<Token>) {
        let rng = SystemRandom::new();
        let (key, _) = IdentityKey::generate(&rng).expect("生成身份");
        let public = *key.public();
        let secret = TokenSecret::new(vec![0x5au8; 32]).expect("生成 token 秘密");
        let identity = Arc::new(Identity {
            id: "test-identity".to_owned(),
            key,
            public,
            listen_tcp: None,
            listen_kcp: None,
            listen_quic: None,
            cert: None,
        });
        let token = Arc::new(Token {
            client_id: "test-client".to_owned(),
            identity: identity.id.clone(),
            secret: secret.clone(),
            users: vec!["alice".to_owned()],
            enabled: true,
            token_id: secret.token_id(),
        });
        let tunnel = Tunnel {
            client_id: "test-client".to_owned(),
            user: "alice".to_owned(),
            name: "echo".to_owned(),
            proto: Proto::Tcp,
            remote_port: 18080,
            bind: "127.0.0.1".parse().expect("回环地址"),
            proxy_protocol: srcp_proxy::ProxyProtocol::Off,
            proxy_protocol_port: None,
            udp: crate::config::UdpConfig::default(),
        };
        let app = Arc::new(App::new(Config {
            public_listen: "127.0.0.1".parse().expect("回环地址"),
            identities: vec![identity],
            tokens: vec![token.clone()],
            tunnels: vec![tunnel],
            max_data_connections_per_client: max_data_connections,
            stream_window: STREAM_WINDOW,
            connection_window: CONNECTION_WINDOW,
            max_client_buffer_bytes: DEFAULT_BUFFER_BYTES,
            trusted_proxies: TrustedProxies::default(),
            kcp: srcp_transport::KcpOptions::default(),
            kcp_cookie: true,
            kcp_cookie_ttl: Duration::from_secs(30),
        }));
        (app, token)
    }

    /// 回归：QUIC 控制连接注册时数据连接池上限必须收敛到 16（与 Tokio 版
    /// 一致），TCP 保持配置值；低于 16 的配置不被放大。
    #[test]
    fn register_batch_caps_data_connections_for_quic() {
        let register = Register {
            entries: vec![RegisterEntry {
                user: "alice".to_owned(),
                name: "echo".to_owned(),
                proto: Proto::Tcp,
                remote_port: 0,
            }],
        };
        let mut session = None;
        let mut registered = HashSet::new();

        let (app, token) = register_app(64);
        let ack = register_batch(
            &app,
            &token,
            &mut session,
            &mut registered,
            &register,
            GIB_32,
            Transport::Tcp,
        );
        assert!(ack.status.is_ok(), "TCP 注册应成功：{:?}", ack.status);
        assert_eq!(ack.max_data_connections, 64, "TCP 保持配置值");
        assert_eq!(
            session.as_ref().map(|session| session.max_data_connections),
            Some(64)
        );

        let (app, token) = register_app(64);
        let mut session = None;
        let mut registered = HashSet::new();
        let ack = register_batch(
            &app,
            &token,
            &mut session,
            &mut registered,
            &register,
            GIB_32,
            Transport::Quic,
        );
        assert!(ack.status.is_ok(), "QUIC 注册应成功：{:?}", ack.status);
        assert_eq!(ack.max_data_connections, 16, "QUIC 池上限应收敛到 16");
        assert_eq!(
            session.as_ref().map(|session| session.max_data_connections),
            Some(16),
            "会话内记录的池上限也必须收敛"
        );

        let (app, token) = register_app(8);
        let mut session = None;
        let mut registered = HashSet::new();
        let ack = register_batch(
            &app,
            &token,
            &mut session,
            &mut registered,
            &register,
            GIB_32,
            Transport::Quic,
        );
        assert!(ack.status.is_ok(), "QUIC 注册应成功：{:?}", ack.status);
        assert_eq!(ack.max_data_connections, 8, "低于 16 的配置不应被放大");
    }

    fn test_data_connection(tx: mpsc::UnboundedSender<Outbound>) -> Arc<DataConnection> {
        Arc::new(DataConnection {
            id: 1,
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
            recv_connection: Mutex::new(8 * 1024 * 1024),
            connection_recv_initial: 8 * 1024 * 1024,
            stream_recv_initial: 256 * 1024,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
        })
    }

    fn drain_window_updates(rx: &mut mpsc::UnboundedReceiver<Outbound>) -> Vec<(u32, u32)> {
        let mut updates = Vec::new();
        while let Ok(outbound) = rx.try_recv() {
            if let Outbound::Frame {
                frame_type,
                stream_id,
                payload,
                ..
            } = outbound
                && frame_type == FrameType::WindowUpdate
            {
                updates.push((
                    stream_id,
                    decode_window_update(&payload).expect("解码 WindowUpdate"),
                ));
            }
        }
        updates
    }

    /// 回归：流被重置/丢弃时，已从连接接收窗口扣除的字节必须通过
    /// `BudgetLease::drop` 回填并发 `WindowUpdate`，不能永久泄漏窗口。
    #[test]
    fn dropped_data_lease_restores_receive_window() {
        let (tx, mut rx) = mpsc::unbounded();
        let connection = test_data_connection(tx);
        let (stream_tx, mut stream_rx) = mpsc::unbounded();
        let stream_id = connection
            .allocate(stream_tx, Proto::Tcp)
            .expect("分配 stream_id");

        // 模拟收到 100 KiB 的 Data 帧并占用准入。
        let amount = 100 * 1024u32;
        assert!(
            connection
                .consume_receive(stream_id, amount)
                .expect("窗口足够")
        );
        let lease = connection
            .try_admission(stream_id, amount)
            .expect("准入足够");
        assert_eq!(
            *connection.recv_connection.lock().unwrap(),
            8 * 1024 * 1024 - amount
        );

        // 流被移除（RST/断开）：中继丢弃事件与 lease，lease 析构应回填窗口。
        connection.remove_stream(stream_id);
        drop(lease);
        assert!(
            stream_rx.try_recv().is_err(),
            "移除流后该流的发送端已关闭，事件通道应断开"
        );
        assert_eq!(*connection.recv_connection.lock().unwrap(), 8 * 1024 * 1024);
        assert_eq!(connection.admission.used(), 0, "准入额度同样归还");

        let updates = drain_window_updates(&mut rx);
        let connection_grant: u32 = updates
            .iter()
            .filter(|(id, _)| *id == 0)
            .map(|(_, delta)| *delta)
            .sum();
        assert_eq!(
            connection_grant, amount,
            "连接级接收窗口应回填 {amount} 字节"
        );
        assert!(
            updates.iter().all(|(id, _)| *id != stream_id),
            "流已移除，不再为它回填流级窗口"
        );
    }

    /// 回归：正常写出后释放 lease 同样回填流级与连接级窗口（不能重复回填）。
    #[test]
    fn written_data_lease_restores_stream_and_connection_window_once() {
        let (tx, mut rx) = mpsc::unbounded();
        let connection = test_data_connection(tx);
        let (stream_tx, _stream_rx) = mpsc::unbounded();
        let stream_id = connection
            .allocate(stream_tx, Proto::Tcp)
            .expect("分配 stream_id");
        let amount = 64 * 1024u32;
        assert!(
            connection
                .consume_receive(stream_id, amount)
                .expect("窗口足够")
        );
        let lease = connection
            .try_admission(stream_id, amount)
            .expect("准入足够");
        drop(lease);
        let updates = drain_window_updates(&mut rx);
        assert_eq!(
            updates
                .iter()
                .filter(|(id, _)| *id == stream_id)
                .map(|(_, d)| *d)
                .sum::<u32>(),
            amount
        );
        assert_eq!(
            updates
                .iter()
                .filter(|(id, _)| *id == 0)
                .map(|(_, d)| *d)
                .sum::<u32>(),
            amount
        );
        // 已恢复正常值，重复析构不存在；再取一个新 lease 不应多回填。
        assert_eq!(*connection.recv_connection.lock().unwrap(), 8 * 1024 * 1024);
        assert_eq!(connection.active_streams(), 1);
    }

    /// 回归：收到 `GoAway{scale_down}` 时不阻塞帧循环，已有流完成后立即返回；
    /// 无活跃流时立即返回。
    #[test]
    fn scale_down_drain_waits_for_streams_without_blocking_frame_loop() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let (tx, _rx) = mpsc::unbounded();
            let connection = test_data_connection(tx);
            let (stream_tx, _stream_rx) = mpsc::unbounded();
            let stream_id = connection
                .allocate(stream_tx, Proto::Tcp)
                .expect("分配 stream_id");

            // 活跃流未结束时，drain_until 不应提前返回，但也不能阻塞其它任务。
            let drain_task = spawn_connection({
                let connection = connection.clone();
                let deadline = Instant::now() + Duration::from_secs(30);
                async move { drain_until(&connection, Some(deadline)).await }
            });
            time::sleep(Duration::from_millis(80)).await;
            assert!(!drain_task.is_finished(), "仍有活跃流时不应结束排空");

            // 模拟流在排空期间完成被移除：排空任务应立即（≤ 200 ms）完成，
            // 而不是拖到 30 s 截止时间。
            connection.remove_stream(stream_id);
            time::timeout(Duration::from_millis(500), drain_task)
                .await
                .expect("活跃流清零后应立即完成排空")
                .expect("排空任务不应被取消");

            // 无活跃流时立即完成。
            time::timeout(
                Duration::from_millis(100),
                drain_until(&connection, Some(Instant::now() + Duration::from_secs(30))),
            )
            .await
            .expect("无活跃流应立即完成");
        });
    }

    /// 回归：入口 PP 读取必须使用 `read_exact` 返回的缓冲区（`[u8; N]` 是
    /// Copy，传入值只是副本）；v2/v1 的源/目的地址必须解析正确；非 PROXY
    /// 头与不在 trusted_proxies 中的来源必须拒绝。
    #[test]
    fn compio_read_proxy_header_parses_v2_v1_and_rejects_untrusted() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let listener = Listener::bind("127.0.0.1:0").await.expect("绑定");
            let address = listener.local_addr().expect("地址");
            let trusted = TrustedProxies::parse(&["127.0.0.1/32".to_owned()]).expect("CIDR");

            // v2：198.51.100.23:34567 -> 203.0.113.9:41000
            let v2 = {
                let mut addr = Vec::new();
                addr.extend_from_slice(&[198, 51, 100, 23]);
                addr.extend_from_slice(&[203, 0, 113, 9]);
                addr.extend_from_slice(&34567u16.to_be_bytes());
                addr.extend_from_slice(&41000u16.to_be_bytes());
                let mut header = b"\r\n\r\n\x00\r\nQUIT\n".to_vec();
                header.extend_from_slice(&[0x21, 0x11]);
                header.extend_from_slice(&(addr.len() as u16).to_be_bytes());
                header.extend_from_slice(&addr);
                header
            };
            let writer = std::thread::spawn(move || {
                let mut stream = StdTcpStream::connect(address).expect("连接");
                stream.write_all(&v2).expect("写 v2");
                stream.flush().expect("刷新");
                std::thread::sleep(Duration::from_millis(100));
            });
            let (mut stream, peer) = accept(&listener).await.expect("accept");
            let info = read_proxy_header(&mut stream, &trusted, peer)
                .await
                .expect("v2 应解析成功");
            assert_eq!(info.source, "198.51.100.23:34567".parse().expect("源"));
            assert_eq!(info.destination, "203.0.113.9:41000".parse().expect("目的"));
            writer.join().expect("写线程");

            // v1：相同地址。
            let writer = std::thread::spawn(move || {
                let mut stream = StdTcpStream::connect(address).expect("连接");
                stream
                    .write_all(b"PROXY TCP4 198.51.100.23 203.0.113.9 34567 41000\r\n")
                    .expect("写 v1");
                stream.flush().expect("刷新");
                std::thread::sleep(Duration::from_millis(100));
            });
            let (mut stream, peer) = accept(&listener).await.expect("accept");
            let info = read_proxy_header(&mut stream, &trusted, peer)
                .await
                .expect("v1 应解析成功");
            assert_eq!(info.source, "198.51.100.23:34567".parse().expect("源"));
            assert_eq!(info.destination, "203.0.113.9:41000".parse().expect("目的"));
            writer.join().expect("写线程");

            // 非 PROXY 头：立即拒绝，不能按直连放行。
            let writer = std::thread::spawn(move || {
                let mut stream = StdTcpStream::connect(address).expect("连接");
                stream.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("写");
                stream.flush().expect("刷新");
                std::thread::sleep(Duration::from_millis(100));
            });
            let (mut stream, peer) = accept(&listener).await.expect("accept");
            let error = read_proxy_header(&mut stream, &trusted, peer)
                .await
                .expect_err("非 PP 头必须拒绝");
            assert!(
                error.to_string().contains("不是 PROXY protocol 头"),
                "{error}"
            );
            writer.join().expect("写线程");

            // v1 UNKNOWN（合法但无地址）：应在超时前读完头并立即拒绝，
            // 不能因为尾部检查而挂满 5 s，也不能按直连放行。
            let writer = std::thread::spawn(move || {
                let mut stream = StdTcpStream::connect(address).expect("连接");
                stream.write_all(b"PROXY UNKNOWN\r\n").expect("写 UNKNOWN");
                stream.flush().expect("刷新");
                std::thread::sleep(Duration::from_millis(100));
            });
            let (mut stream, peer) = accept(&listener).await.expect("accept");
            let result = time::timeout(
                Duration::from_millis(500),
                read_proxy_header(&mut stream, &trusted, peer),
            )
            .await;
            let error = result
                .expect("读取 PROXY UNKNOWN 不应挂满 5 s 超时")
                .expect_err("UNKNOWN 头没有地址，应拒绝");
            assert!(error.to_string().contains("地址"), "{error}");
            writer.join().expect("写线程");

            // 来源不在 trusted_proxies：不读取任何字节，直接拒绝。
            let untrusted = TrustedProxies::parse(&["10.0.0.0/8".to_owned()]).expect("CIDR");
            let writer = std::thread::spawn(move || {
                let stream = StdTcpStream::connect(address).expect("连接");
                std::thread::sleep(Duration::from_millis(100));
                drop(stream);
            });
            let (mut stream, peer) = accept(&listener).await.expect("accept");
            let error = read_proxy_header(&mut stream, &untrusted, peer)
                .await
                .expect_err("不受信任来源必须拒绝");
            assert!(error.to_string().contains("trusted_proxies"), "{error}");
            writer.join().expect("写线程");
        });
    }

    /// 回归：QUIC 上 MAC 之后的握手失败必须让客户端收到 HandshakeError
    /// 诊断帧（BadMac），不能因流释放顺序丢掉尾帧；随后连接及时关闭。
    #[test]
    fn quic_post_mac_failure_delivers_handshake_error_frame() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let fixture = handshake_app();
            let cert = crate::cert::identity_cert(&fixture.identity).expect("生成 QUIC 证书");
            let digest =
                ring::digest::digest(&ring::digest::SHA256, fixture.identity.public.spki());
            let mut pin = [0u8; 32];
            pin.copy_from_slice(digest.as_ref());
            let server_name = cert.server_name.clone();
            let listener = bind_quic_server(
                "127.0.0.1:0".parse().expect("地址"),
                QuicServerOptions {
                    identities: vec![QuicIdentity {
                        server_name: cert.server_name,
                        cert_der: cert.cert_der,
                        key_der: cert.key_der,
                    }],
                    stream_window: STREAM_WINDOW,
                    connection_window: CONNECTION_WINDOW,
                },
            )
            .await
            .expect("绑定 QUIC 监听器");
            let address = listener.local_addr().expect("监听地址");
            let app = fixture.app.clone();
            let allowed = fixture.allowed.clone();
            let server = spawn_connection(async move {
                let stream = listener.accept().await.expect("接受 QUIC 连接");
                let result = handle_connection(app, Stream::quic(stream), allowed).await;
                assert!(result.is_err(), "篡改 Auth 的握手必须失败");
            });

            let connector = QuicConnector::new(
                address,
                QuicClientOptions {
                    server_name,
                    pins: vec![pin],
                    insecure: false,
                    stream_window: STREAM_WINDOW,
                    connection_window: CONNECTION_WINDOW,
                },
            )
            .await
            .expect("创建 QUIC 连接器");
            let quic_stream = time::timeout(Duration::from_secs(5), connector.connect(address))
                .await
                .expect("连接超时")
                .expect("连接");
            let mut framed = FramedStream::new(Stream::quic(quic_stream));
            let rng = SystemRandom::new();
            let mut config = client_config(fixture.identity.public, &fixture.token.secret);
            config.transport = Transport::Quic;
            let mut handshake = ClientHandshake::new(config).expect("客户端握手");
            let hello = handshake.start(&rng).expect("Hello");
            framed.write_frame(&hello).await.expect("写 Hello");
            let ack = time::timeout(
                Duration::from_secs(5),
                framed.read_frame(MAX_HANDSHAKE_PAYLOAD as u32),
            )
            .await
            .expect("等待 HelloAck 超时")
            .expect("读取 HelloAck");
            let auth = handshake.on_hello_ack(&ack).expect("Auth");
            let mut wire = auth.encode();
            wire[HEADER_LEN] ^= 1;
            let mut decoder = FrameDecoder::new();
            decoder.push(&wire);
            let tampered = decoder
                .next(MAX_HANDSHAKE_PAYLOAD as u32)
                .expect("解码篡改 Auth")
                .expect("篡改 Auth 应是一帧");
            framed.write_frame(&tampered).await.expect("写篡改 Auth");
            let error_frame = time::timeout(
                Duration::from_secs(5),
                framed.read_frame(MAX_HANDSHAKE_PAYLOAD as u32),
            )
            .await
            .expect("等待 HandshakeError 超时")
            .expect("应收到 HandshakeError 诊断帧（不能被连接关闭丢弃）");
            assert_eq!(error_frame.frame_type(), FrameType::HandshakeError);
            let diagnostic =
                HandshakeError::decode(error_frame.payload()).expect("解码 HandshakeError");
            assert_eq!(diagnostic.status, Status::BadMac);
            let closed = time::timeout(
                Duration::from_secs(3),
                framed.read_frame(MAX_HANDSHAKE_PAYLOAD as u32),
            )
            .await
            .expect("回应后连接应及时关闭");
            let error = closed.expect_err("HandshakeError 之后应关闭连接");
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            server.await.expect("handle_connection 任务不应 panic");
            assert!(
                fixture
                    .app
                    .limiter
                    .failure_recorded("127.0.0.1".parse().expect("IP")),
                "MAC 失败必须记账"
            );
        });
    }
}
