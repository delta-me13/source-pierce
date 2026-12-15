//! P3 服务端运行时：TCP/QUIC 控制连接、数据连接池、三层流控、入口转发与出口 PP。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::{AeadAlgorithm, constant_time_eq};
use srcp_core::flow::{
    Admission, AdmissionLease, Close, MAX_CONNECTION_WINDOW, MAX_STREAM_WINDOW,
    decode_window_update,
};
use srcp_core::frame::{Frame, FrameType, Transport};
use srcp_core::handshake::{
    HandshakeError, MAX_HANDSHAKE_PAYLOAD, ServerConfig, ServerHandshake, decode_hello,
};
use srcp_core::session::{
    Attach, MAX_TUNNELS, Open, Ping, Register, RegisterAck, RegisterAckEntry, SessionCodec,
    SessionRead, SessionWrite,
};
use srcp_core::udp::{DatagramReassembler, MAX_REASSEMBLY_BYTES, ReassemblyBudget, fragments};
use srcp_core::wire::{Caps, GoAwayCode, Proto, Status, caps};
use srcp_core::{Error, Result as CoreResult};
use srcp_transport::{
    FramedRead, FramedStream, FramedWrite, KcpServerOptions, Listener, QuicIdentity,
    QuicServerOptions, Stream, bind_kcp_server_with_admission, bind_quic_server_with_admission,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::time::{interval, timeout};

use crate::config::{Config, Identity, Token, Tunnel};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_PING: Duration = Duration::from_secs(30);
const CONTROL_IDLE: Duration = Duration::from_secs(90);
const STREAM_IDLE: Duration = Duration::from_secs(300);
const REPLAY_TTL: Duration = Duration::from_secs(10 * 60);
/// UDP 隧道统计日志的周期；没有变化时不输出。
const UDP_STATS_INTERVAL: Duration = Duration::from_secs(60);
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
const MAX_FRAME: u32 = 64 * 1024;
/// 全局同时进行握手的连接上限，防止半开连接耗尽资源。
const MAX_PENDING_HANDSHAKES: usize = 1024;
/// 单个 IP 同时进行握手的连接上限。
const MAX_PENDING_PER_IP: u32 = 16;
/// KCP 专用同时握手上限，与 TCP/QUIC 共享池独立：KCP 没有连接建立成本，
/// 未认证会话洪泛不能耗尽共享配额（P0-1 止血版）。
const KCP_MAX_PENDING_HANDSHAKES: usize = 256;
/// 每个 IP 的失败令牌桶容量。
const FAILURE_BURST: f64 = 10.0;
/// 失败令牌恢复速率（每秒）。
const FAILURE_REFILL_PER_SEC: f64 = 1.0 / 6.0;
/// 失败耗尽后的临时封禁时长。
const FAILURE_BLOCK: Duration = Duration::from_secs(30);
/// 失败/封禁聚合的 CIDR 前缀长度（审计项 ⑤）：IPv4 取 /24、IPv6 取 /64。
/// 同一前缀内的失败合并计数，防止攻击者在子网内轮换 IP 绕过按-IP 限流。
const FAILURE_PREFIX_V4_BITS: u32 = 24;
const FAILURE_PREFIX_V6_BITS: u32 = 64;
/// 优雅关闭的有界排空窗口：停止接受新连接并通知客户端后，给在途工作与
/// GoAway 帧一个有限时间，避免无限等待或立即硬切。
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// 启动服务端运行时。
pub fn run(config: Config) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 Tokio 运行时失败")?;
    runtime.block_on(serve(config))
}

type TcpTunnelListener = (Arc<Tunnel>, tokio::net::TcpListener, bool);
type UdpTunnelSocket = (Arc<Tunnel>, Arc<UdpSocket>, bool);

async fn bind_tunnel_port(
    tcp: &mut Vec<TcpTunnelListener>,
    udp: &mut Vec<UdpTunnelSocket>,
    tunnel: Arc<Tunnel>,
    port: u16,
    ingress_pp: bool,
) -> Result<()> {
    let address = SocketAddr::new(tunnel.bind, port);
    let label = if ingress_pp { "pp" } else { "direct" };
    match tunnel.proto {
        Proto::Tcp => {
            let listener = tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("预绑定 TCP 隧道端口 {address} 失败"))?;
            println!(
                "隧道 {}/{} tcp:{port} ({label}) (client_id={})",
                tunnel.user, tunnel.name, tunnel.client_id
            );
            tcp.push((tunnel, listener, ingress_pp));
        }
        Proto::Udp => {
            let socket = UdpSocket::bind(address)
                .await
                .with_context(|| format!("预绑定 UDP 隧道端口 {address} 失败"))?;
            println!(
                "隧道 {}/{} udp:{port} ({label}) (client_id={})",
                tunnel.user, tunnel.name, tunnel.client_id
            );
            udp.push((tunnel, Arc::new(socket), ingress_pp));
        }
    }
    Ok(())
}

async fn serve(config: Config) -> Result<()> {
    let app = Arc::new(App::new(config));
    if !app.config.trusted_proxies.is_empty() {
        println!(
            "入口 PROXY protocol 可信网段：{} 个",
            app.config.trusted_proxies.networks().len()
        );
    }

    // ADR-0014：公网隧道端口在启动时预绑定，失败即启动失败。
    // 入口 PP 可以占用 remote_port 本身，或额外绑定一个 proxy_protocol_port。
    let mut tunnel_listeners = Vec::new();
    let mut udp_tunnels = Vec::new();
    for tunnel in &app.config.tunnels {
        let tunnel = Arc::new(tunnel.clone());
        let primary_pp = tunnel.proxy_protocol != srcp_proxy::ProxyProtocol::Off
            && tunnel.proxy_protocol_port.is_none();
        bind_tunnel_port(
            &mut tunnel_listeners,
            &mut udp_tunnels,
            tunnel.clone(),
            tunnel.remote_port,
            primary_pp,
        )
        .await?;
        if let Some(port) = tunnel.proxy_protocol_port {
            bind_tunnel_port(
                &mut tunnel_listeners,
                &mut udp_tunnels,
                tunnel.clone(),
                port,
                true,
            )
            .await?;
        }
    }

    // 同一地址的多个 identity 合并到一个监听器：TCP/KCP 按 Hello.key_id
    // 选身份，QUIC 按 SNI 选证书（ADR-0016/0019）。
    let mut tcp_groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    let mut quic_groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    let mut kcp_groups: HashMap<SocketAddr, Vec<Arc<Identity>>> = HashMap::new();
    for identity in &app.config.identities {
        if let Some(address) = identity.listen_tcp {
            tcp_groups
                .entry(address)
                .or_default()
                .push(identity.clone());
        }
        if let Some(address) = identity.listen_kcp {
            kcp_groups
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
    if tcp_groups.is_empty() && quic_groups.is_empty() && kcp_groups.is_empty() {
        anyhow::bail!("没有可监听的 TCP/KCP/QUIC 控制地址");
    }

    let mut control_listeners = Vec::new();
    for (address, identities) in tcp_groups {
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("绑定 TCP 控制端口 {address} 失败"))?;
        println!(
            "TCP 控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        control_listeners.push((address, Listener::Tcp(listener), identities));
    }
    for (address, identities) in kcp_groups {
        let admission = app.limiter.clone();
        let listener = bind_kcp_server_with_admission(
            address,
            KcpServerOptions {
                kcp: app.config.kcp,
                cookie: app.config.kcp_cookie,
                cookie_ttl: app.config.kcp_cookie_ttl,
                ..KcpServerOptions::default()
            },
            Arc::new(move |ip| !admission.is_blocked(ip)),
        )
        .await
        .with_context(|| format!("绑定 KCP 控制端口 {address} 失败"))?;
        println!(
            "KCP 控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        control_listeners.push((address, Listener::Kcp(listener), identities));
    }
    for (address, identities) in quic_groups {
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
        .with_context(|| format!("绑定 QUIC 控制端口 {address} 失败"))?;
        println!(
            "QUIC 控制监听 {address}，identity={:?}",
            identities
                .iter()
                .map(|id| id.id.clone())
                .collect::<Vec<_>>()
        );
        control_listeners.push((address, Listener::Quic(listener), identities));
    }

    for (tunnel, listener, ingress_pp) in tunnel_listeners {
        let app = app.clone();
        tokio::spawn(async move {
            run_tunnel_listener(app, tunnel, listener, ingress_pp).await;
        });
    }

    for (tunnel, socket, ingress_pp) in udp_tunnels {
        let app = app.clone();
        tokio::spawn(async move {
            run_udp_tunnel(app, tunnel, socket, ingress_pp).await;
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
    println!("收到 Ctrl+C，优雅关闭：停止接受新连接并通知客户端");
    app.shutdown.notify_waiters();
    notify_sessions_goaway(&app);
    tokio::time::sleep(SHUTDOWN_DRAIN).await;
    println!("服务端已停止");
    Ok(())
}

type ReplayCache = HashMap<([u8; 16], [u8; 32]), Instant>;

struct App {
    config: Config,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    replay: Mutex<ReplayCache>,
    limiter: Arc<Limiter>,
    next_session: AtomicU64,
    next_data_connection: AtomicU64,
    rng: SystemRandom,
    /// 优雅关闭信号：Ctrl+C 时唤醒所有监听任务，停止接受新连接。
    shutdown: Arc<Notify>,
}

impl App {
    fn new(config: Config) -> Self {
        let rng = SystemRandom::new();
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(HashMap::new()),
            limiter: Arc::new(Limiter::new()),
            next_session: AtomicU64::new(1),
            next_data_connection: AtomicU64::new(1),
            rng,
            shutdown: Arc::new(Notify::new()),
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

    fn create_session(
        &self,
        client_id: &str,
        buffer_bytes: u32,
        max_data_connections: u16,
    ) -> Arc<Session> {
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
            max_data_connections,
            admission: Arc::new(Admission::new(buffer_bytes)),
            admission_notify: Arc::new(Notify::new()),
            reassembly_budget: Arc::new(ReassemblyBudget::new(MAX_REASSEMBLY_BYTES)),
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

/// 握手/Attach 失败限速与半开连接上限。
struct Limiter {
    pending_total: Arc<Semaphore>,
    /// KCP 专用握手槽池；与共享池独立计数与限额。
    kcp_pending_total: Arc<Semaphore>,
    pending_by_ip: Mutex<HashMap<IpAddr, u32>>,
    /// KCP 专用的每 IP 握手计数。
    kcp_pending_by_ip: Mutex<HashMap<IpAddr, u32>>,
    failures: Mutex<HashMap<IpAddr, FailureState>>,
}

struct FailureState {
    tokens: f64,
    last: Instant,
    blocked_until: Option<Instant>,
}

/// 把 IP 归约到失败聚合前缀的网络地址：IPv4 取 /24、IPv6 取 /64。
fn failure_prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX << (32 - FAILURE_PREFIX_V4_BITS);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX << (128 - FAILURE_PREFIX_V6_BITS);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

struct HandshakePermit {
    limiter: Arc<Limiter>,
    ip: IpAddr,
    /// 是否占用 KCP 专用池；释放时按对应计数归还。
    kcp: bool,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        let map = if self.kcp {
            &self.limiter.kcp_pending_by_ip
        } else {
            &self.limiter.pending_by_ip
        };
        let mut pending = map.lock().expect("pending_by_ip 锁");
        if let Some(count) = pending.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pending.remove(&self.ip);
            }
        }
    }
}

impl Limiter {
    fn new() -> Self {
        Self {
            pending_total: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            kcp_pending_total: Arc::new(Semaphore::new(KCP_MAX_PENDING_HANDSHAKES)),
            pending_by_ip: Mutex::new(HashMap::new()),
            kcp_pending_by_ip: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// 尝试占用一个握手槽；返回 `None` 表示限速或半开连接已满。
    ///
    /// KCP 握手占用独立槽池与独立每 IP 计数（P0-1 止血版）：
    /// KCP 洪泛不能耗尽 TCP/QUIC 的共享配额，反之亦然。
    fn begin_handshake(self: &Arc<Self>, ip: IpAddr, kcp: bool) -> Option<HandshakePermit> {
        if self.is_blocked(ip) {
            return None;
        }
        let total = if kcp {
            &self.kcp_pending_total
        } else {
            &self.pending_total
        };
        let by_ip = if kcp {
            &self.kcp_pending_by_ip
        } else {
            &self.pending_by_ip
        };
        {
            let mut pending = by_ip.lock().expect("pending_by_ip 锁");
            let count = pending.entry(ip).or_insert(0);
            if *count >= MAX_PENDING_PER_IP {
                return None;
            }
            *count += 1;
        }
        match total.clone().try_acquire_owned() {
            Ok(permit) => Some(HandshakePermit {
                limiter: self.clone(),
                ip,
                kcp,
                _permit: permit,
            }),
            Err(_) => {
                let mut pending = by_ip.lock().expect("pending_by_ip 锁");
                if let Some(count) = pending.get_mut(&ip) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        pending.remove(&ip);
                    }
                }
                None
            }
        }
    }

    fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let prefix = failure_prefix(ip);
        let mut failures = self.failures.lock().expect("failures 锁");
        let Some(state) = failures.get_mut(&prefix) else {
            return false;
        };
        if let Some(until) = state.blocked_until {
            if until > now {
                return true;
            }
            state.blocked_until = None;
            state.tokens = FAILURE_BURST;
            state.last = now;
        }
        false
    }

    /// 记录一次失败；失败按 CIDR 前缀聚合计数（审计项 ⑤），连续失败耗尽令牌
    /// 后临时封禁该网段，防止子网内轮换 IP 绕过按-IP 限流。
    fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let prefix = failure_prefix(ip);
        let mut failures = self.failures.lock().expect("failures 锁");
        if failures.len() > 4096 {
            failures.retain(|_, state| {
                state.blocked_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(state.last) < Duration::from_secs(600)
            });
        }
        let state = failures.entry(prefix).or_insert_with(|| FailureState {
            tokens: FAILURE_BURST,
            last: now,
            blocked_until: None,
        });
        let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
        state.last = now;
        state.tokens = (state.tokens + elapsed * FAILURE_REFILL_PER_SEC).min(FAILURE_BURST);
        if state.blocked_until.is_some_and(|until| until > now) {
            return;
        }
        state.tokens -= 1.0;
        if state.tokens <= 0.0 {
            state.tokens = 0.0;
            state.blocked_until = Some(now + FAILURE_BLOCK);
            eprintln!(
                "网段 {prefix} 握手/Attach 失败次数过多，封禁 {} s",
                FAILURE_BLOCK.as_secs()
            );
        }
    }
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
    /// 跨该客户端所有 UDP 流的未完成分片内存预算。
    reassembly_budget: Arc<ReassemblyBudget>,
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

struct DataConnection {
    id: u64,
    tx: mpsc::Sender<Outbound>,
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

    fn stream_tx(&self, stream_id: u32) -> Option<mpsc::Sender<StreamEvent>> {
        self.streams
            .lock()
            .expect("streams 锁")
            .get(&stream_id)
            .map(|slot| slot.tx.clone())
    }

    /// 校验并消耗接收窗口；流不存在、窗口不足都返回协议错误。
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

    fn allocate(&self, tx: mpsc::Sender<StreamEvent>, proto: Proto) -> Option<u32> {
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
                            reassembly: (proto == Proto::Udp).then(DatagramReassembler::new),
                        },
                    );
                    return Some(next);
                }
                Err(actual) => current = actual,
            }
        }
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

        // 残片占用先记账再写入；预算不足时整报丢弃，避免大量流各留首片
        // 把内存放大到 `udp_max_flows × 65507`（ADR-0018）。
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

    /// 取走并清零因重组预算丢弃的数据报数。
    fn take_reassembly_dropped(&self) -> u64 {
        self.reassembly_dropped.swap(0, Ordering::Relaxed)
    }

    fn release_reassembly(&self, slot: &StreamSlot) {
        if let Some(reassembly) = slot.reassembly.as_ref() {
            self.reassembly_budget.release(reassembly.buffered() as u64);
        }
    }

    fn remove_stream(&self, stream_id: u32) {
        let removed = self.streams.lock().expect("streams 锁").remove(&stream_id);
        if let Some(slot) = removed {
            self.release_reassembly(&slot);
        }
        self.stream_notify.notify_waiters();
    }

    /// 非阻塞占用本地准入额度；UDP 队列满时直接丢弃。
    fn try_admission(&self, amount: u32) -> Option<BudgetLease> {
        self.admission.try_lease(amount).map(|lease| BudgetLease {
            lease: Some(lease),
            notify: self.admission_notify.clone(),
        })
    }

    /// 等待并占用本地准入额度；额度释放时由 `admission_notify` 唤醒。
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
        self.tx
            .send(Outbound::Frame {
                frame_type,
                flags,
                stream_id,
                payload,
            })
            .await
            .is_ok()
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
        let _ = self.tx.try_send(Outbound::Frame {
            frame_type,
            flags,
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
        for (_, slot) in streams.drain() {
            self.release_reassembly(&slot);
            let _ = slot.tx.try_send(StreamEvent::Closed);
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

#[derive(Debug)]
enum StreamEvent {
    OpenAck(Status),
    Data { bytes: Vec<u8>, lease: BudgetLease },
    Datagram { bytes: Vec<u8>, lease: BudgetLease },
    WindowUpdate(u32),
    Close(Close),
    Closed,
}

async fn run_control_listener(
    app: Arc<App>,
    address: SocketAddr,
    mut listener: Listener,
    allowed: Arc<HashSet<[u8; 16]>>,
) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = app.shutdown.notified() => break,
        };
        match accepted {
            Ok(stream) => {
                let app = app.clone();
                let allowed = allowed.clone();
                let peer = stream.peer_addr();
                srcp_transport::spawn_connection(async move {
                    if let Err(error) = handle_connection(app, stream, address, allowed).await {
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
    codec: SessionCodec,
    stream_window: u32,
    connection_window: u32,
    buffer_bytes: u32,
}

async fn handle_connection(
    app: Arc<App>,
    stream: Stream,
    local: SocketAddr,
    allowed: Arc<HashSet<[u8; 16]>>,
) -> Result<()> {
    let peer = stream.peer_addr();
    let quic = stream.quic_info().cloned();
    let kcp = stream.kcp_info().cloned();
    let framed_transport = stream.transport();
    let mut framed = FramedStream::new(stream);
    // KCP 握手占用独立槽池（P0-1 止血版）：未认证洪泛不能耗尽共享配额。
    let Some(permit) = app.limiter.begin_handshake(peer.ip(), kcp.is_some()) else {
        eprintln!("连接 {peer} 被握手限速拒绝");
        return Ok(());
    };
    let link = match server_handshake(&app, &mut framed, &allowed, framed_transport).await {
        Ok(value) => value,
        Err(failure) => {
            let HandshakeFailure {
                error,
                mac_verified,
            } = failure;
            // 错误帧单发：每条连接最多回应一个握手错误帧，且只在 MAC
            // 验证之后的失败时回应。预认证失败不记账、不回应，防止
            // UDP 源伪造下的封禁污染与放大回应（P0-2 止血版）。
            if mac_verified {
                app.limiter.record_failure(peer.ip());
                send_handshake_error(&mut framed, &error).await;
            } else {
                eprintln!("连接 {peer} 握手预认证失败（不记账、不回应）：{error}");
            }
            return Err(anyhow::anyhow!("握手失败：{error}"));
        }
    };

    if let Some(info) = &quic {
        println!(
            "QUIC 连接 {peer} 已认证：conn_id={}，identity={}，key_id={}，SNI={}，ALPN={}",
            info.conn_id,
            link.identity.id,
            link.identity.public.key_id_hex(),
            info.server_name.as_deref().unwrap_or("<none>"),
            info.alpn.as_deref().unwrap_or("<none>")
        );
    }
    if let Some(info) = &kcp {
        println!(
            "KCP 连接 {peer} 已认证：conv={}，identity={}，key_id={}，local={}",
            info.conv,
            link.identity.id,
            link.identity.public.key_id_hex(),
            info.local
        );
    }

    let (mut read, write) = framed.into_split();
    let (seal, mut open) = link.codec.split();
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
            let goaway = srcp_core::session::GoAway {
                code: GoAwayCode::ProtocolError,
                reason: format!("首帧必须是 Register 或 Attach，收到 {other:?}"),
            };
            if let Ok(frame) = goaway.to_frame() {
                let _ = tx
                    .send(Outbound::Frame {
                        frame_type: frame.frame_type(),
                        flags: 0,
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

/// 握手失败及其发生阶段。
///
/// 只有 MAC 验证阶段的失败才记账并回应错误帧；MAC 验证之前的一切失败
/// （畸形帧、未知 identity/token、重放、超时等）不记账、不回应，防止
/// UDP 源伪造下的封禁污染与放大回应。无状态 cookie 属于协议改动，
/// 不在止血版范围内（P0-2 止血版）。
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

async fn server_handshake(
    app: &Arc<App>,
    framed: &mut FramedStream,
    allowed: &HashSet<[u8; 16]>,
    transport: Transport,
) -> Result<ServerLink, HandshakeFailure> {
    let hello_frame = read_handshake(framed)
        .await
        .map_err(HandshakeFailure::pre_mac)?;
    // 版本是 Hello 的前 2 字节；在解析完整 v1 布局之前先判断，
    // 才能对未来版本回版本无关的 HandshakeError{bad_version}。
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
    // accept 的失败都是结构性检查（Hello 布局、版本、identity/token 匹配、
    // 限额、套件）；客户端 MAC 只在 finish 中验证。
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
        // 只有 MAC 验证本身（BadMac）算认证后失败；帧类型、解码等
        // 仍属预认证。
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
    mut open: SessionRead,
    tx: mpsc::Sender<Outbound>,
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
                    Err(Error::PeerClosed) => break,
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
                            buffer_bytes,
                            transport,
                        );
                        if let Ok(frame) = ack.to_frame()
                            && tx.send(Outbound::Frame {
                                frame_type: frame.frame_type(),
                                flags: 0,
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
                                flags: 0,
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
                        flags: 0,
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

    // QUIC 每条数据连接 = 一条 QUIC 连接 + 一次 TLS/应用层握手；KCP 每条
    // 数据连接是一个 conv，但服务端同样要把池上限收敛到 16，不能只靠
    // RegisterAck 下发给客户端。
    let max_data_connections = if matches!(transport, Transport::Quic | Transport::Kcp) {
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

async fn send_goaway(tx: &mpsc::Sender<Outbound>, code: GoAwayCode, reason: &str) {
    let goaway = srcp_core::session::GoAway {
        code,
        reason: reason.to_owned(),
    };
    if let Ok(frame) = goaway.to_frame() {
        let _ = tx
            .send(Outbound::Frame {
                frame_type: frame.frame_type(),
                flags: 0,
                stream_id: 0,
                payload: frame.payload().to_vec(),
            })
            .await;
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
    mut read: FramedRead,
    mut open: SessionRead,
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
            app.limiter.record_failure(peer.ip());
            send_goaway(&tx, GoAwayCode::AuthFailed, &error.to_string()).await;
            closed.store(true, Ordering::Relaxed);
            notify.notify_waiters();
            return Err(anyhow::anyhow!("非法 Attach：{error}"));
        }
    };

    let Some(session) = app.session(attach.session_id) else {
        app.limiter.record_failure(peer.ip());
        send_goaway(&tx, GoAwayCode::AuthFailed, "session 不存在").await;
        closed.store(true, Ordering::Relaxed);
        notify.notify_waiters();
        return Err(anyhow::anyhow!("Attach 的 session 不存在"));
    };
    if session.closed.load(Ordering::Relaxed)
        || session.client_id != token.client_id
        || !constant_time_eq(&session.attach_token, &attach.attach_token)
    {
        app.limiter.record_failure(peer.ip());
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
        recv_connection: Mutex::new(connection_window),
        connection_recv_initial: connection_window,
        stream_recv_initial: stream_window,
        admission: session.admission.clone(),
        admission_notify: session.admission_notify.clone(),
        reassembly_budget: session.reassembly_budget.clone(),
        reassembly_dropped: AtomicU64::new(0),
    });
    match session.add_data(connection.clone()) {
        AttachOutcome::Ok => {}
        AttachOutcome::Closed => {
            app.limiter.record_failure(peer.ip());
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
        "客户端 {} session={} conn={} 数据连接已绑定，来自 {peer}",
        token.client_id, session.id, connection.id
    );

    let result = data_loop(&connection, &mut read, &mut open)
        .await
        .with_context(|| format!("conn={} 数据连接结束", connection.id));

    connection.mark_closed();
    connection.close_streams();
    session.remove_data(connection.id);
    let reassembly_dropped = connection.take_reassembly_dropped();
    println!(
        "客户端 {} session={} conn={} 数据连接已释放（重组预算丢弃 {reassembly_dropped} 个数据报，当前占用 {} B）",
        token.client_id,
        session.id,
        connection.id,
        connection.reassembly_budget.used()
    );
    closed.store(true, Ordering::Relaxed);
    notify.notify_waiters();
    result?;
    Ok(())
}

async fn data_loop(
    connection: &Arc<DataConnection>,
    read: &mut FramedRead,
    open: &mut SessionRead,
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
                        if let Some(tx) = connection.stream_tx(frame.stream_id()) {
                            let _ = tx.try_send(StreamEvent::OpenAck(ack.status));
                        }
                    }
                    FrameType::Data => {
                        let stream_id = frame.stream_id();
                        match connection.consume_receive(
                            stream_id,
                            frame.payload().len() as u32,
                        ) {
                            // 迟到 Data（流已关闭/移除）：丢弃，不因此杀死整条连接。
                            Ok(false) => continue,
                            Ok(true) => {}
                            Err(error) => {
                                send_connection_goaway(connection, GoAwayCode::ProtocolError, &error.to_string());
                                return Err(error);
                            }
                        }
                        let lease =
                            connection.acquire_admission(frame.payload().len() as u32).await;
                        if let Some(tx) = connection.stream_tx(stream_id)
                            && tx
                                .send(StreamEvent::Data {
                                    bytes: frame.payload().to_vec(),
                                    lease,
                                })
                                .await
                                .is_err()
                        {
                            connection.remove_stream(stream_id);
                        }
                    }
                    FrameType::Datagram => {
                        let stream_id = frame.stream_id();
                        match connection.push_datagram(
                            stream_id,
                            frame.header().flags(),
                            frame.payload(),
                        ) {
                            Ok(Some(bytes)) => {
                                if let Some(tx) = connection.stream_tx(stream_id) {
                                    let Some(lease) =
                                        connection.try_admission(bytes.len() as u32)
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
                                        connection.remove_stream(stream_id);
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                send_connection_goaway(
                                    connection,
                                    GoAwayCode::ProtocolError,
                                    &error.to_string(),
                                );
                                return Err(error);
                            }
                        }
                    }
                    FrameType::WindowUpdate => {
                        let delta = decode_window_update(frame.payload())?;
                        if frame.stream_id() == 0 {
                            if let Err(error) = connection.grant_connection(delta) {
                                send_connection_goaway(
                                    connection,
                                    GoAwayCode::ProtocolError,
                                    "连接窗口超过上限",
                                );
                                return Err(error);
                            }
                        } else if connection.stream_proto(frame.stream_id()) == Some(Proto::Udp) {
                            let error = Error::FrameNotAllowed(FrameType::WindowUpdate);
                            send_connection_goaway(
                                connection,
                                GoAwayCode::ProtocolError,
                                "UDP 流不接受 WindowUpdate",
                            );
                            return Err(error);
                        } else if let Some(tx) = connection.stream_tx(frame.stream_id()) {
                            let _ = tx.try_send(StreamEvent::WindowUpdate(delta));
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

/// UDP 数据报丢弃原因；用于分因计数与统计日志。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpDrop {
    /// 源地址不在 `trusted_proxies`。
    Untrusted,
    /// 入口 PP 头非法。
    ProxyInvalid,
    /// 超过 `udp_max_datagram`。
    Oversize,
    /// 客户端未注册（没有 session）。
    NoSession,
    /// 达到 `udp_max_flows`。
    FlowLimit,
    /// 超过 `udp_rate_limit_pps`。
    RateLimit,
    /// `buffer_bytes` 本地准入不足。
    Admission,
    /// 每流队列满。
    QueueFull,
}

impl UdpDrop {
    const ALL: [Self; 8] = [
        Self::Untrusted,
        Self::ProxyInvalid,
        Self::Oversize,
        Self::NoSession,
        Self::FlowLimit,
        Self::RateLimit,
        Self::Admission,
        Self::QueueFull,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Untrusted => 0,
            Self::ProxyInvalid => 1,
            Self::Oversize => 2,
            Self::NoSession => 3,
            Self::FlowLimit => 4,
            Self::RateLimit => 5,
            Self::Admission => 6,
            Self::QueueFull => 7,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Untrusted => "不可信来源",
            Self::ProxyInvalid => "PP 头非法",
            Self::Oversize => "超长",
            Self::NoSession => "无会话",
            Self::FlowLimit => "流数超限",
            Self::RateLimit => "限速",
            Self::Admission => "准入不足",
            Self::QueueFull => "队列满",
        }
    }
}

#[derive(Debug)]
struct UdpDrops {
    counts: [AtomicU64; UdpDrop::ALL.len()],
}

impl Default for UdpDrops {
    fn default() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl UdpDrops {
    fn record(&self, reason: UdpDrop) {
        self.counts[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> [u64; UdpDrop::ALL.len()] {
        std::array::from_fn(|index| self.counts[index].load(Ordering::Relaxed))
    }
}

fn format_drops(counts: &[u64; UdpDrop::ALL.len()]) -> String {
    let parts: Vec<String> = UdpDrop::ALL
        .iter()
        .filter_map(|reason| {
            let count = counts[reason.index()];
            (count > 0).then(|| format!("{} {count}", reason.label()))
        })
        .collect();
    if parts.is_empty() {
        "无".to_owned()
    } else {
        parts.join("、")
    }
}

/// 一条 UDP 隧道（或一条流）的收发包计数。
#[derive(Debug, Default)]
struct UdpCounters {
    flows_started: AtomicU64,
    in_datagrams: AtomicU64,
    in_bytes: AtomicU64,
    out_datagrams: AtomicU64,
    out_bytes: AtomicU64,
    drops: UdpDrops,
}

/// 统计快照，用于判断周期日志是否有变化。
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct UdpSnapshot {
    flows_started: u64,
    in_datagrams: u64,
    in_bytes: u64,
    out_datagrams: u64,
    out_bytes: u64,
    drops: [u64; UdpDrop::ALL.len()],
}

impl UdpSnapshot {
    fn drop_total(&self) -> u64 {
        self.drops.iter().sum()
    }
}

impl UdpCounters {
    fn record_in(&self, bytes: usize) {
        self.in_datagrams.fetch_add(1, Ordering::Relaxed);
        self.in_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_out(&self, bytes: usize) {
        self.out_datagrams.fetch_add(1, Ordering::Relaxed);
        self.out_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_drop(&self, reason: UdpDrop) {
        self.drops.record(reason);
    }

    fn snapshot(&self) -> UdpSnapshot {
        UdpSnapshot {
            flows_started: self.flows_started.load(Ordering::Relaxed),
            in_datagrams: self.in_datagrams.load(Ordering::Relaxed),
            in_bytes: self.in_bytes.load(Ordering::Relaxed),
            out_datagrams: self.out_datagrams.load(Ordering::Relaxed),
            out_bytes: self.out_bytes.load(Ordering::Relaxed),
            drops: self.drops.snapshot(),
        }
    }
}

struct UdpTunnel {
    tunnel: Arc<Tunnel>,
    socket: Arc<UdpSocket>,
    flows: Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>,
    counters: UdpCounters,
}

struct UdpFlow {
    tunnel: Arc<UdpTunnel>,
    /// 映射键：入口 PP 解析出的真实访客地址。
    visitor: SocketAddr,
    /// 实际回包地址：入口 PP 下是反代/LB 的地址。
    reply: SocketAddr,
    /// 入口 PP 提供的原始目的地址。
    dst_override: Option<SocketAddr>,
    tx: mpsc::Sender<QueuedDatagram>,
    queued_bytes: AtomicU64,
    last_activity: Mutex<Instant>,
    rate: Mutex<RateBucket>,
    counters: UdpCounters,
}

struct QueuedDatagram {
    bytes: Vec<u8>,
    _lease: AdmissionLease,
}

struct RateBucket {
    tokens: f64,
    last: Instant,
}

impl UdpFlow {
    fn enqueue(&self, bytes: Vec<u8>, lease: AdmissionLease) -> bool {
        let len = bytes.len() as u64;
        let limit = self.tunnel.tunnel.udp.queue_bytes;
        let mut current = self.queued_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(len) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        match self.tx.try_send(QueuedDatagram {
            bytes,
            _lease: lease,
        }) {
            Ok(()) => {
                *self.last_activity.lock().expect("last_activity 锁") = Instant::now();
                true
            }
            Err(_) => {
                self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                false
            }
        }
    }

    fn release(&self, len: usize) {
        self.queued_bytes.fetch_sub(len as u64, Ordering::Relaxed);
    }

    /// 每流令牌桶；`pps=0` 表示不限制。
    fn allow(&self, pps: u32) -> bool {
        if pps == 0 {
            return true;
        }
        let mut bucket = self.rate.lock().expect("rate 锁");
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        bucket.tokens = (bucket.tokens + elapsed * f64::from(pps)).min(f64::from(pps));
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

async fn run_udp_tunnel(
    app: Arc<App>,
    tunnel: Arc<Tunnel>,
    socket: Arc<UdpSocket>,
    ingress_pp: bool,
) {
    let runtime = Arc::new(UdpTunnel {
        tunnel: tunnel.clone(),
        socket,
        flows: Mutex::new(HashMap::new()),
        counters: UdpCounters::default(),
    });
    let mut buf = vec![0u8; srcp_core::udp::MAX_DATAGRAM];
    let mut stats = interval(UDP_STATS_INTERVAL);
    stats.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_snapshot = UdpSnapshot::default();
    loop {
        let (len, visitor) = tokio::select! {
            _ = stats.tick() => {
                let snapshot = runtime.counters.snapshot();
                if snapshot != last_snapshot {
                    log_udp_tunnel_stats(&tunnel, &runtime, &snapshot);
                    last_snapshot = snapshot;
                }
                continue;
            }
            received = runtime.socket.recv_from(&mut buf) => match received {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("UDP 隧道 {}/{} 接收失败：{error}", tunnel.user, tunnel.name);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = app.shutdown.notified() => break,
        };
        let (visitor, reply, dst_override, payload_start) = if ingress_pp {
            if !app.config.trusted_proxies.contains(visitor.ip()) {
                runtime.counters.record_drop(UdpDrop::Untrusted);
                continue;
            }
            let info = match srcp_proxy::parse(&buf[..len], srcp_proxy::ProxyProtocol::V2) {
                Ok(info) if info.protocol == srcp_proxy::Protocol::Datagram => info,
                Ok(_) | Err(_) => {
                    runtime.counters.record_drop(UdpDrop::ProxyInvalid);
                    continue;
                }
            };
            (
                info.source,
                visitor,
                Some(info.destination),
                info.header_len,
            )
        } else {
            (visitor, visitor, None, 0)
        };
        let payload = &buf[payload_start..len];
        if payload.len() > tunnel.udp.max_datagram {
            runtime.counters.record_drop(UdpDrop::Oversize);
            continue;
        }
        let Some(session) = app.session_for_client(&tunnel.client_id) else {
            runtime.counters.record_drop(UdpDrop::NoSession);
            continue;
        };

        let existing = runtime
            .flows
            .lock()
            .expect("udp flows 锁")
            .get(&visitor)
            .cloned();
        let flow = match existing {
            Some(flow) => flow,
            None => match create_udp_flow(
                app.clone(),
                runtime.clone(),
                session.clone(),
                visitor,
                reply,
                dst_override,
            ) {
                Some(flow) => {
                    runtime
                        .counters
                        .flows_started
                        .fetch_add(1, Ordering::Relaxed);
                    flow
                }
                None => {
                    runtime.counters.record_drop(UdpDrop::FlowLimit);
                    continue;
                }
            },
        };

        if !flow.allow(tunnel.udp.rate_limit_pps) {
            runtime.counters.record_drop(UdpDrop::RateLimit);
            flow.counters.record_drop(UdpDrop::RateLimit);
            continue;
        }
        let Some(lease) = session.admission.try_lease(payload.len() as u32) else {
            runtime.counters.record_drop(UdpDrop::Admission);
            flow.counters.record_drop(UdpDrop::Admission);
            continue;
        };
        if flow.enqueue(payload.to_vec(), lease) {
            runtime.counters.record_in(payload.len());
            flow.counters.record_in(payload.len());
        } else {
            runtime.counters.record_drop(UdpDrop::QueueFull);
            flow.counters.record_drop(UdpDrop::QueueFull);
        }
    }
}

fn log_udp_tunnel_stats(tunnel: &Tunnel, runtime: &UdpTunnel, snapshot: &UdpSnapshot) {
    let active = runtime.flows.lock().expect("udp flows 锁").len();
    println!(
        "UDP 隧道 {}/{} 统计：当前流 {active}，新建 {}，收 {} 报/{} B，发 {} 报/{} B，丢弃 {}（{}）",
        tunnel.user,
        tunnel.name,
        snapshot.flows_started,
        snapshot.in_datagrams,
        snapshot.in_bytes,
        snapshot.out_datagrams,
        snapshot.out_bytes,
        snapshot.drop_total(),
        format_drops(&snapshot.drops)
    );
}

fn create_udp_flow(
    app: Arc<App>,
    tunnel: Arc<UdpTunnel>,
    session: Arc<Session>,
    visitor: SocketAddr,
    reply: SocketAddr,
    dst_override: Option<SocketAddr>,
) -> Option<Arc<UdpFlow>> {
    let mut flows = tunnel.flows.lock().expect("udp flows 锁");
    if let Some(flow) = flows.get(&visitor) {
        return Some(flow.clone());
    }
    if flows.len() >= tunnel.tunnel.udp.max_flows {
        return None;
    }
    let (tx, rx) = mpsc::channel(tunnel.tunnel.udp.queue_depth);
    let flow = Arc::new(UdpFlow {
        tunnel: tunnel.clone(),
        visitor,
        reply,
        dst_override,
        tx,
        queued_bytes: AtomicU64::new(0),
        last_activity: Mutex::new(Instant::now()),
        rate: Mutex::new(RateBucket {
            tokens: f64::from(tunnel.tunnel.udp.rate_limit_pps),
            last: Instant::now(),
        }),
        counters: UdpCounters::default(),
    });
    flows.insert(visitor, flow.clone());
    drop(flows);

    let task_flow = flow.clone();
    let task_tunnel = tunnel.clone();
    srcp_transport::spawn_connection(async move {
        run_udp_flow(app, task_tunnel, session, task_flow, rx).await;
    });
    Some(flow)
}

async fn run_udp_flow(
    app: Arc<App>,
    tunnel: Arc<UdpTunnel>,
    session: Arc<Session>,
    flow: Arc<UdpFlow>,
    mut rx: mpsc::Receiver<QueuedDatagram>,
) {
    let visitor = flow.visitor;
    let result = udp_flow_inner(&app, &tunnel, &session, &flow, &mut rx).await;
    if let Err(error) = result {
        eprintln!(
            "UDP 隧道 {}/{} 访客 {visitor} 流结束：{error:#}",
            tunnel.tunnel.user, tunnel.tunnel.name
        );
    }

    // 有丢弃时输出该流的计数，便于区分“队列满/限速/准入不足”；
    // 无丢弃的正常流只计入隧道级周期统计，避免高 churn 场景刷屏。
    let snapshot = flow.counters.snapshot();
    if snapshot.drop_total() > 0 {
        println!(
            "UDP 隧道 {}/{} 访客 {visitor} 流关闭：收 {} 报/{} B，发 {} 报/{} B，丢弃 {}（{}）",
            tunnel.tunnel.user,
            tunnel.tunnel.name,
            snapshot.in_datagrams,
            snapshot.in_bytes,
            snapshot.out_datagrams,
            snapshot.out_bytes,
            snapshot.drop_total(),
            format_drops(&snapshot.drops)
        );
    }

    let mut flows = tunnel.flows.lock().expect("udp flows 锁");
    if flows
        .get(&visitor)
        .is_some_and(|current| Arc::ptr_eq(current, &flow))
    {
        flows.remove(&visitor);
    }
}

async fn udp_flow_inner(
    _app: &Arc<App>,
    tunnel: &Arc<UdpTunnel>,
    session: &Arc<Session>,
    flow: &Arc<UdpFlow>,
    rx: &mut mpsc::Receiver<QueuedDatagram>,
) -> Result<()> {
    let Some(connection) = session.choose_data() else {
        anyhow::bail!("没有可用的数据连接");
    };
    let (tx, mut stream_rx) = mpsc::channel(tunnel.tunnel.udp.queue_depth);
    let Some(stream_id) = connection.allocate(tx, Proto::Udp) else {
        connection.shutdown();
        anyhow::bail!("stream_id 耗尽");
    };

    let dst_addr = flow
        .dst_override
        .unwrap_or_else(|| udp_destination(&tunnel.socket, &tunnel.tunnel, flow.visitor));
    let open = Open {
        user: tunnel.tunnel.user.clone(),
        tunnel: tunnel.tunnel.name.clone(),
        proto: Proto::Udp,
        src_addr: flow.visitor.into(),
        dst_addr: dst_addr.into(),
    };
    if !connection
        .send(FrameType::Open, stream_id, open.encode()?)
        .await
    {
        connection.remove_stream(stream_id);
        anyhow::bail!("发送 Open 失败");
    }

    match timeout(OPEN_TIMEOUT, stream_rx.recv()).await {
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
            anyhow::bail!("对端拒绝 UDP 流：{status:?}");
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
            anyhow::bail!("等待 OpenAck 时收到非法事件");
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
            anyhow::bail!("UDP OpenAck 超时");
        }
    }

    let idle = tunnel.tunnel.udp.idle_timeout;
    let mut close_sent = false;
    loop {
        let deadline = *flow.last_activity.lock().expect("last_activity 锁") + idle;
        tokio::select! {
            _ = connection.notify.notified() => break,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                let _ = connection
                    .send(
                        FrameType::Close,
                        stream_id,
                        Close::rst(Status::IdleTimeout).encode().to_vec(),
                    )
                    .await;
                close_sent = true;
                break;
            }
            item = rx.recv() => {
                let Some(item) = item else { break };
                flow.release(item.bytes.len());
                if !send_datagram(&connection, stream_id, &item.bytes, connection.max_frame).await {
                    break;
                }
            }
            event = stream_rx.recv() => {
                match event {
                    Some(StreamEvent::Datagram { bytes, lease }) => {
                        if bytes.len() > tunnel.tunnel.udp.max_datagram {
                            drop(lease);
                            continue;
                        }
                        *flow.last_activity.lock().expect("last_activity 锁") = Instant::now();
                        match tunnel.socket.send_to(&bytes, flow.reply).await {
                            Ok(_) => {
                                tunnel.counters.record_out(bytes.len());
                                flow.counters.record_out(bytes.len());
                            }
                            Err(error) => {
                                eprintln!(
                                    "UDP 隧道 {}/{} 发往访客 {} 失败：{error}",
                                    tunnel.tunnel.user, tunnel.tunnel.name, flow.reply
                                );
                            }
                        }
                        drop(lease);
                    }
                    Some(StreamEvent::Close(_)) => {
                        close_sent = true;
                        break;
                    }
                    Some(StreamEvent::Closed) | None => break,
                    Some(StreamEvent::Data { .. }) => {
                        let _ = connection
                            .send(
                                FrameType::Close,
                                stream_id,
                                Close::rst(Status::ProtocolError).encode().to_vec(),
                            )
                            .await;
                        close_sent = true;
                        break;
                    }
                    Some(StreamEvent::OpenAck(_)) | Some(StreamEvent::WindowUpdate(_)) => {}
                }
            }
        }
    }

    if !close_sent {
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

async fn send_datagram(
    connection: &DataConnection,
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

fn udp_destination(socket: &UdpSocket, tunnel: &Tunnel, visitor: SocketAddr) -> SocketAddr {
    let local = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(tunnel.bind, tunnel.remote_port));
    let mut ip = normalize_ip(local.ip());
    if ip.is_unspecified() {
        ip = if visitor.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
    }
    if ip.is_ipv4() != visitor.is_ipv4() {
        ip = if visitor.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
    }
    SocketAddr::new(ip, local.port())
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(value) => value.to_ipv4_mapped().map_or(IpAddr::V6(value), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

async fn run_tunnel_listener(
    app: Arc<App>,
    tunnel: Arc<Tunnel>,
    listener: tokio::net::TcpListener,
    ingress_pp: bool,
) {
    let local = listener.local_addr().ok();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = app.shutdown.notified() => break,
        };
        match accepted {
            Ok((mut stream, peer)) => {
                let Some(session) = app.session_for_client(&tunnel.client_id) else {
                    drop(stream);
                    continue;
                };
                if ingress_pp {
                    let info =
                        match read_proxy_header(&mut stream, &app.config.trusted_proxies, peer)
                            .await
                        {
                            Ok(info) => info,
                            Err(error) => {
                                eprintln!(
                                    "隧道 {}/{} 入口 PP 解析失败（来源 {peer}）：{error:#}",
                                    tunnel.user, tunnel.name
                                );
                                continue;
                            }
                        };
                    if info.source.ip() != peer.ip() {
                        eprintln!(
                            "隧道 {}/{} 入口 PP 声称源 {} 与 socket 源 {peer} 不一致",
                            tunnel.user, tunnel.name, info.source
                        );
                    }
                    let app = app.clone();
                    let tunnel = tunnel.clone();
                    let source = info.source;
                    let destination = info.destination;
                    srcp_transport::spawn_connection(async move {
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
                    });
                    continue;
                }

                let app = app.clone();
                let tunnel = tunnel.clone();
                srcp_transport::spawn_connection(async move {
                    if let Err(error) =
                        handle_visitor(app, session, tunnel, stream, peer, local, None).await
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

async fn read_proxy_header(
    stream: &mut TcpStream,
    trusted: &crate::trust::TrustedProxies,
    peer: SocketAddr,
) -> Result<srcp_proxy::ProxyInfo> {
    if !trusted.contains(peer.ip()) {
        anyhow::bail!("源地址不在 trusted_proxies 中");
    }
    const SIGNATURE: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";
    let header = timeout(Duration::from_secs(5), async {
        let mut first = [0u8; 12];
        stream
            .read_exact(&mut first)
            .await
            .context("读取 PP 首部失败")?;
        if &first == SIGNATURE {
            let mut fixed = [0u8; 4];
            stream
                .read_exact(&mut fixed)
                .await
                .context("读取 PP v2 头失败")?;
            let length = u16::from_be_bytes([fixed[2], fixed[3]]) as usize;
            if 16 + length > srcp_proxy::MAX_HEADER_LEN {
                anyhow::bail!("PP v2 头超过 536 字节");
            }
            let mut rest = vec![0u8; length];
            stream
                .read_exact(&mut rest)
                .await
                .context("读取 PP v2 地址失败")?;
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
                let mut byte = [0u8; 1];
                stream
                    .read_exact(&mut byte)
                    .await
                    .context("读取 PP v1 头失败")?;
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

async fn handle_visitor(
    _app: Arc<App>,
    session: Arc<Session>,
    tunnel: Arc<Tunnel>,
    stream: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    dst_override: Option<SocketAddr>,
) -> Result<()> {
    let Some(connection) = session.choose_data() else {
        drop(stream);
        return Ok(());
    };
    let dst_addr = dst_override
        .or_else(|| stream.local_addr().ok())
        .or(local)
        .unwrap_or_else(|| SocketAddr::new(tunnel.bind, tunnel.remote_port));
    let (tx, mut rx) = mpsc::channel(64);
    let Some(stream_id) = connection.allocate(tx, Proto::Tcp) else {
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
    let mut close_status = Status::Canceled;
    let mut last_activity = Instant::now();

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
                        if let Err(error) = visitor_write.write_all(&bytes).await {
                            eprintln!(
                                "conn={} stream={stream_id} 写访客失败：{error}",
                                connection.id
                            );
                            reset = true;
                            break;
                        }
                        let amount = bytes.len() as u32;
                        drop(lease);
                        let (stream_grant, connection_grant) =
                            connection.restore_receive(stream_id, amount);
                        if stream_grant > 0 {
                            let _ = connection
                                .send(
                                    FrameType::WindowUpdate,
                                    stream_id,
                                    srcp_core::flow::encode_window_update(stream_grant).to_vec(),
                                )
                                .await;
                        }
                        if connection_grant > 0 {
                            let _ = connection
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
                    Some(StreamEvent::Close(close)) => {
                        if close.is_rst() {
                            break;
                        }
                        remote_done = true;
                        let _ = visitor_write.shutdown().await;
                    }
                    Some(StreamEvent::OpenAck(_)) => {}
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
            result = visitor_read.read(&mut buf[..limit]), if !local_done && limit > 0 => {
                match result {
                    Ok(0) => {
                        last_activity = Instant::now();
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
                        last_activity = Instant::now();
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
                        eprintln!(
                            "conn={} stream={stream_id} 读访客失败：{error}",
                            connection.id
                        );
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
                Close::rst(close_status).encode().to_vec(),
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
    use std::io;

    use srcp_core::crypto::{IdentityKey, PublicKey, TokenSecret};
    use srcp_core::flow::{CONNECTION_WINDOW, DEFAULT_BUFFER_BYTES, STREAM_WINDOW};
    use srcp_core::frame::{FrameDecoder, HEADER_LEN};
    use srcp_core::handshake::{ClientConfig, ClientHandshake};
    use srcp_transport::KcpOptions;
    use tokio::net::TcpListener;

    use crate::trust::TrustedProxies;

    fn connection_with_budget(id: u64, budget: u64) -> Arc<DataConnection> {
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
            recv_connection: Mutex::new(8 * 1024 * 1024),
            connection_recv_initial: 8 * 1024 * 1024,
            stream_recv_initial: 256 * 1024,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
            reassembly_budget: Arc::new(ReassemblyBudget::new(budget)),
            reassembly_dropped: AtomicU64::new(0),
        })
    }

    fn connection(id: u64) -> Arc<DataConnection> {
        connection_with_budget(id, MAX_REASSEMBLY_BYTES)
    }

    fn session(max: u16) -> Session {
        Session {
            id: 1,
            client_id: "client".to_owned(),
            attach_token: [7u8; 16],
            closed: AtomicBool::new(false),
            data: Mutex::new(DataPool::default()),
            max_data_connections: max,
            admission: Arc::new(Admission::new(32 * 1024 * 1024)),
            admission_notify: Arc::new(Notify::new()),
            reassembly_budget: Arc::new(ReassemblyBudget::new(MAX_REASSEMBLY_BYTES)),
        }
    }

    #[test]
    fn repeated_failures_block_and_expire() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "198.51.100.7".parse().expect("IP");
        for _ in 0..=(FAILURE_BURST as usize) {
            limiter.record_failure(ip);
        }
        assert!(limiter.is_blocked(ip));
        assert!(limiter.begin_handshake(ip, false).is_none());

        // 审计项 ⑤：失败按 /24 前缀聚合，同子网的其它 IP 一并封禁。
        let same_subnet: IpAddr = "198.51.100.200".parse().expect("IP");
        assert!(
            limiter.is_blocked(same_subnet),
            "同子网应被封禁（前缀聚合）"
        );

        // 不同子网不受影响。
        let other: IpAddr = "198.51.101.7".parse().expect("IP");
        assert!(limiter.begin_handshake(other, false).is_some());
        assert!(!limiter.is_blocked(other), "不同子网不应被封禁");
    }

    /// 审计项 ⑤：失败/封禁按 CIDR 前缀聚合，防止同子网轮换 IP 绕过按-IP 限流。
    #[test]
    fn failures_are_aggregated_by_cidr_prefix() {
        let limiter = Arc::new(Limiter::new());
        // 同一 /24 内轮换 12 个 IP，每个只失败 3 次（低于按-IP 阈值 10）：
        // 按-IP 限流不会封禁任何一个，但聚合到前缀后共 36 次失败应封禁网段。
        for host in 1..=12 {
            let ip: IpAddr = format!("203.0.113.{host}").parse().expect("IP");
            for _ in 0..3 {
                limiter.record_failure(ip);
            }
        }
        let probe: IpAddr = "203.0.113.50".parse().expect("IP");
        assert!(limiter.is_blocked(probe), "同子网聚合失败后应封禁该网段");

        let other: IpAddr = "198.51.100.1".parse().expect("IP");
        assert!(!limiter.is_blocked(other), "不同子网不应被封禁");
    }

    #[test]
    fn pending_handshakes_are_capped_per_ip() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "198.51.100.9".parse().expect("IP");
        let mut permits = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            permits.push(limiter.begin_handshake(ip, false).expect("槽位"));
        }
        assert!(limiter.begin_handshake(ip, false).is_none());
        drop(permits);
        assert!(limiter.begin_handshake(ip, false).is_some());
    }

    /// P0-1 止血版：KCP 占用独立握手池，洪泛不能耗尽 TCP/QUIC 共享配额。
    #[test]
    fn kcp_handshakes_use_independent_pool() {
        let limiter = Arc::new(Limiter::new());
        let mut permits = Vec::new();
        // 16 个 IP × 每 IP 16 个，正好填满 KCP 专用池。
        for host in 0..16 {
            let ip: IpAddr = format!("203.0.113.{host}").parse().expect("IP");
            for _ in 0..MAX_PENDING_PER_IP {
                permits.push(limiter.begin_handshake(ip, true).expect("KCP 槽位"));
            }
        }
        let fresh: IpAddr = "198.51.100.1".parse().expect("IP");
        assert!(
            limiter.begin_handshake(fresh, true).is_none(),
            "KCP 专用池满后应拒绝"
        );
        assert!(
            limiter.begin_handshake(fresh, false).is_some(),
            "共享池不应被 KCP 洪泛影响"
        );
        drop(permits);
        assert!(limiter.begin_handshake(fresh, true).is_some());
    }

    /// P0-1 止血版：KCP 与共享池的每 IP 计数相互独立。
    #[test]
    fn kcp_and_shared_per_ip_quotas_are_separate() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "203.0.113.20".parse().expect("IP");
        let mut kcp_permits = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            kcp_permits.push(limiter.begin_handshake(ip, true).expect("KCP 每 IP 槽位"));
        }
        assert!(limiter.begin_handshake(ip, true).is_none());
        assert!(
            limiter.begin_handshake(ip, false).is_some(),
            "同 IP 的共享池配额不应被 KCP 占用"
        );
        drop(kcp_permits);
        assert!(limiter.begin_handshake(ip, true).is_some());
    }

    #[test]
    fn datagram_reassembly_budget_drops_and_releases() {
        let connection = connection_with_budget(1, 8);
        let (tx, _rx) = mpsc::channel(1);
        let first = connection.allocate(tx, Proto::Udp).expect("流 1");
        let (tx, _rx) = mpsc::channel(1);
        let second = connection.allocate(tx, Proto::Udp).expect("流 2");

        let start = srcp_core::udp::datagram_flags(true, false);
        assert_eq!(
            connection
                .push_datagram(first, start, b"123456")
                .expect("首片"),
            None
        );
        assert_eq!(connection.reassembly_budget.used(), 6);
        assert_eq!(connection.take_reassembly_dropped(), 0);

        // 第二流的首片放不进剩余预算：整报丢弃，且不污染已占用的 6 字节。
        assert_eq!(
            connection
                .push_datagram(second, start, b"abcdef")
                .expect("超预算首片"),
            None
        );
        assert_eq!(connection.reassembly_budget.used(), 6);
        assert_eq!(connection.take_reassembly_dropped(), 1);
        // 该流残片已被清空，后续中间片是协议错误。
        let middle = srcp_core::udp::datagram_flags(false, true);
        assert!(connection.push_datagram(second, middle, b"x").is_err());

        // 关闭流时归还占用。
        connection.remove_stream(first);
        assert_eq!(connection.reassembly_budget.used(), 0);
    }

    #[test]
    fn receive_window_rejects_overrun_and_restores() {
        let connection = connection(1);
        let (tx, _rx) = mpsc::channel(1);
        let stream_id = connection.allocate(tx, Proto::Tcp).expect("流");
        assert!(connection.consume_receive(stream_id, 256 * 1024).is_ok());
        assert!(connection.consume_receive(stream_id, 1).is_err());
        let (stream_grant, connection_grant) = connection.restore_receive(stream_id, 256 * 1024);
        assert_eq!(stream_grant, 256 * 1024);
        assert_eq!(connection_grant, 256 * 1024);
        assert_eq!(connection.restore_receive(stream_id, 1), (0, 0));
        // 迟到 Data 容忍：未知流返回 Ok(false)，丢弃且不记账。
        assert!(
            !connection
                .consume_receive(stream_id + 1, 1)
                .expect("未知流应容忍")
        );
    }

    /// P2（迟到 Data 容忍）：未知流的 Data/Datagram 丢弃而非协议错误。
    #[test]
    fn late_frames_for_unknown_streams_are_tolerated() {
        let connection = connection(1);
        assert!(!connection.consume_receive(999, 1).expect("未知流应容忍"));
        assert_eq!(
            connection
                .push_datagram(999, srcp_core::udp::datagram_flags(true, true), b"x")
                .expect("未知流应容忍"),
            None
        );
        assert_eq!(connection.reassembly_budget.used(), 0);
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
        first.allocate(tx, Proto::Tcp);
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

    /// 握手测试夹具：回环 TCP 上的客户端侧帧收发。
    ///
    /// 手工按帧编解码而不是复用 `FramedStream`，便于发送被篡改的帧：
    /// 篡改只翻转 payload 字节，帧头与长度保持不变。
    struct LoopbackClient {
        stream: TcpStream,
        decoder: FrameDecoder,
    }

    impl LoopbackClient {
        async fn connect(addr: SocketAddr) -> Self {
            let stream = TcpStream::connect(addr).await.expect("连接服务端");
            Self {
                stream,
                decoder: FrameDecoder::new(),
            }
        }

        async fn write_frame(&mut self, frame: &Frame) {
            self.stream.write_all(&frame.encode()).await.expect("写帧");
        }

        /// 发送 MAC 被破坏的 Auth：payload 首字节翻转，帧结构不变。
        async fn write_tampered_auth(&mut self, auth: &Frame) {
            let mut wire = auth.encode();
            wire[HEADER_LEN] ^= 1;
            self.stream.write_all(&wire).await.expect("写篡改 Auth");
        }

        async fn read_frame(&mut self) -> io::Result<Frame> {
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(frame) = self
                    .decoder
                    .next(MAX_HANDSHAKE_PAYLOAD as u32)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                {
                    return Ok(frame);
                }
                let read = self.stream.read(&mut chunk).await?;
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

    /// 握手测试夹具：一个身份、一个 token、allowed key_id 集合与最小 `Config`/`App`。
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
            kcp: KcpOptions::default(),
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

    /// 客户端握手配置：与 `server_handshake` 的容量与套件保持兼容。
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

    /// 回归保护：握手成功路径在真实回环 TCP 上完整走通
    /// （Hello → HelloAck → Auth → AuthAck）：`server_handshake` 返回
    /// `ServerLink`，客户端也能验证 `AuthAck` 并完成握手。
    #[tokio::test]
    async fn handshake_over_loopback_tcp_succeeds() {
        let HandshakeFixture {
            app,
            identity,
            token,
            allowed,
        } = handshake_app();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定回环端口");
        let mut client = LoopbackClient::connect(listener.local_addr().expect("监听地址")).await;
        let (server_stream, peer) = listener.accept().await.expect("接受连接");
        let local = server_stream.local_addr().expect("服务端本端地址");

        let server = async {
            let stream = Stream::tcp(server_stream, peer, local);
            let transport = stream.transport();
            let mut framed = FramedStream::new(stream);
            server_handshake(&app, &mut framed, &allowed, transport).await
        };
        let client_side = async {
            let rng = SystemRandom::new();
            let mut handshake = ClientHandshake::new(client_config(identity.public, &token.secret))
                .expect("客户端握手");
            let hello = handshake.start(&rng).expect("Hello");
            client.write_frame(&hello).await;
            let ack = client.read_frame().await.expect("读取 HelloAck");
            let auth = handshake.on_hello_ack(&ack).expect("Auth");
            client.write_frame(&auth).await;
            let auth_ack = client.read_frame().await.expect("读取 AuthAck");
            handshake.on_auth_ack(&auth_ack).expect("客户端完成")
        };
        let (server_result, client_established) = tokio::join!(server, client_side);

        let link = match server_result {
            Ok(link) => link,
            Err(failure) => panic!("握手应成功，实际失败：{}", failure.error),
        };
        assert_eq!(link.identity.id, identity.id);
        assert_eq!(link.token.client_id, token.client_id);
        assert_eq!(link.stream_window, STREAM_WINDOW);
        assert_eq!(link.connection_window, CONNECTION_WINDOW);
        assert_eq!(link.buffer_bytes, DEFAULT_BUFFER_BYTES);
        // TCP 传输使用应用层 AEAD：客户端必须派生出会话密钥。
        assert!(client_established.session_keys.is_some());
        assert_eq!(client_established.max_frame, 16 * 1024);
    }

    /// 回归保护：Hello 引用未知 identity key_id 时，`server_handshake` 必须在
    /// MAC 验证之前失败（`mac_verified=false`）；此类失败不进入失败记账。
    #[tokio::test]
    async fn unknown_identity_hello_is_pre_mac_failure() {
        let HandshakeFixture {
            app,
            identity: _,
            token,
            allowed,
        } = handshake_app();
        let rng = SystemRandom::new();
        let (other_key, _) = IdentityKey::generate(&rng).expect("生成另一个身份");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定回环端口");
        let mut client = LoopbackClient::connect(listener.local_addr().expect("监听地址")).await;
        let (server_stream, peer) = listener.accept().await.expect("接受连接");
        let local = server_stream.local_addr().expect("服务端本端地址");

        let server = async {
            let stream = Stream::tcp(server_stream, peer, local);
            let transport = stream.transport();
            let mut framed = FramedStream::new(stream);
            server_handshake(&app, &mut framed, &allowed, transport).await
        };
        let client_side = async {
            // 客户端选择另一个身份的 key_id；服务端 allowed 中没有它。
            let mut handshake =
                ClientHandshake::new(client_config(*other_key.public(), &token.secret))
                    .expect("客户端握手");
            let hello = handshake.start(&rng).expect("Hello");
            client.write_frame(&hello).await;
        };
        let (server_result, _) = tokio::join!(server, client_side);

        let failure = match server_result {
            Ok(_) => panic!("未知身份应失败"),
            Err(failure) => failure,
        };
        assert!(!failure.mac_verified, "未知身份是 MAC 之前的失败");
        assert_eq!(failure.error, Error::UnknownIdentity);
        assert!(
            app.limiter.failures.lock().expect("failures 锁").is_empty(),
            "预认证失败不应记账"
        );
    }

    /// 回归保护：客户端完成 Hello/HelloAck 后发送篡改的 Auth，`finish()` 返回
    /// `BadMac`；`server_handshake` 必须把它归类为 MAC 之后的失败
    /// （`mac_verified=true`）——这是唯一会记账并回应的失败类别。
    #[tokio::test]
    async fn tampered_auth_is_post_mac_failure() {
        let HandshakeFixture {
            app,
            identity,
            token,
            allowed,
        } = handshake_app();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定回环端口");
        let mut client = LoopbackClient::connect(listener.local_addr().expect("监听地址")).await;
        let (server_stream, peer) = listener.accept().await.expect("接受连接");
        let local = server_stream.local_addr().expect("服务端本端地址");

        let server = async {
            let stream = Stream::tcp(server_stream, peer, local);
            let transport = stream.transport();
            let mut framed = FramedStream::new(stream);
            server_handshake(&app, &mut framed, &allowed, transport).await
        };
        let client_side = async {
            let rng = SystemRandom::new();
            let mut handshake = ClientHandshake::new(client_config(identity.public, &token.secret))
                .expect("客户端握手");
            let hello = handshake.start(&rng).expect("Hello");
            client.write_frame(&hello).await;
            let ack = client.read_frame().await.expect("读取 HelloAck");
            let auth = handshake.on_hello_ack(&ack).expect("Auth");
            // 篡改 Auth 的 MAC：帧类型与长度不变，只有 MAC 内容被破坏。
            client.write_tampered_auth(&auth).await;
        };
        let (server_result, _) = tokio::join!(server, client_side);

        let failure = match server_result {
            Ok(_) => panic!("篡改 MAC 应失败"),
            Err(failure) => failure,
        };
        assert!(failure.mac_verified, "BadMac 是 MAC 验证之后的失败");
        assert_eq!(failure.error, Error::BadMac);
    }

    /// 回归保护（P0-2 止血版失败策略）：`handle_connection` 只对 MAC 验证之后
    /// 的失败记账并回应 `HandshakeError` 诊断帧；预认证失败既不记账也不回应，
    /// 防止 UDP 源伪造下的封禁污染与放大回应。
    #[tokio::test]
    async fn handshake_failure_policy_records_only_post_mac_failures() {
        let HandshakeFixture {
            app,
            identity,
            token,
            allowed,
        } = handshake_app();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定回环端口");
        let local = listener.local_addr().expect("监听地址");

        // 第一轮：预认证失败（Hello 引用未知 identity）——不记账、不回应。
        let pre_mac_result = {
            let mut client = LoopbackClient::connect(local).await;
            let (server_stream, peer) = listener.accept().await.expect("接受连接");
            let server_local = server_stream.local_addr().expect("服务端本端地址");
            let stream = Stream::tcp(server_stream, peer, server_local);
            let server_app = app.clone();
            let server_allowed = allowed.clone();
            let server = async move {
                handle_connection(server_app, stream, server_local, server_allowed).await
            };
            let client_side = async {
                let rng = SystemRandom::new();
                let (other_key, _) = IdentityKey::generate(&rng).expect("生成另一个身份");
                let mut handshake =
                    ClientHandshake::new(client_config(*other_key.public(), &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello).await;
                // 不回应：客户端只会读到连接关闭（EOF）。
                let error = client.read_frame().await.expect_err("不应收到回应帧");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            };
            let (server_result, _) = tokio::join!(server, client_side);
            server_result
        };
        assert!(pre_mac_result.is_err(), "握手失败应返回 Err");
        assert!(
            app.limiter.failures.lock().expect("failures 锁").is_empty(),
            "预认证失败不应记账"
        );

        // 第二轮：MAC 之后的失败（篡改 Auth）——记账并回应 BadMac 诊断帧。
        let (post_mac_result, post_mac_peer) = {
            let mut client = LoopbackClient::connect(local).await;
            let (server_stream, peer) = listener.accept().await.expect("接受连接");
            let server_local = server_stream.local_addr().expect("服务端本端地址");
            let stream = Stream::tcp(server_stream, peer, server_local);
            let server_app = app.clone();
            let server_allowed = allowed.clone();
            let server = async move {
                handle_connection(server_app, stream, server_local, server_allowed).await
            };
            let client_side = async {
                let rng = SystemRandom::new();
                let mut handshake =
                    ClientHandshake::new(client_config(identity.public, &token.secret))
                        .expect("客户端握手");
                let hello = handshake.start(&rng).expect("Hello");
                client.write_frame(&hello).await;
                let ack = client.read_frame().await.expect("读取 HelloAck");
                let auth = handshake.on_hello_ack(&ack).expect("Auth");
                client.write_tampered_auth(&auth).await;
                // MAC 之后的失败必须回应一个 HandshakeError 诊断帧。
                let error_frame = client.read_frame().await.expect("应收到 HandshakeError");
                assert_eq!(error_frame.frame_type(), FrameType::HandshakeError);
                let diagnostic =
                    HandshakeError::decode(error_frame.payload()).expect("解码 HandshakeError");
                assert_eq!(diagnostic.status, Status::BadMac);
            };
            let (server_result, _) = tokio::join!(server, client_side);
            (server_result, peer)
        };
        assert!(post_mac_result.is_err(), "握手失败应返回 Err");

        // 策略副作用：只有 MAC 之后的失败进入 limiter 记账。
        // 先取出结果再释放锁，避免持锁调用 `is_blocked` 造成自死锁。
        let recorded = app
            .limiter
            .failures
            .lock()
            .expect("failures 锁")
            .contains_key(&failure_prefix(post_mac_peer.ip()));
        assert!(recorded, "MAC 后的失败应记账");
        assert!(
            !app.limiter.is_blocked(post_mac_peer.ip()),
            "单次失败不应立即封禁"
        );
    }

    /// 优雅关闭（审计项 ②）：收到 shutdown 信号后，控制监听必须停止接受循环
    /// 并让任务退出，不再接受新连接。
    #[tokio::test]
    async fn control_listener_stops_on_shutdown() {
        let HandshakeFixture { app, allowed, .. } = handshake_app();
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定回环端口");
        let address = tcp.local_addr().expect("监听地址");
        let task_app = app.clone();
        let handle = tokio::spawn(async move {
            run_control_listener(task_app, address, Listener::Tcp(tcp), allowed).await;
        });
        // 让监听任务进入 accept 循环并登记 shutdown 等待者，避免 notify 竞态。
        tokio::time::sleep(Duration::from_millis(100)).await;
        app.shutdown.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("控制监听应在 shutdown 后退出")
            .expect("监听任务不应 panic");
    }

    /// 优雅关闭（审计项 ②）：`notify_sessions_goaway` 向每个活跃会话的数据连接
    /// 发送 `GoAway{normal}`，让客户端尽早知晓服务端下线。
    #[tokio::test]
    async fn notify_sessions_goaway_sends_normal_to_data_connections() {
        let HandshakeFixture { app, .. } = handshake_app();
        let (tx, mut rx) = mpsc::channel(4);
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
            reassembly_budget: Arc::new(ReassemblyBudget::new(MAX_REASSEMBLY_BYTES)),
            reassembly_dropped: AtomicU64::new(0),
        });
        let session = session(1);
        assert!(matches!(
            session.add_data(connection.clone()),
            AttachOutcome::Ok
        ));
        app.sessions
            .lock()
            .expect("sessions 锁")
            .insert(session.id, Arc::new(session));

        notify_sessions_goaway(&app);

        let outbound = rx.recv().await.expect("应收到 GoAway 帧");
        match outbound {
            Outbound::Frame {
                frame_type,
                payload,
                ..
            } => {
                assert_eq!(frame_type, FrameType::GoAway);
                let goaway = srcp_core::session::GoAway::decode(&payload).expect("解码 GoAway");
                assert_eq!(goaway.code, GoAwayCode::Normal);
            }
            Outbound::Shutdown => panic!("优雅关闭应发 GoAway 帧而非 Shutdown"),
        }
    }
}
