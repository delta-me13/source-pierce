use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use kcp::{KCP_OVERHEAD, get_conv, get_sn};
use ring::rand::{SecureRandom, SystemRandom};
use srcp_core::crypto::{COOKIE_BLOB_LEN, CookieSealer};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::session::KcpSession;
use super::stream::KcpStream;
use super::{KcpOptions, KcpServerOptions, lock};

/// KCP `PUSH` 命令。
const KCP_CMD_PUSH: u8 = 81;

/// mux 级 cookie 包命令（ADR-0021）。KCP 状态机只认 81..=84，其余命令会被
/// `Error::UnsupportedCmd` 拒绝；两端 mux 在喂给会话前先识别 cmd=90，因此
/// cookie 包不会进入 KCP 状态机。复用 KCP 头布局：conv 仍在偏移 0（LE），
/// `get_conv` 可用。
const COOKIE_CMD: u8 = 90;
/// cookie 包类型：服务端挑战。
const COOKIE_CHALLENGE: u8 = 1;
/// cookie 包类型：客户端回显。
const COOKIE_RETRY: u8 = 2;
/// cookie 包头部：conv(4) + cmd(1) + kind(1)。
const COOKIE_HEADER_LEN: usize = 6;
/// cookie 包总长：头部 + 密封 blob。
const COOKIE_PACKET_LEN: usize = COOKIE_HEADER_LEN + COOKIE_BLOB_LEN;

/// 预认证回调：返回 false 时在创建会话前丢弃该包。
pub type Admit = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

enum Role {
    Client,
    Server {
        accept_tx: mpsc::Sender<(Arc<KcpSession>, SocketAddr)>,
    },
}

/// 服务端 cookie 门控配置（ADR-0021）；客户端只回显挑战、不启用。
#[derive(Clone, Copy)]
struct CookieGate {
    /// 是否启用无状态 cookie 可达性预认证。
    enabled: bool,
    /// cookie 有效期。
    ttl: Duration,
    /// cookie 密钥轮换周期（惰性触发于 `seal`）。
    rotation: Duration,
}

/// 把 `SocketAddr` 序列化成绑定字节（family + IP + 端口），供 cookie 密封使用。
/// 固定 19 字节：`family(1) ‖ ip(16，v4 占前 4 字节) ‖ port(2, BE)`。
fn addr_binding(addr: SocketAddr) -> [u8; 19] {
    let mut out = [0u8; 19];
    out[0] = if addr.is_ipv4() { 4 } else { 6 };
    match addr.ip() {
        IpAddr::V4(v4) => out[1..5].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out[1..17].copy_from_slice(&v6.octets()),
    }
    out[17..19].copy_from_slice(&addr.port().to_be_bytes());
    out
}

/// 构造 mux 级 cookie 包：conv(LE) + cmd=90 + kind + blob。
fn build_cookie_packet(conv: u32, kind: u8, blob: &[u8; COOKIE_BLOB_LEN]) -> Vec<u8> {
    let mut packet = vec![0u8; COOKIE_PACKET_LEN];
    packet[..4].copy_from_slice(&conv.to_le_bytes());
    packet[4] = COOKIE_CMD;
    packet[5] = kind;
    packet[COOKIE_HEADER_LEN..].copy_from_slice(blob);
    packet
}

/// 一个 UDP socket 上的 KCP 会话复用器。
pub(crate) struct KcpMux {
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    options: KcpOptions,
    role: Role,
    sessions: Mutex<HashMap<(SocketAddr, u32), Arc<KcpSession>>>,
    /// 每 IP 会话计数；容量检查 O(1)，不再扫描整表（P1-3）。
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    admit: Option<Admit>,
    max_sessions: usize,
    max_sessions_per_ip: usize,
    next_conv: AtomicU32,
    rng: SystemRandom,
    last_capacity_log: AtomicU64,
    recv_task: Mutex<Option<JoinHandle<()>>>,
    /// 服务端 cookie 密封器；`None` 表示未启用（止血版行为）。
    cookie: Option<CookieSealer>,
}

impl KcpMux {
    async fn start(
        socket: Arc<UdpSocket>,
        options: KcpOptions,
        role: Role,
        admit: Option<Admit>,
        max_sessions: usize,
        max_sessions_per_ip: usize,
        cookie: CookieGate,
    ) -> io::Result<Arc<Self>> {
        options.validate()?;
        let local = socket.local_addr()?;
        // 仅服务端在启用 cookie 时构造密封器；客户端只回显挑战、无需密钥。
        // 密钥生成失败 fail-closed（审计 L-2）：宁拒绝启动监听，不静默用全零密钥。
        let cookie_sealer = if matches!(role, Role::Server { .. }) && cookie.enabled {
            Some(
                CookieSealer::generate(cookie.ttl, cookie.rotation).map_err(|error| {
                    io::Error::other(format!("cookie 密钥生成失败（fail-closed）：{error}"))
                })?,
            )
        } else {
            None
        };
        let mux = Arc::new(Self {
            socket: socket.clone(),
            local,
            options,
            role,
            sessions: Mutex::new(HashMap::new()),
            per_ip: Mutex::new(HashMap::new()),
            admit,
            max_sessions: max_sessions.max(1),
            max_sessions_per_ip: max_sessions_per_ip.max(1),
            next_conv: AtomicU32::new(1),
            rng: SystemRandom::new(),
            last_capacity_log: AtomicU64::new(0),
            recv_task: Mutex::new(None),
            cookie: cookie_sealer,
        });
        let weak = Arc::downgrade(&mux);
        let task = tokio::spawn(recv_loop(weak, socket));
        *lock(&mux.recv_task) = Some(task);
        Ok(mux)
    }

    /// 处理一个入站数据报。返回 `Some(packet)` 表示需要回送一个 mux 级 cookie
    /// 包（挑战或回显），由 `recv_loop` 发回同一 peer。
    fn handle_datagram(self: &Arc<Self>, peer: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < KCP_OVERHEAD {
            return None;
        }
        let conv = get_conv(packet);

        // mux 级 cookie 包优先识别：先于会话路由与 KCP 状态机，避免把 cmd=90
        // 喂给会话（KCP 会以 UnsupportedCmd 拒绝）。
        if packet[4] == COOKIE_CMD {
            return self.handle_cookie_packet(peer, conv, packet);
        }

        if let Some(session) = lock(&self.sessions).get(&(peer, conv)).cloned() {
            session.input(packet);
            return None;
        }

        if !matches!(self.role, Role::Server { .. }) {
            return None;
        }
        // 新会话只接受首个 PUSH(sn=0)。这样服务端重启后，旧连接的中段
        // 包（sn>0）不会反复重建会话，也不会把重传噪声计入握手失败。
        if packet.len() <= KCP_OVERHEAD || get_sn(packet) != 0 || packet[4] != KCP_CMD_PUSH {
            return None;
        }

        // 已封禁 IP 直接丢弃：不建会话、也不回 cookie 挑战（审计项 ②，
        // 对齐 ADR-0020 第 8 条）。挑战签发前先查 admit，避免向已封禁源回包。
        if let Some(admit) = &self.admit
            && !admit(peer.ip())
        {
            return None;
        }

        // cookie 门控（ADR-0021）：启用时首包只回挑战、不建会话、不分配缓冲；
        // 客户端回显并验证通过后才建会话。伪造源收不到挑战、无法回显，拿不到会话。
        if let Some(sealer) = &self.cookie {
            return Some(self.build_challenge(peer, conv, sealer));
        }

        self.create_session(peer, conv, Some(packet));
        None
    }

    /// 处理 mux 级 cookie 包：挑战回显（客户端）、回显验证建会话（服务端）。
    fn handle_cookie_packet(
        self: &Arc<Self>,
        peer: SocketAddr,
        conv: u32,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        if packet.len() < COOKIE_PACKET_LEN {
            return None;
        }
        let kind = packet[5];
        let blob: &[u8; COOKIE_BLOB_LEN] = packet[COOKIE_HEADER_LEN..COOKIE_PACKET_LEN]
            .try_into()
            .expect("cookie 包长度已校验");
        match kind {
            COOKIE_CHALLENGE => {
                // 客户端：原样回显 cookie，无需密钥、无需存储。服务端不回显
                // 挑战（只验证回显），避免向伪造源反射包（审计项 ①）。
                if matches!(self.role, Role::Client) {
                    Some(build_cookie_packet(conv, COOKIE_RETRY, blob))
                } else {
                    None
                }
            }
            COOKIE_RETRY => {
                // 服务端：验证 cookie 通过后才建会话。回显包不携带 PUSH 数据，
                // 首个数据段由客户端 KCP 在无 ACK 时重传送达（建连 +~1 RTO）。
                let Some(sealer) = &self.cookie else {
                    return None;
                };
                let binding = addr_binding(peer);
                if sealer
                    .verify(blob, &binding, conv, super::now_millis_u64())
                    .is_err()
                {
                    // 验证失败/过期：丢弃。客户端 KCP 会重传首包触发重新挑战，自愈。
                    return None;
                }
                self.create_session(peer, conv, None);
                None
            }
            _ => None,
        }
    }

    /// 用当前密钥签发挑战并构造回送包。
    fn build_challenge(&self, peer: SocketAddr, conv: u32, sealer: &CookieSealer) -> Vec<u8> {
        let binding = addr_binding(peer);
        let issued_at = super::now_millis_u64();
        let blob = sealer.seal(&binding, conv, issued_at);
        build_cookie_packet(conv, COOKIE_CHALLENGE, &blob)
    }

    /// 预认证 + 容量检查通过后创建会话并入 accept 队列。
    ///
    /// `feed` 为触发创建的包（PUSH 分支传入，P1-5）；cookie 回显分支传 `None`，
    /// 首个数据段等待 KCP 重传送达。
    fn create_session(self: &Arc<Self>, peer: SocketAddr, conv: u32, feed: Option<&[u8]>) {
        if let Some(admit) = &self.admit
            && !admit(peer.ip())
        {
            return;
        }
        if self.at_capacity(peer.ip()) {
            let now = super::now_millis_u64();
            let last = self.last_capacity_log.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= 1000
                && self
                    .last_capacity_log
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                eprintln!("KCP 会话容量已满，拒绝 {peer} conv={conv}");
            }
            return;
        }

        let session = match KcpSession::new(
            conv,
            peer,
            self.local,
            self.socket.clone(),
            self.options,
            Arc::downgrade(self),
        ) {
            Ok(session) => session,
            Err(error) => {
                eprintln!("KCP 创建会话失败：{error}");
                return;
            }
        };

        {
            let mut sessions = lock(&self.sessions);
            if sessions.contains_key(&(peer, conv)) {
                return;
            }
            let over_total = sessions.len() >= self.max_sessions;
            let over_ip = lock(&self.per_ip).get(&peer.ip()).copied().unwrap_or(0)
                >= self.max_sessions_per_ip;
            if over_total || over_ip {
                drop(sessions);
                session.close_now();
                return;
            }
            sessions.insert((peer, conv), session.clone());
            *lock(&self.per_ip).entry(peer.ip()).or_insert(0) += 1;
        }
        if session.spawn().is_err() {
            // spawn 失败已在 finish 中清理会话表与 per_ip；不再喂包、不入 accept。
            return;
        }
        if let Some(packet) = feed {
            // 触发创建的首包必须喂给会话：否则对端的首个数据段被丢弃，
            // 要等 KCP 重传才能到达，握手与首包延迟一个 RTO（P1-5）。
            session.input(packet);
        }

        if let Role::Server { accept_tx } = &self.role
            && accept_tx.try_send((session.clone(), peer)).is_err()
        {
            self.remove(peer, conv);
            session.close_now();
        }
    }

    fn at_capacity(&self, ip: IpAddr) -> bool {
        let sessions = lock(&self.sessions);
        if sessions.len() >= self.max_sessions {
            return true;
        }
        lock(&self.per_ip).get(&ip).copied().unwrap_or(0) >= self.max_sessions_per_ip
    }

    /// 测试观测：当前会话表大小（审计项 ③ 泄漏验证用）。
    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        lock(&self.sessions).len()
    }

    /// 测试观测：某 IP 的会话计数（审计项 ③ 泄漏验证用）。
    #[cfg(test)]
    pub(crate) fn per_ip_count(&self, ip: IpAddr) -> usize {
        lock(&self.per_ip).get(&ip).copied().unwrap_or(0)
    }

    pub(crate) fn remove(&self, peer: SocketAddr, conv: u32) {
        let mut sessions = lock(&self.sessions);
        if sessions.remove(&(peer, conv)).is_none() {
            return;
        }
        let mut per_ip = lock(&self.per_ip);
        if let Some(count) = per_ip.get_mut(&peer.ip()) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_ip.remove(&peer.ip());
            }
        }
    }

    fn add_client(self: &Arc<Self>, peer: SocketAddr) -> io::Result<Arc<KcpSession>> {
        for _ in 0..16 {
            let conv = self.alloc_conv();
            if lock(&self.sessions).contains_key(&(peer, conv)) {
                continue;
            }
            let session = KcpSession::new(
                conv,
                peer,
                self.local,
                self.socket.clone(),
                self.options,
                Arc::downgrade(self),
            )?;
            {
                let mut sessions = lock(&self.sessions);
                if sessions.contains_key(&(peer, conv)) {
                    continue;
                }
                sessions.insert((peer, conv), session.clone());
            }
            *lock(&self.per_ip).entry(peer.ip()).or_insert(0) += 1;
            if session.spawn().is_err() {
                // spawn 失败已在 finish 中清理会话表与 per_ip；换下一个 conv 重试。
                continue;
            }
            return Ok(session);
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "KCP 无法分配唯一 conv",
        ))
    }

    fn alloc_conv(&self) -> u32 {
        for _ in 0..16 {
            let mut bytes = [0u8; 4];
            if self.rng.fill(&mut bytes).is_ok() {
                let conv = u32::from_le_bytes(bytes);
                if conv != 0 {
                    return conv;
                }
            } else {
                let conv = self.next_conv.fetch_add(1, Ordering::Relaxed);
                return conv.max(1);
            }
        }
        self.next_conv.fetch_add(1, Ordering::Relaxed).max(1)
    }
}

impl Drop for KcpMux {
    fn drop(&mut self) {
        if let Some(task) = lock(&self.recv_task).take() {
            task.abort();
        }
        let sessions: Vec<_> = lock(&self.sessions)
            .drain()
            .map(|(_, session)| session)
            .collect();
        for session in sessions {
            session.close_now();
        }
    }
}

async fn recv_loop(weak: Weak<KcpMux>, socket: Arc<UdpSocket>) {
    let mut buffer = vec![0u8; 65536];
    loop {
        if weak.strong_count() == 0 {
            break;
        }
        match socket.recv_from(&mut buffer).await {
            Ok((size, peer)) => {
                let Some(mux) = weak.upgrade() else {
                    break;
                };
                if let Some(outgoing) = mux.handle_datagram(peer, &buffer[..size]) {
                    // 回送 cookie 包到同一 peer。UDP 小报文发送不阻塞；失败时丢弃，
                    // 客户端 KCP 重传首包 + 服务端重新挑战可自愈。
                    if let Err(error) = socket.send_to(&outgoing, peer).await {
                        eprintln!("KCP cookie 包发送失败 peer={peer}：{error}");
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) =>
            {
                // Windows 上向已关闭的 UDP 端口发包后，下一次 recv_from 会
                // 收到 ICMP 端口不可达映射的 WSAECONNRESET；它不是监听器错误。
                continue;
            }
            Err(error) => {
                eprintln!("KCP UDP 接收失败 local={:?}：{error}", socket.local_addr());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// 客户端 KCP 连接器；所有 `KcpStream` 共用一个 UDP socket。
pub struct KcpConnector {
    mux: Arc<KcpMux>,
    peer: SocketAddr,
}

impl KcpConnector {
    /// 创建连接器并绑定客户端 UDP socket。
    pub async fn new(peer: SocketAddr, options: KcpOptions) -> io::Result<Self> {
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await?;
        // 客户端不启用 cookie 门控（只回显服务端挑战），传 false。
        let mux = KcpMux::start(
            Arc::new(socket),
            options,
            Role::Client,
            None,
            4096,
            64,
            CookieGate {
                enabled: false,
                ttl: Duration::from_secs(30),
                rotation: Duration::from_secs(300),
            },
        )
        .await?;
        Ok(Self { mux, peer })
    }

    /// 新建一条 KCP 连接（一个 conv）。
    pub fn connect(&self) -> io::Result<KcpStream> {
        let session = self.mux.add_client(self.peer)?;
        Ok(KcpStream::new(session))
    }

    /// 本端 UDP 地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.mux.local)
    }

    /// 测试观测：当前会话表大小（审计项 ③ 泄漏验证用）。
    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.mux.session_count()
    }
}

/// 服务端 KCP 监听器。
pub struct KcpListener {
    mux: Arc<KcpMux>,
    accept_rx: mpsc::Receiver<(Arc<KcpSession>, SocketAddr)>,
}

impl KcpListener {
    /// 绑定监听地址；不启用预认证过滤。
    pub async fn bind(address: SocketAddr, options: KcpServerOptions) -> io::Result<Self> {
        Self::bind_with_admission(address, options, None).await
    }

    /// 绑定监听地址，并在创建新会话前调用 `admit`。
    ///
    /// `admit` 返回 false 时直接丢弃该包，不创建会话、不进入 accept 队列。
    pub async fn bind_with_admission(
        address: SocketAddr,
        options: KcpServerOptions,
        admit: Option<Admit>,
    ) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(address).await?);
        let (accept_tx, accept_rx) = mpsc::channel(options.accept_backlog.max(1));
        let mux = KcpMux::start(
            socket,
            options.kcp,
            Role::Server { accept_tx },
            admit,
            options.max_sessions,
            options.max_sessions_per_ip,
            CookieGate {
                enabled: options.cookie,
                ttl: options.cookie_ttl,
                rotation: options.cookie_rotation,
            },
        )
        .await?;
        Ok(Self { mux, accept_rx })
    }

    /// 接受一条新 KCP 连接。
    pub async fn accept(&mut self) -> io::Result<(KcpStream, SocketAddr)> {
        let (session, peer) = self
            .accept_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::other("KCP 监听器已关闭"))?;
        Ok((KcpStream::new(session), peer))
    }

    /// 本端 UDP 地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.mux.local)
    }

    /// 测试观测：当前会话表大小（审计项 ③ 泄漏验证用）。
    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.mux.session_count()
    }

    /// 测试观测：某 IP 的会话计数（审计项 ③ 泄漏验证用）。
    #[cfg(test)]
    pub(crate) fn per_ip_count(&self, ip: IpAddr) -> usize {
        self.mux.per_ip_count(ip)
    }
}

/// 绑定服务端 KCP 监听地址。
pub async fn bind_kcp_server(
    address: SocketAddr,
    options: KcpServerOptions,
) -> io::Result<KcpListener> {
    KcpListener::bind(address, options).await
}

/// 绑定服务端 KCP 监听地址并启用预认证。
pub async fn bind_kcp_server_with_admission(
    address: SocketAddr,
    options: KcpServerOptions,
    admit: Admit,
) -> io::Result<KcpListener> {
    KcpListener::bind_with_admission(address, options, Some(admit)).await
}
