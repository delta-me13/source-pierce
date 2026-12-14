use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use kcp::{KCP_OVERHEAD, get_conv, get_sn};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::session::KcpSession;
use super::stream::KcpStream;
use super::{KcpOptions, KcpServerOptions, lock};

/// KCP `PUSH` 命令。
const KCP_CMD_PUSH: u8 = 81;

/// 预认证回调：返回 false 时在创建会话前丢弃该包。
pub type Admit = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

enum Role {
    Client,
    Server {
        accept_tx: mpsc::Sender<(Arc<KcpSession>, SocketAddr)>,
    },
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
}

impl KcpMux {
    async fn start(
        socket: Arc<UdpSocket>,
        options: KcpOptions,
        role: Role,
        admit: Option<Admit>,
        max_sessions: usize,
        max_sessions_per_ip: usize,
    ) -> io::Result<Arc<Self>> {
        options.validate()?;
        let local = socket.local_addr()?;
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
        });
        let weak = Arc::downgrade(&mux);
        let task = tokio::spawn(recv_loop(weak, socket));
        *lock(&mux.recv_task) = Some(task);
        Ok(mux)
    }

    fn handle_datagram(self: &Arc<Self>, peer: SocketAddr, packet: &[u8]) {
        if packet.len() < KCP_OVERHEAD {
            return;
        }
        let conv = get_conv(packet);

        if let Some(session) = lock(&self.sessions).get(&(peer, conv)).cloned() {
            session.input(packet);
            return;
        }

        if !matches!(self.role, Role::Server { .. }) {
            return;
        }
        // 新会话只接受首个 PUSH(sn=0)。这样服务端重启后，旧连接的中段
        // 包（sn>0）不会反复重建会话，也不会把重传噪声计入握手失败。
        if packet.len() <= KCP_OVERHEAD || get_sn(packet) != 0 || packet[4] != KCP_CMD_PUSH {
            return;
        }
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
        session.spawn();
        // 触发创建的首包必须喂给会话：否则对端的首个数据段被丢弃，
        // 要等 KCP 重传才能到达，握手与首包延迟一个 RTO（P1-5）。
        session.input(packet);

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
            session.spawn();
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
                mux.handle_datagram(peer, &buffer[..size]);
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
        let mux = KcpMux::start(Arc::new(socket), options, Role::Client, None, 4096, 64).await?;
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
