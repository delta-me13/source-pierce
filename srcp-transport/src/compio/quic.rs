//! Compio + QUIC 传输（P5）。
//!
//! 与 Tokio 侧 tokio/quic.rs 的 QUIC 语义对齐（ADR-0016）：
//!
//! - 每个 QUIC 连接只承载一条双向流：控制连接一条、每条数据连接各一条；
//! - TLS 使用自签证书 + SPKI pin：客户端只校验 SHA-256(SPKI) 与有效期，
//!   不校验证书链与 SAN/hostname；服务端按 SNI 选择 identity 的证书；
//! - ALPN 固定 srcp/1；max_idle_timeout 60 s、keep-alive 关闭、0-RTT 关闭
//!   （从不调用 into_0rtt）、每连接最多一条双向流、不使用单向流；
//! - 传输窗口按应用层协商值取 max(stream_window, 32 MiB) /
//!   max(connection_window, 40 MiB)，保证传输层不先于应用层成为瓶颈。
//!
//! Compio 差异：compio-quic 的 Endpoint/Connection/流全部是线程本地
//! 句柄，future 不要求 Send；Connection::open_bi 是同步接口，TLS 握手
//! 通过 Connecting future 完成。首条流之后的第二条双向流由后台任务关闭
//! 整条连接（应用错误码 2），与 Tokio 版一致。
//!
//! 本模块的 TLS 校验、SNI 解析与 quinn-proto 0.11.19 之上的 Tokio 版
//! （tokio/quic.rs）保持同源实现；两者分属不同构建、各自只编译一条
//! QUIC 栈。改动安全相关逻辑时两处必须同步。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use compio::BufResult;
use compio::buf::{IoBuf, IoBufMut};
use compio::io::{AsyncRead, AsyncWrite};
use compio::net::UdpSocket;
use compio_quic::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use compio_quic::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, IdleTimeout, Incoming,
    ReadError, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt,
};
use futures_channel::mpsc;
use futures_util::lock::Mutex as AsyncMutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use x509_cert::der::{Decode, Encode};

use super::spawn_connection;

/// 固定 ALPN，与线协议主版本绑定。
pub const ALPN: &[u8] = b"srcp/1";

/// TLS 握手超时：半开连接不能长期占用 accept 槽位。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// QUIC 建连后等待客户端打开首条双向流的超时。
const ACCEPT_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// 同一监听器上并发进行 TLS/首流握手的上限。
const MAX_PENDING_ACCEPTS: usize = 256;
/// 同一来源 IP 同时处于 TLS/首流握手的连接上限。
const MAX_PENDING_PER_IP: usize = 16;
/// pending 超过该值时对新连接发 Retry，要求地址验证后再进入 TLS。
const RETRY_THRESHOLD: usize = MAX_PENDING_ACCEPTS / 2;
/// 写半端关闭时等待对端确认流数据的超时。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// 证书有效期允许的时钟偏差。
const CLOCK_SKEW_SECS: u64 = 300;
/// QUIC 流接收窗口下限；应用层 stream_window 上限 4 MiB，32 MiB 足够。
const MIN_QUIC_STREAM_WINDOW: u32 = 32 * 1024 * 1024;
/// QUIC 连接接收/发送窗口下限；应用层 connection_window 上限 64 MiB。
const MIN_QUIC_CONNECTION_WINDOW: u32 = 40 * 1024 * 1024;

/// QUIC 服务端每个 identity 的证书。
pub struct QuicIdentity {
    /// SNI 名称，默认 <key_id_hex>.srcp。
    pub server_name: String,
    /// 自签证书 DER。
    pub cert_der: Vec<u8>,
    /// 与证书匹配的 PKCS#8 私钥 DER。
    pub key_der: Vec<u8>,
}

/// QUIC 服务端 TLS 配置。
pub struct QuicServerOptions {
    /// 同一监听地址上的 identity 证书；多于一个时要求客户端发送 SNI。
    pub identities: Vec<QuicIdentity>,
    /// 应用层协商的每流窗口；传输接收窗口取其与 32 MiB 的较大值。
    pub stream_window: u32,
    /// 应用层协商的每连接窗口；传输接收/发送窗口取其与 40 MiB 的较大值。
    pub connection_window: u32,
}

/// QUIC 客户端 TLS 配置。
pub struct QuicClientOptions {
    /// SNI；默认 <key_id_hex>.srcp。
    pub server_name: String,
    /// 允许的服务端 SPKI SHA-256 指纹（全 32 字节）。
    pub pins: Vec<[u8; 32]>,
    /// 跳过 pin 与有效期校验，仅开发模式。
    pub insecure: bool,
    /// 应用层协商的每流窗口；传输接收窗口取其与 32 MiB 的较大值。
    pub stream_window: u32,
    /// 应用层协商的每连接窗口；传输接收/发送窗口取其与 40 MiB 的较大值。
    pub connection_window: u32,
}

/// QUIC 连接元数据，仅用于日志。
#[derive(Debug, Clone, Default)]
pub struct QuicInfo {
    /// 连接稳定 ID，用于日志关联。
    pub conn_id: usize,
    /// 客户端发送的 SNI（服务端侧为握手协商值；客户端侧可能为空）。
    pub server_name: Option<String>,
    /// 协商的 ALPN。
    pub alpn: Option<String>,
}

/// QUIC 监听器。
pub struct QuicListener {
    endpoint: Endpoint,
    local: SocketAddr,
    accepted: AsyncMutex<mpsc::UnboundedReceiver<io::Result<QuicStream>>>,
    last_error_log: StdMutex<Option<Instant>>,
}

impl QuicListener {
    /// 本端地址。
    pub const fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    /// 等待一条已完成 TLS 且已打开首条双向流的连接。
    ///
    /// 单条连接的 TLS/首流失败已经由 on_failure 计数，不应打断监听循环；
    /// 这里跳过这些错误，只在监听器真正关闭时返回 Err。
    pub async fn accept(&self) -> io::Result<QuicStream> {
        let mut accepted = self.accepted.lock().await;
        loop {
            match accepted.recv().await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => self.log_accept_error(&error),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "QUIC 监听器已关闭",
                    ));
                }
            }
        }
    }

    fn log_accept_error(&self, error: &io::Error) {
        let now = Instant::now();
        let mut last = self
            .last_error_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let should_log = match *last {
            Some(previous) => now.duration_since(previous) >= Duration::from_secs(1),
            None => true,
        };
        if should_log {
            eprintln!("QUIC 连接被拒绝：{error}");
            *last = Some(now);
        }
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"listener closed");
    }
}

/// pending 握手计数守卫：无论任务正常结束、提前返回还是 panic 展开，
/// 都释放全局与来源 IP 的 pending 名额。
struct PendingGuard {
    pending: Arc<AtomicUsize>,
    pending_by_ip: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending.fetch_sub(1, Ordering::SeqCst);
        let mut map = self
            .pending_by_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

async fn finish_incoming(
    incoming: Incoming,
    listener_local: SocketAddr,
    endpoint: Endpoint,
) -> io::Result<QuicStream> {
    let peer = incoming.remote_address();
    let connecting = incoming
        .accept()
        .map_err(|error| io::Error::other(format!("QUIC 接受连接失败（来自 {peer}）：{error}")))?;
    let mut connection = compio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("QUIC 握手超时（来自 {peer}）"),
            )
        })?
        .map_err(|error| io::Error::other(format!("QUIC 握手失败（来自 {peer}）：{error}")))?;

    let (send, recv) =
        match compio::time::timeout(ACCEPT_STREAM_TIMEOUT, connection.accept_bi()).await {
            Ok(Ok(streams)) => streams,
            Ok(Err(error)) => {
                connection.close(VarInt::from_u32(2), b"no bidi stream");
                return Err(io::Error::other(format!(
                    "QUIC 首条双向流失败（来自 {peer}）：{error}"
                )));
            }
            Err(_) => {
                connection.close(VarInt::from_u32(2), b"stream timeout");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("QUIC 等待首条双向流超时（来自 {peer}）"),
                ));
            }
        };

    // ADR-0016：每条 QUIC 连接只允许一条双向流；首条之后的流是协议错误。
    let guard_conn = connection.clone();
    spawn_connection(async move {
        if let Ok((mut send, mut recv)) = guard_conn.accept_bi().await {
            guard_conn.close(VarInt::from_u32(2), b"multiple bidi streams");
            let code = VarInt::from_u32(2);
            let _ = send.reset(code);
            let _ = recv.stop(code);
        }
    })
    .detach();

    let info = handshake_info(&mut connection);
    let local = SocketAddr::new(
        connection.local_ip().unwrap_or(listener_local.ip()),
        listener_local.port(),
    );
    Ok(QuicStream {
        shared: Rc::new(QuicShared {
            _endpoint: endpoint,
            connection,
            info,
        }),
        send,
        recv,
        peer,
        local,
    })
}

/// 绑定 QUIC 服务端监听器（默认不拒绝任何来源、失败不回调）。
pub async fn bind_quic_server(
    address: SocketAddr,
    options: QuicServerOptions,
) -> io::Result<QuicListener> {
    bind_quic_server_with(address, options, Arc::new(|_| {})).await
}

/// 绑定 QUIC 服务端监听器，并在 TLS/首流失败时回调对端地址。
pub async fn bind_quic_server_with(
    address: SocketAddr,
    options: QuicServerOptions,
    on_failure: Arc<dyn Fn(SocketAddr) + Send + Sync>,
) -> io::Result<QuicListener> {
    bind_quic_server_with_admission(address, options, on_failure, Arc::new(|_| true)).await
}

/// 绑定 QUIC 服务端监听器，并在 TLS 之前按来源地址做准入检查。
///
/// admit 返回 false 时直接 refuse，不进行 TLS 握手；用于把
/// 已封禁 IP 的检查前移到传输层。
pub async fn bind_quic_server_with_admission(
    address: SocketAddr,
    options: QuicServerOptions,
    on_failure: Arc<dyn Fn(SocketAddr) + Send + Sync>,
    admit: Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>,
) -> io::Result<QuicListener> {
    let QuicServerOptions {
        identities,
        stream_window,
        connection_window,
    } = options;
    if identities.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC 至少需要一个 identity 证书",
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut by_name = HashMap::new();
    let mut first: Option<Arc<CertifiedKey>> = None;
    for identity in identities {
        let certified = CertifiedKey::from_der(
            vec![CertificateDer::from(identity.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der)),
            &provider,
        )
        .map_err(|error| io::Error::other(format!("QUIC 证书与私钥不匹配：{error}")))?;
        let certified = Arc::new(certified);
        if by_name
            .insert(identity.server_name, certified.clone())
            .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC 同一监听地址存在重复的 SNI 名称",
            ));
        }
        first.get_or_insert(certified);
    }
    // 单 identity 端口允许客户端不发 SNI；共享端口必须靠 SNI 选证书。
    let default = (by_name.len() == 1).then(|| first.expect("至少一个证书"));

    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| io::Error::other(format!("QUIC TLS 配置失败：{error}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver { by_name, default }));
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|error| io::Error::other(format!("QUIC 服务端配置失败：{error}")))?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config(stream_window, connection_window));

    let socket = UdpSocket::bind(address).await?;
    let endpoint = Endpoint::new(socket, EndpointConfig::default(), Some(config), None)?;
    let local = endpoint.local_addr()?;

    // 结果队列采用无界通道：pending 上限（全局 256 / 每 IP 16）约束的是进行中的
    // 握手；已完成握手与首流、但尚未被 accept 取走的结果由服务端 accept 循环
    // 及时消费，单线程运行时下不会发生阻塞发送。Tokio 版用 bounded(64) 做同样
    // 的背压；若未来出现慢消费者，这里应改为有界队列 + 异步背压。
    let (tx, rx) = mpsc::unbounded();
    let pending = Arc::new(AtomicUsize::new(0));
    let pending_by_ip: Arc<StdMutex<HashMap<IpAddr, usize>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let pump_endpoint = endpoint.clone();
    let pump_pending = pending.clone();
    let pump_by_ip = pending_by_ip.clone();
    let pump_admit = admit;
    let pump_on_failure = on_failure;
    spawn_connection(async move {
        while let Some(incoming) = pump_endpoint.wait_incoming().await {
            let peer = incoming.remote_address();
            if !pump_admit(peer) {
                incoming.refuse();
                continue;
            }
            // 高负载时先做地址验证，避免伪造源地址的半开握手占满槽位。
            if MAX_PENDING_ACCEPTS.saturating_sub(pump_pending.load(Ordering::SeqCst))
                < RETRY_THRESHOLD
            {
                let incoming = match incoming.retry() {
                    Ok(()) => continue,
                    // 已被地址验证过的 Incoming 不能再 Retry，按正常流程接收。
                    Err(error) => error.into_incoming(),
                };
                let _ = accept_pending(
                    incoming,
                    &pump_pending,
                    &pump_by_ip,
                    &pump_endpoint,
                    local,
                    &pump_on_failure,
                    &tx,
                );
                continue;
            }
            let _ = accept_pending(
                incoming,
                &pump_pending,
                &pump_by_ip,
                &pump_endpoint,
                local,
                &pump_on_failure,
                &tx,
            );
        }
    })
    .detach();

    Ok(QuicListener {
        endpoint,
        local,
        accepted: AsyncMutex::new(rx),
        last_error_log: StdMutex::new(None),
    })
}

/// 检查全局/单 IP pending 上限，拉起 per-incoming 握手任务；超限时 refuse。
#[allow(clippy::too_many_arguments)]
fn accept_pending(
    incoming: Incoming,
    pending: &Arc<AtomicUsize>,
    pending_by_ip: &Arc<StdMutex<HashMap<IpAddr, usize>>>,
    endpoint: &Endpoint,
    local: SocketAddr,
    on_failure: &Arc<dyn Fn(SocketAddr) + Send + Sync>,
    tx: &mpsc::UnboundedSender<io::Result<QuicStream>>,
) -> bool {
    let peer = incoming.remote_address();
    if pending.load(Ordering::SeqCst) >= MAX_PENDING_ACCEPTS {
        incoming.refuse();
        return false;
    }
    {
        let mut map = pending_by_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = map.entry(peer.ip()).or_insert(0);
        if *count >= MAX_PENDING_PER_IP {
            drop(map);
            incoming.refuse();
            return false;
        }
        *count += 1;
    }
    pending.fetch_add(1, Ordering::SeqCst);
    let guard = PendingGuard {
        pending: pending.clone(),
        pending_by_ip: pending_by_ip.clone(),
        ip: peer.ip(),
    };
    let tx = tx.clone();
    let on_failure = on_failure.clone();
    let endpoint = endpoint.clone();
    spawn_connection(async move {
        let _guard = guard;
        let result = finish_incoming(incoming, local, endpoint).await;
        if result.is_err() {
            on_failure(peer);
        }
        let _ = tx.unbounded_send(result);
    })
    .detach();
    true
}

/// 可复用的 QUIC 客户端连接器。
///
/// 控制与数据连接共用同一个 Endpoint 和 ClientConfig，因此 rustls 的
/// TLS 1.3 session resumption 缓存可以跨连接复用（ADR-0016）。
pub struct QuicConnector {
    endpoint: Endpoint,
    server_name: String,
}

impl QuicConnector {
    /// 按服务端地址族创建 UDP endpoint 并安装客户端 TLS/传输配置。
    pub async fn new(address: SocketAddr, options: QuicClientOptions) -> io::Result<Self> {
        let bind: SocketAddr = if address.is_ipv4() {
            "0.0.0.0:0".parse().expect("IPv4 通配地址")
        } else {
            "[::]:0".parse().expect("IPv6 通配地址")
        };

        let tls = client_tls(&options)?;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|error| io::Error::other(format!("QUIC 客户端配置失败：{error}")))?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config(
            options.stream_window,
            options.connection_window,
        ));

        let mut endpoint = Endpoint::client(bind).await?;
        endpoint.default_client_config = Some(config);
        Ok(Self {
            endpoint,
            server_name: options.server_name,
        })
    }

    /// 建立一条 QUIC 连接并打开首条双向流。
    pub async fn connect(&self, address: SocketAddr) -> io::Result<QuicStream> {
        let bind_local = self.endpoint.local_addr()?;
        let connecting = self
            .endpoint
            .connect(address, &self.server_name, None)
            .map_err(|error| io::Error::other(format!("QUIC 连接失败：{error}")))?;
        let mut connection = compio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC 握手超时"))?
            .map_err(|error| io::Error::other(format!("QUIC 握手失败：{error}")))?;

        let (send, recv) = connection
            .open_bi()
            .map_err(|error| io::Error::other(format!("QUIC 打开双向流失败：{error}")))?;

        let info = handshake_info(&mut connection);
        let peer = connection.remote_address();
        let local = SocketAddr::new(
            connection.local_ip().unwrap_or(bind_local.ip()),
            bind_local.port(),
        );
        Ok(QuicStream {
            shared: Rc::new(QuicShared {
                _endpoint: self.endpoint.clone(),
                connection,
                info,
            }),
            send,
            recv,
            peer,
            local,
        })
    }
}

/// 建立一条一次性 QUIC 连接；需要跨连接复用握手缓存时用 QuicConnector。
pub async fn connect_quic(
    address: SocketAddr,
    options: QuicClientOptions,
) -> io::Result<QuicStream> {
    let connector = QuicConnector::new(address, options).await?;
    connector.connect(address).await
}

fn transport_config(stream_window: u32, connection_window: u32) -> Arc<TransportConfig> {
    // 传输窗口不能小于应用层窗口，否则应用层会先于传输层成为瓶颈；
    // 同时保留 32/40 MiB 的下限，避免默认配置把传输窗口压得过小。
    let stream_window = stream_window.max(MIN_QUIC_STREAM_WINDOW);
    let connection_window = connection_window.max(MIN_QUIC_CONNECTION_WINDOW);
    let mut config = TransportConfig::default();
    config.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(60)).expect("60 秒是合法空闲超时"),
    ));
    config.keep_alive_interval(None);
    config.max_concurrent_bidi_streams(1u32.into());
    config.max_concurrent_uni_streams(0u32.into());
    config.stream_receive_window(stream_window.into());
    config.receive_window(connection_window.into());
    config.send_window(u64::from(connection_window));
    config.initial_mtu(1200);
    Arc::new(config)
}

fn client_tls(options: &QuicClientOptions) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinVerifier {
        pins: options.pins.clone(),
        insecure: options.insecure,
        provider: provider.clone(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| io::Error::other(format!("QUIC TLS 配置失败：{error}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

fn handshake_info(connection: &mut Connection) -> QuicInfo {
    let conn_id = connection.stable_id();
    match connection.handshake_data() {
        Ok(data) => QuicInfo {
            conn_id,
            server_name: data.server_name.clone(),
            alpn: data
                .protocol
                .as_ref()
                .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
        },
        Err(_) => QuicInfo {
            conn_id,
            ..QuicInfo::default()
        },
    }
}

struct SniResolver {
    by_name: HashMap<String, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("names", &self.by_name.keys().collect::<Vec<_>>())
            .field("has_default", &self.default.is_some())
            .finish()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match hello.server_name() {
            // 单 identity 端口把任意 SNI 都落到唯一证书；共享端口仍按
            // <key_id>.srcp 精确匹配，未知 SNI 直接拒绝。
            Some(name) => self
                .by_name
                .get(name)
                .cloned()
                .or_else(|| self.default.clone()),
            None => self.default.clone(),
        }
    }
}

struct PinVerifier {
    pins: Vec<[u8; 32]>,
    insecure: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl std::fmt::Debug for PinVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinVerifier")
            .field("pins", &self.pins.len())
            .field("insecure", &self.insecure)
            .finish()
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }

        let cert = x509_cert::Certificate::from_der(end_entity.as_ref())
            .map_err(|_| cert_error("证书 DER 解析失败"))?;
        let tbs = cert.tbs_certificate();

        let not_before = tbs.validity().not_before.to_unix_duration().as_secs();
        let not_after = tbs.validity().not_after.to_unix_duration().as_secs();
        let now = now.as_secs();
        if now.saturating_add(CLOCK_SKEW_SECS) < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now > not_after.saturating_add(CLOCK_SKEW_SECS) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }

        let spki = tbs
            .subject_public_key_info()
            .to_der()
            .map_err(|_| cert_error("SPKI 编码失败"))?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &spki);
        if !self
            .pins
            .iter()
            .any(|pin| pin.as_slice() == digest.as_ref())
        {
            return Err(cert_error("服务端 SPKI pin 不匹配"));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn cert_error(reason: &str) -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
        Arc::new(io::Error::other(reason.to_owned())),
    )))
}

/// 把 compio-quic 的读错误映射为上层约定的 io 错误：
/// 应用错误码 0 是正常关闭（shutdown 使用）；映射为 UnexpectedEof，
/// 避免上层把正常断开打印成 I/O 失败。
fn map_read_error(info: &QuicInfo, error: io::Error) -> io::Error {
    if let Some(ReadError::ConnectionLost(ConnectionError::ApplicationClosed(close))) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ReadError>())
        && close.error_code == VarInt::from_u32(0)
    {
        return io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("QUIC conn {} 正常关闭", info.conn_id),
        );
    }
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        format!("QUIC conn {}：{error}", info.conn_id),
    )
}

fn map_write_error(error: io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, error.to_string())
}

struct QuicShared {
    _endpoint: Endpoint,
    connection: Connection,
    info: QuicInfo,
}

impl Drop for QuicShared {
    fn drop(&mut self) {
        // 流读写半端全部释放后，该 QUIC 连接没有存在的意义。若尚未关闭则主动
        // 以应用错误码 0 关闭，避免服务端守卫任务持有的 Connection 让被拒绝/
        // 已断开的连接一直挂到 60 s 空闲超时；正常关闭已有 close_reason，不覆盖
        // 其原因（例如 GoAway 排空后的正常关闭）。
        if self.connection.close_reason().is_none() {
            self.connection.close(VarInt::from_u32(0), b"stream closed");
        }
    }
}

async fn shutdown_quic(send: &mut SendStream, shared: &QuicShared) -> io::Result<()> {
    if send.finish().is_err() {
        shared
            .connection
            .close(VarInt::from_u32(0), b"write closed");
        return Ok(());
    }
    let _ = compio::time::timeout(SHUTDOWN_TIMEOUT, send.stopped()).await;
    shared.connection.close(VarInt::from_u32(0), b"closed");
    Ok(())
}

/// QUIC 双向流。
pub struct QuicStream {
    shared: Rc<QuicShared>,
    send: SendStream,
    recv: RecvStream,
    peer: SocketAddr,
    local: SocketAddr,
}

impl QuicStream {
    /// 对端地址。
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// 本端地址。
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// 握手元数据。
    pub fn info(&self) -> &QuicInfo {
        &self.shared.info
    }

    /// 拆成读半端与写半端。
    pub fn into_split(self) -> (QuicRead, QuicWrite) {
        (
            QuicRead {
                shared: self.shared.clone(),
                recv: self.recv,
                peer: self.peer,
                local: self.local,
            },
            QuicWrite {
                shared: self.shared,
                send: self.send,
            },
        )
    }
}

impl AsyncRead for QuicStream {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        let BufResult(result, buf) = self.recv.read(buf).await;
        let result = result.map_err(|error| map_read_error(&self.shared.info, error));
        BufResult(result, buf)
    }
}

impl AsyncWrite for QuicStream {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let BufResult(result, buf) = self.send.write(buf).await;
        let result = result.map_err(map_write_error);
        BufResult(result, buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        shutdown_quic(&mut self.send, &self.shared).await
    }
}

/// QUIC 读半端。
pub struct QuicRead {
    shared: Rc<QuicShared>,
    recv: RecvStream,
    peer: SocketAddr,
    local: SocketAddr,
}

impl QuicRead {
    /// 对端地址。
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// 本端地址。
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// 连接元数据。
    pub fn info(&self) -> &QuicInfo {
        &self.shared.info
    }
}

impl AsyncRead for QuicRead {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        let BufResult(result, buf) = self.recv.read(buf).await;
        let result = result.map_err(|error| map_read_error(&self.shared.info, error));
        BufResult(result, buf)
    }
}

/// QUIC 写半端。
pub struct QuicWrite {
    shared: Rc<QuicShared>,
    send: SendStream,
}

impl AsyncWrite for QuicWrite {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let BufResult(result, buf) = self.send.write(buf).await;
        let result = result.map_err(map_write_error);
        BufResult(result, buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        shutdown_quic(&mut self.send, &self.shared).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compio::BufResult;
    use compio::io::{AsyncReadExt, AsyncWriteExt};
    use compio::runtime::Runtime;
    use rcgen::{CertificateParams, KeyPair};
    use std::sync::atomic::AtomicBool;

    fn make_identity(name: &str) -> QuicIdentity {
        let key = KeyPair::generate().expect("生成密钥");
        let mut params = CertificateParams::new(vec![name.to_owned()]).expect("证书参数");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("时间")
            .as_secs() as i64;
        params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 60).expect("起点");
        params.not_after = time::OffsetDateTime::from_unix_timestamp(now + 3600).expect("终点");
        let cert = params.self_signed(&key).expect("自签");
        QuicIdentity {
            server_name: name.to_owned(),
            cert_der: cert.der().to_vec(),
            key_der: key.serialize_der(),
        }
    }

    fn pin_of(identity: &QuicIdentity) -> [u8; 32] {
        let cert = x509_cert::Certificate::from_der(&identity.cert_der).expect("解析证书");
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .expect("SPKI");
        let digest = ring::digest::digest(&ring::digest::SHA256, &spki);
        let mut pin = [0u8; 32];
        pin.copy_from_slice(digest.as_ref());
        pin
    }

    fn client(name: &str, pin: [u8; 32]) -> QuicClientOptions {
        QuicClientOptions {
            server_name: name.to_owned(),
            pins: vec![pin],
            insecure: false,
            stream_window: MIN_QUIC_STREAM_WINDOW,
            connection_window: MIN_QUIC_CONNECTION_WINDOW,
        }
    }

    fn server(identities: Vec<QuicIdentity>) -> QuicServerOptions {
        QuicServerOptions {
            identities,
            stream_window: MIN_QUIC_STREAM_WINDOW,
            connection_window: MIN_QUIC_CONNECTION_WINDOW,
        }
    }

    #[test]
    fn quic_stream_roundtrip() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");

            let server = compio::runtime::spawn(async move {
                let stream = listener.accept().await.expect("接受连接");
                let (mut read, mut write) = stream.into_split();
                let BufResult(result, buffer) = read.read_exact([0u8; 4]).await;
                result.expect("读");
                assert_eq!(&buffer, b"ping");
                let BufResult(result, _) = write.write_all(b"pong".to_vec()).await;
                result.expect("写");
                let BufResult(result, _) = write.write_all(b"!".to_vec()).await;
                result.expect("写");
                write.shutdown().await.expect("关闭");
            });

            let mut stream = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", pin)),
            )
            .await
            .expect("连接超时")
            .expect("连接");
            let BufResult(result, _) = stream.write_all(b"ping".to_vec()).await;
            result.expect("写");
            let BufResult(result, buffer) = stream.read_exact([0u8; 5]).await;
            result.expect("读");
            assert_eq!(&buffer, b"pong!");
            server.await.expect("服务端任务");
        });
    }

    #[test]
    fn wrong_pin_is_rejected() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            // 先制造一次失败的 TLS，accept 必须跳过它并继续服务下一条连接。
            let server = compio::runtime::spawn(async move {
                let stream = compio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("坏连接不应阻塞 accept")
                    .expect("接受下一条连接");
                drop(stream);
            });
            let result = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", [0u8; 32])),
            )
            .await
            .expect("连接超时");
            assert!(result.is_err(), "错误 pin 必须失败");

            let mut good = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", pin)),
            )
            .await
            .expect("连接超时")
            .expect("错误 pin 之后仍应能连接");
            let BufResult(result, _) = good.write_all(b"x".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
        });
    }

    #[test]
    fn stalled_stream_does_not_block_others() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");

            let server = compio::runtime::spawn(async move {
                let stream = compio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("一条不写数据的连接不应阻塞 accept")
                    .expect("接受");
                let (mut read, _write) = stream.into_split();
                let BufResult(result, buffer) = read.read_exact([0u8; 4]).await;
                result.expect("读");
                assert_eq!(&buffer, b"ping");
            });

            // 只建连、不打开业务数据：首条双向流一直等不到 STREAM 帧。
            let stalled = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", pin)),
            )
            .await
            .expect("连接超时")
            .expect("连接");

            let mut normal = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", pin)),
            )
            .await
            .expect("连接超时")
            .expect("连接");
            let BufResult(result, _) = normal.write_all(b"ping".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
            drop(stalled);
        });
    }

    #[test]
    fn insecure_skips_pin() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            let server = compio::runtime::spawn(async move {
                let stream = listener.accept().await.expect("接受连接");
                let (mut read, _write) = stream.into_split();
                let BufResult(result, _) = read.read_exact([0u8; 1]).await;
                result.expect("读");
            });

            let mut options = client("a.srcp", [0u8; 32]);
            options.insecure = true;
            let mut stream =
                compio::time::timeout(Duration::from_secs(5), connect_quic(address, options))
                    .await
                    .expect("连接超时")
                    .expect("insecure 应跳过 pin");
            let BufResult(result, _) = stream.write_all(b"x".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
        });
    }

    /// 多公钥 pin：配置数组中任意一把命中服务端 SPKI 即应通过（第二把命中），
    /// 证明其余公钥确实作为允许 pin 生效，而不仅第一把。
    #[test]
    fn any_configured_pin_is_accepted() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let good_pin = pin_of(&identity);
            let wrong_pin = pin_of(&make_identity("other.srcp"));
            assert_ne!(good_pin, wrong_pin);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            let server = compio::runtime::spawn(async move {
                let stream = listener.accept().await.expect("接受连接");
                let (mut read, _write) = stream.into_split();
                let BufResult(result, _) = read.read_exact([0u8; 1]).await;
                result.expect("读");
            });

            let mut options = client("a.srcp", wrong_pin);
            options.pins = vec![wrong_pin, good_pin];
            let mut stream =
                compio::time::timeout(Duration::from_secs(5), connect_quic(address, options))
                    .await
                    .expect("连接超时")
                    .expect("多公钥数组第二把命中 pin 时必须成功");
            let BufResult(result, _) = stream.write_all(b"x".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
        });
    }

    #[test]
    fn sni_selects_certificate() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let first = make_identity("first.srcp");
            let second = make_identity("second.srcp");
            let first_pin = pin_of(&first);
            let second_pin = pin_of(&second);
            let listener = Rc::new(
                bind_quic_server(
                    "127.0.0.1:0".parse().expect("地址"),
                    server(vec![first, second]),
                )
                .await
                .expect("绑定"),
            );
            let address = listener.local_addr().expect("本地地址");

            // 第一条：SNI 与 pin 匹配，必须成功。
            let first_listener = listener.clone();
            let server = compio::runtime::spawn(async move {
                let stream = first_listener.accept().await.expect("接受连接");
                drop(stream);
            });
            let result = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("first.srcp", first_pin)),
            )
            .await
            .expect("连接超时");
            let mut stream = result.expect("匹配的 SNI + pin 必须成功");
            // QUIC 流要等首个 STREAM 帧到达，服务端 accept_bi 才会返回。
            let BufResult(result, _) = stream.write_all(b"x".to_vec()).await;
            result.expect("写首字节");
            server.await.expect("服务端任务");

            // 第二条：SNI=first，但 pin 是 second，证书选择后 pin 必须失败；
            // 失败连接不能毒化监听器，随后一条匹配连接仍必须成功。
            let second_listener = listener.clone();
            let server = compio::runtime::spawn(async move {
                let stream =
                    compio::time::timeout(Duration::from_secs(5), second_listener.accept())
                        .await
                        .expect("坏连接不应阻塞 accept")
                        .expect("接受后续连接");
                drop(stream);
            });
            let result = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("first.srcp", second_pin)),
            )
            .await
            .expect("连接超时");
            assert!(result.is_err(), "pin 与所选证书不匹配时必须失败");
            let mut good = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("first.srcp", first_pin)),
            )
            .await
            .expect("连接超时")
            .expect("pin 失败后监听器仍应可用");
            let BufResult(result, _) = good.write_all(b"x".to_vec()).await;
            result.expect("写首字节");
            server.await.expect("服务端任务");

            // 第三条：未知 SNI 没有证书可用，握手必须失败；监听器仍能服务下一条。
            let third_listener = listener.clone();
            let server = compio::runtime::spawn(async move {
                let stream = compio::time::timeout(Duration::from_secs(5), third_listener.accept())
                    .await
                    .expect("未知 SNI 不应阻塞 accept")
                    .expect("接受后续连接");
                drop(stream);
            });
            let unknown = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("unknown.srcp", first_pin)),
            )
            .await;
            assert!(!matches!(unknown, Ok(Ok(_))), "未知 SNI 必须失败");
            let mut good = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("first.srcp", first_pin)),
            )
            .await
            .expect("连接超时")
            .expect("未知 SNI 之后监听器仍应可用");
            let BufResult(result, _) = good.write_all(b"x".to_vec()).await;
            result.expect("写首字节");
            server.await.expect("服务端任务");
        });
    }

    #[test]
    fn single_identity_accepts_custom_sni() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            let server = compio::runtime::spawn(async move {
                let stream = compio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("单 identity 自定义 SNI 应被接受")
                    .expect("接受连接");
                let (mut read, _write) = stream.into_split();
                let BufResult(result, _) = read.read_exact([0u8; 1]).await;
                result.expect("读");
            });

            let mut stream = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("custom.example", pin)),
            )
            .await
            .expect("连接超时")
            .expect("单 identity 端口应接受任意 SNI");
            let BufResult(result, _) = stream.write_all(b"x".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
        });
    }

    #[test]
    fn connector_reuses_endpoint() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            let server = compio::runtime::spawn(async move {
                for _ in 0..2 {
                    let stream = compio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .expect("接受连接")
                        .expect("流");
                    let (mut read, _write) = stream.into_split();
                    let BufResult(result, _) = read.read_exact([0u8; 1]).await;
                    result.expect("读");
                }
            });

            let connector = QuicConnector::new(address, client("a.srcp", pin))
                .await
                .expect("创建连接器");
            for _ in 0..2 {
                let stream =
                    compio::time::timeout(Duration::from_secs(5), connector.connect(address))
                        .await
                        .expect("连接超时")
                        .expect("连接");
                let (_read, mut write) = stream.into_split();
                let BufResult(result, _) = write.write_all(b"x".to_vec()).await;
                result.expect("写");
                write.shutdown().await.expect("关闭");
            }
            server.await.expect("服务端任务");
        });
    }

    /// 回归（接线层）：已封禁/未准入来源在 TLS 前被 refuse，不进入握手槽、不计失败；
    /// TLS/SNI 失败经 on_failure 回调计数；随后正确连接仍可被 accept。
    #[test]
    fn admission_refuses_before_tls_and_failure_callback_counts_tls_rejections() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let first = make_identity("first.srcp");
            let second = make_identity("second.srcp");
            let first_pin = pin_of(&first);
            let allow = Arc::new(AtomicBool::new(false));
            let failed = Arc::new(AtomicUsize::new(0));
            let listener = bind_quic_server_with_admission(
                "127.0.0.1:0".parse().expect("地址"),
                server(vec![first, second]),
                {
                    let failed = failed.clone();
                    Arc::new(move |_| {
                        failed.fetch_add(1, Ordering::SeqCst);
                    })
                },
                {
                    let allow = allow.clone();
                    Arc::new(move |_| allow.load(Ordering::SeqCst))
                },
            )
            .await
            .expect("绑定");
            let address = listener.local_addr().expect("本地地址");

            // 未准入：TLS 之前直接 refuse，不触发握手失败回调。
            let denied = compio::time::timeout(
                Duration::from_secs(2),
                connect_quic(address, client("first.srcp", first_pin)),
            )
            .await;
            assert!(matches!(denied, Ok(Err(_))), "admit=false 必须拒绝连接");
            assert_eq!(
                failed.load(Ordering::SeqCst),
                0,
                "被准入拒绝的连接不应计入 TLS 失败"
            );

            allow.store(true, Ordering::SeqCst);
            let server = compio::runtime::spawn(async move {
                let stream = compio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("坏 TLS 不应阻塞 accept")
                    .expect("接受后续正确连接");
                drop(stream);
            });

            // 共享端口收到未知 SNI：服务端无证书可选，TLS 握手失败并回调 on_failure。
            let unknown = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("unknown.srcp", first_pin)),
            )
            .await;
            assert!(!matches!(unknown, Ok(Ok(_))), "未知 SNI 必须失败");
            for _ in 0..100 {
                if failed.load(Ordering::SeqCst) >= 1 {
                    break;
                }
                compio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                failed.load(Ordering::SeqCst) >= 1,
                "TLS/SNI 失败必须经 on_failure 回调计数"
            );

            let mut good = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("first.srcp", first_pin)),
            )
            .await
            .expect("连接超时")
            .expect("未知 SNI 之后监听器仍应可用");
            let BufResult(result, _) = good.write_all(b"x".to_vec()).await;
            result.expect("写");
            server.await.expect("服务端任务");
        });
    }

    /// 回归：服务端丢弃已接受的流（例如握手限速/首帧非法/处理失败路径）后，
    /// QUIC 连接必须及时关闭，而不是被单流守卫任务持有的 Connection 拖到 60 s
    /// 空闲超时；客户端读应立即结束。
    #[test]
    fn dropping_accepted_stream_closes_connection_promptly() {
        let runtime = Runtime::new().expect("Compio 运行时");
        runtime.block_on(async {
            let identity = make_identity("a.srcp");
            let pin = pin_of(&identity);
            let listener =
                bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                    .await
                    .expect("绑定");
            let address = listener.local_addr().expect("本地地址");
            let server = compio::runtime::spawn(async move {
                let stream = listener.accept().await.expect("接受连接");
                // 不读业务数据也不调用 shutdown，直接丢弃：模拟服务端拒绝路径。
                drop(stream);
            });
            let mut client = compio::time::timeout(
                Duration::from_secs(5),
                connect_quic(address, client("a.srcp", pin)),
            )
            .await
            .expect("连接超时")
            .expect("连接");
            let BufResult(result, _) = client.write_all(b"x".to_vec()).await;
            result.expect("写首字节");
            let BufResult(result, _) =
                compio::time::timeout(Duration::from_secs(2), client.read(vec![0u8; 4]))
                    .await
                    .expect("对端丢弃流后连接应及时关闭，读不应挂到 60 s 空闲超时");
            match result {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) => {}
                other => panic!("丢弃流后客户端读应得到 EOF/正常关闭，实际：{other:?}"),
            }
            server.await.expect("服务端任务");
        });
    }
}
