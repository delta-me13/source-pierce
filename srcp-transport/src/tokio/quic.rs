//! Tokio + QUIC 传输（P3）。
//!
//! 每个 QUIC 连接只承载一条双向流：控制连接一条、每条数据连接各一条，
//! 与 TCP/KCP 的“数据连接”语义一致（ADR-0016）。
//!
//! TLS 使用自签证书 + SPKI pin：客户端只校验 `SHA-256(SPKI)` 与有效期，
//! 不校验证书链与 SAN/hostname；服务端按 SNI 选择 identity 的证书。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::timeout;
use x509_cert::der::{Decode, Encode};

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
/// QUIC 流接收窗口下限；应用层 `stream_window` 上限 4 MiB，32 MiB 足够。
const MIN_QUIC_STREAM_WINDOW: u32 = 32 * 1024 * 1024;
/// QUIC 连接接收/发送窗口下限；应用层 `connection_window` 上限 64 MiB。
const MIN_QUIC_CONNECTION_WINDOW: u32 = 40 * 1024 * 1024;

/// QUIC 服务端每个 identity 的证书。
pub struct QuicIdentity {
    /// SNI 名称，默认 `<key_id_hex>.srcp`。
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
    /// SNI；默认 `<key_id_hex>.srcp`。
    pub server_name: String,
    /// 允许的服务端 SPKI `SHA-256` 指纹（全 32 字节）。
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
    /// quinn 的连接稳定 ID，用于日志关联。
    pub conn_id: usize,
    /// 客户端发送的 SNI。
    pub server_name: Option<String>,
    /// 协商的 ALPN。
    pub alpn: Option<String>,
}

/// QUIC 监听器。
pub struct QuicListener {
    endpoint: Arc<Endpoint>,
    local: SocketAddr,
    accepted: Mutex<mpsc::Receiver<io::Result<QuicStream>>>,
    last_error_log: StdMutex<Option<Instant>>,
}

impl QuicListener {
    /// 本端地址。
    pub const fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    /// 等待一条已完成 TLS 且已打开首条双向流的连接。
    ///
    /// 单条连接的 TLS/首流失败已经由 `on_failure` 计数，不应打断监听循环；
    /// 这里跳过这些错误，只在监听器真正关闭时返回 `Err`。
    pub async fn accept(&self) -> io::Result<QuicStream> {
        let mut accepted = self.accepted.lock().await;
        loop {
            match accepted.recv().await {
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(error)) => self.log_accept_error(&error),
                None => {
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
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"listener closed");
    }
}

async fn finish_incoming(
    incoming: quinn::Incoming,
    listener_local: SocketAddr,
    endpoint: Arc<Endpoint>,
) -> io::Result<QuicStream> {
    let peer = incoming.remote_address();
    let connecting = incoming
        .accept()
        .map_err(|error| io::Error::other(format!("QUIC 接受连接失败（来自 {peer}）：{error}")))?;
    let connection = timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("QUIC 握手超时（来自 {peer}）"),
            )
        })?
        .map_err(|error| io::Error::other(format!("QUIC 握手失败（来自 {peer}）：{error}")))?;

    let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, connection.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(error)) => {
            connection.close(quinn::VarInt::from_u32(2), b"no bidi stream");
            return Err(io::Error::other(format!(
                "QUIC 首条双向流失败（来自 {peer}）：{error}"
            )));
        }
        Err(_) => {
            connection.close(quinn::VarInt::from_u32(2), b"stream timeout");
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("QUIC 等待首条双向流超时（来自 {peer}）"),
            ));
        }
    };

    // ADR-0016：每条 QUIC 连接只允许一条双向流；首条之后的流是协议错误。
    let guard = connection.clone();
    tokio::spawn(async move {
        if let Ok((mut send, mut recv)) = guard.accept_bi().await {
            guard.close(quinn::VarInt::from_u32(2), b"multiple bidi streams");
            let code = quinn::VarInt::from_u32(2);
            let _ = send.reset(code);
            let _ = recv.stop(code);
        }
    });

    let info = handshake_info(&connection);
    let local = SocketAddr::new(
        connection.local_ip().unwrap_or(listener_local.ip()),
        listener_local.port(),
    );
    Ok(QuicStream {
        shared: Arc::new(QuicShared {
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

/// 绑定 QUIC 服务端监听器。
pub fn bind_quic_server(
    address: SocketAddr,
    options: QuicServerOptions,
) -> io::Result<QuicListener> {
    bind_quic_server_with(address, options, Arc::new(|_| {}))
}

/// 绑定 QUIC 服务端监听器，并在 TLS/首流失败时回调对端地址。
pub fn bind_quic_server_with(
    address: SocketAddr,
    options: QuicServerOptions,
    on_failure: Arc<dyn Fn(SocketAddr) + Send + Sync>,
) -> io::Result<QuicListener> {
    bind_quic_server_with_admission(address, options, on_failure, Arc::new(|_| true))
}

/// 绑定 QUIC 服务端监听器，并在 TLS 之前按来源地址做准入检查。
///
/// `admit` 返回 `false` 时直接 `refuse`，不进行 TLS 握手；用于把
/// 已封禁 IP 的检查前移到传输层。
pub fn bind_quic_server_with_admission(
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

    let endpoint = Arc::new(Endpoint::server(config, address)?);
    let local = endpoint.local_addr()?;
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|_| io::Error::other("QUIC 监听器需要 Tokio 运行时"))?;
    let (tx, rx) = mpsc::channel(64);
    let semaphore = Arc::new(Semaphore::new(MAX_PENDING_ACCEPTS));
    let pending_by_ip: Arc<StdMutex<HashMap<IpAddr, usize>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let accept_endpoint = endpoint.clone();
    handle.spawn(async move {
        while let Some(incoming) = accept_endpoint.accept().await {
            let peer = incoming.remote_address();
            if !admit(peer) {
                incoming.refuse();
                continue;
            }
            // 高负载时先做地址验证，避免伪造源地址的半开握手占满槽位。
            let incoming = if semaphore.available_permits() < RETRY_THRESHOLD {
                match incoming.retry() {
                    Ok(()) => continue,
                    Err(error) => error.into_incoming(),
                }
            } else {
                incoming
            };
            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            {
                let mut pending = pending_by_ip
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let count = pending.entry(peer.ip()).or_insert(0);
                if *count >= MAX_PENDING_PER_IP {
                    drop(pending);
                    incoming.refuse();
                    drop(permit);
                    continue;
                }
                *count += 1;
            }
            let tx = tx.clone();
            let on_failure = on_failure.clone();
            let endpoint = accept_endpoint.clone();
            let pending_by_ip = pending_by_ip.clone();
            tokio::spawn(async move {
                let result = finish_incoming(incoming, local, endpoint).await;
                if result.is_err() {
                    on_failure(peer);
                }
                let _ = tx.send(result).await;
                {
                    let mut pending = pending_by_ip
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(count) = pending.get_mut(&peer.ip()) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            pending.remove(&peer.ip());
                        }
                    }
                }
                drop(permit);
            });
        }
    });

    Ok(QuicListener {
        endpoint,
        local,
        accepted: Mutex::new(rx),
        last_error_log: StdMutex::new(None),
    })
}

/// 可复用的 QUIC 客户端连接器。
///
/// 控制与数据连接共用同一个 `Endpoint` 和 `ClientConfig`，因此 rustls 的
/// TLS session resumption 缓存可以跨连接复用（ADR-0016）。
pub struct QuicConnector {
    endpoint: Endpoint,
    server_name: String,
}

impl QuicConnector {
    /// 按服务端地址族创建 UDP endpoint；后续 `connect` 应使用同一地址族。
    pub fn new(address: SocketAddr, options: QuicClientOptions) -> io::Result<Self> {
        let bind: SocketAddr = if address.is_ipv4() {
            "0.0.0.0:0".parse().expect("IPv4 通配地址")
        } else {
            "[::]:0".parse().expect("IPv6 通配地址")
        };
        let mut endpoint = Endpoint::client(bind)?;

        let tls = client_tls(&options)?;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|error| io::Error::other(format!("QUIC 客户端配置失败：{error}")))?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config(
            options.stream_window,
            options.connection_window,
        ));
        endpoint.set_default_client_config(config);

        Ok(Self {
            endpoint,
            server_name: options.server_name,
        })
    }

    /// 建立一条 QUIC 连接并打开首条双向流。
    pub async fn connect(&self, address: SocketAddr) -> io::Result<QuicStream> {
        let local = self.endpoint.local_addr()?;
        let connecting = self
            .endpoint
            .connect(address, &self.server_name)
            .map_err(|error| io::Error::other(format!("QUIC 连接失败：{error}")))?;
        let connection = timeout(Duration::from_secs(10), connecting)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC 握手超时"))?
            .map_err(|error| io::Error::other(format!("QUIC 握手失败：{error}")))?;

        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|error| io::Error::other(format!("QUIC 打开双向流失败：{error}")))?;

        let info = handshake_info(&connection);
        let peer = connection.remote_address();
        let local = SocketAddr::new(connection.local_ip().unwrap_or(local.ip()), local.port());
        Ok(QuicStream {
            shared: Arc::new(QuicShared {
                _endpoint: Arc::new(self.endpoint.clone()),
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

/// 建立一条一次性 QUIC 连接；需要跨连接复用握手缓存时用 [`QuicConnector`]。
pub async fn connect_quic(
    address: SocketAddr,
    options: QuicClientOptions,
) -> io::Result<QuicStream> {
    let connector = QuicConnector::new(address, options)?;
    connector.connect(address).await
}

fn transport_config(stream_window: u32, connection_window: u32) -> Arc<TransportConfig> {
    // 传输窗口不能小于应用层窗口，否则应用层会先于传输层成为瓶颈；
    // 同时保留 32/40 MiB 的下限，避免默认配置把传输窗口压得过小。
    let stream_window = stream_window.max(MIN_QUIC_STREAM_WINDOW);
    let connection_window = connection_window.max(MIN_QUIC_CONNECTION_WINDOW);
    let mut config = TransportConfig::default();
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).expect("60 秒是合法空闲超时"),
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

fn handshake_info(connection: &Connection) -> QuicInfo {
    let data = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    let conn_id = connection.stable_id();
    match data {
        Some(data) => QuicInfo {
            conn_id,
            server_name: data.server_name.clone(),
            alpn: data
                .protocol
                .as_ref()
                .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
        },
        None => QuicInfo {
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
            // `<key_id>.srcp` 精确匹配，未知 SNI 直接拒绝。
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

fn read_error(info: &QuicInfo, error: quinn::ReadError) -> io::Error {
    // 应用错误码 0 是正常关闭（`QuicWrite::shutdown` 使用）；映射为 EOF，
    // 避免上层把正常断开打印成 I/O 失败。
    if let quinn::ReadError::ConnectionLost(quinn::ConnectionError::ApplicationClosed(close)) =
        &error
        && close.error_code == quinn::VarInt::from_u32(0)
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

struct QuicShared {
    _endpoint: Arc<Endpoint>,
    connection: Connection,
    info: QuicInfo,
}

impl Drop for QuicShared {
    fn drop(&mut self) {
        // 流读写半端全部释放后，该 QUIC 连接没有存在的意义。若尚未关闭则主动
        // 以应用错误码 0 关闭，避免服务端守卫任务持有的 Connection clone 让
        // 被拒绝/已断开的连接一直挂到 60 s 空闲超时；正常关闭已有 close_reason，
        // 不覆盖其原因。
        if self.connection.close_reason().is_none() {
            self.connection
                .close(quinn::VarInt::from_u32(0), b"stream closed");
        }
    }
}

/// QUIC 双向流。
pub struct QuicStream {
    shared: Arc<QuicShared>,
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

    /// 读取一段字节；0 表示对端关闭。
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.recv.read(buf).await {
            Ok(Some(read)) => Ok(read),
            Ok(None) => Ok(0),
            Err(error) => Err(read_error(&self.shared.info, error)),
        }
    }

    /// 写入全部字节。
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.send
            .write_all(buf)
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()))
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

    /// 结束写方向：等待对端确认已收完，再关闭连接。
    ///
    /// 用于未拆分帧流（握手阶段）在写完最后一帧（如 `HandshakeError`）后
    /// 优雅关闭；直接 drop 会立即关闭连接并可能丢掉尚未发送的尾帧。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.send
            .finish()
            .map_err(|error| io::Error::new(io::ErrorKind::NotConnected, error.to_string()))?;
        let _ = timeout(SHUTDOWN_TIMEOUT, self.send.stopped()).await;
        self.shared
            .connection
            .close(quinn::VarInt::from_u32(0), b"closed");
        Ok(())
    }
}

/// QUIC 读半端。
pub struct QuicRead {
    shared: Arc<QuicShared>,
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

    /// 读取一段字节；0 表示对端关闭。
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.recv.read(buf).await {
            Ok(Some(read)) => Ok(read),
            Ok(None) => Ok(0),
            Err(error) => Err(read_error(&self.shared.info, error)),
        }
    }

    /// 连接元数据。
    pub fn info(&self) -> &QuicInfo {
        &self.shared.info
    }
}

/// QUIC 写半端。
pub struct QuicWrite {
    shared: Arc<QuicShared>,
    send: SendStream,
}

impl QuicWrite {
    /// 写入全部字节。
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.send
            .write_all(buf)
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()))
    }

    /// QUIC 没有显式 flush；写入即交给连接。
    pub async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// 结束写方向：等待对端确认已收完，再关闭连接。
    pub async fn shutdown(&mut self) -> io::Result<()> {
        if self.send.finish().is_err() {
            self.shared
                .connection
                .close(quinn::VarInt::from_u32(0), b"write closed");
            return Ok(());
        }
        let _ = timeout(SHUTDOWN_TIMEOUT, self.send.stopped()).await;
        self.shared
            .connection
            .close(quinn::VarInt::from_u32(0), b"closed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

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

    #[tokio::test]
    async fn quic_stream_roundtrip() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.expect("接受连接");
            let (mut read, mut write) = stream.into_split();
            let mut buffer = [0u8; 4];
            let mut got = 0;
            while got < buffer.len() {
                got += read.read(&mut buffer[got..]).await.expect("读");
            }
            assert_eq!(&buffer, b"ping");
            write.write_all(b"pong").await.expect("写");
            write.write_all(b"!").await.expect("写");
            write.shutdown().await.expect("关闭");
        });

        let mut stream = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", pin)),
        )
        .await
        .expect("连接超时")
        .expect("连接");
        stream.write_all(b"ping").await.expect("写");
        let mut buffer = [0u8; 5];
        let mut read = 0;
        while read < buffer.len() {
            read += stream.read(&mut buffer[read..]).await.expect("读");
        }
        assert_eq!(&buffer, b"pong!");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn wrong_pin_is_rejected() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");
        // 先制造一次失败的 TLS，accept 必须跳过它并继续服务下一条连接。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move {
            let stream = timeout(Duration::from_secs(5), server_listener.accept())
                .await
                .expect("坏连接不应阻塞 accept")
                .expect("接受下一条连接");
            drop(stream);
        });
        let result = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", [0u8; 32])),
        )
        .await
        .expect("连接超时");
        assert!(result.is_err(), "错误 pin 必须失败");

        let mut good = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", pin)),
        )
        .await
        .expect("连接超时")
        .expect("错误 pin 之后仍应能连接");
        good.write_all(b"x").await.expect("写");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn stalled_stream_does_not_block_others() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");

        let server = tokio::spawn(async move {
            let stream = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("一条不写数据的连接不应阻塞 accept")
                .expect("接受");
            let (mut read, _write) = stream.into_split();
            let mut buffer = [0u8; 4];
            let mut got = 0;
            while got < buffer.len() {
                got += read.read(&mut buffer[got..]).await.expect("读");
            }
            assert_eq!(&buffer, b"ping");
        });

        // 只建连、不打开业务数据：首条双向流一直等不到 STREAM 帧。
        let stalled = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", pin)),
        )
        .await
        .expect("连接超时")
        .expect("连接");

        let mut normal = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", pin)),
        )
        .await
        .expect("连接超时")
        .expect("连接");
        normal.write_all(b"ping").await.expect("写");
        server.await.expect("服务端任务");
        drop(stalled);
    }

    #[tokio::test]
    async fn insecure_skips_pin() {
        let identity = make_identity("a.srcp");
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("接受连接");
            let mut buffer = [0u8; 1];
            stream.read(&mut buffer).await.expect("读");
        });

        let mut options = client("a.srcp", [0u8; 32]);
        options.insecure = true;
        let mut stream = timeout(Duration::from_secs(5), connect_quic(address, options))
            .await
            .expect("连接超时")
            .expect("insecure 应跳过 pin");
        stream.write_all(b"x").await.expect("写");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn sni_selects_certificate() {
        let first = make_identity("first.srcp");
        let second = make_identity("second.srcp");
        let first_pin = pin_of(&first);
        let second_pin = pin_of(&second);
        let listener = bind_quic_server(
            "127.0.0.1:0".parse().expect("地址"),
            server(vec![first, second]),
        )
        .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");

        // 第一条：SNI 与 pin 匹配，必须成功。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move {
            let stream = server_listener.accept().await.expect("接受连接");
            drop(stream);
        });
        let result = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("first.srcp", first_pin)),
        )
        .await
        .expect("连接超时");
        let mut stream = result.expect("匹配的 SNI + pin 必须成功");
        // QUIC 流要等首个 STREAM 帧到达，服务端 accept_bi 才会返回。
        stream.write_all(b"x").await.expect("写首字节");
        server.await.expect("服务端任务");

        // 第二条：SNI=first，但 pin 是 second，证书选择后 pin 必须失败；
        // 失败连接不能毒化监听器，随后一条匹配连接仍必须成功。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move {
            let stream = timeout(Duration::from_secs(5), server_listener.accept())
                .await
                .expect("坏连接不应阻塞 accept")
                .expect("接受后续连接");
            drop(stream);
        });
        let result = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("first.srcp", second_pin)),
        )
        .await
        .expect("连接超时");
        assert!(result.is_err(), "pin 与所选证书不匹配时必须失败");
        let mut good = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("first.srcp", first_pin)),
        )
        .await
        .expect("连接超时")
        .expect("pin 失败后监听器仍应可用");
        good.write_all(b"x").await.expect("写首字节");
        server.await.expect("服务端任务");

        // 第三条：未知 SNI 没有证书可用，握手必须失败；监听器仍能服务下一条。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move {
            let stream = timeout(Duration::from_secs(5), server_listener.accept())
                .await
                .expect("未知 SNI 不应阻塞 accept")
                .expect("接受后续连接");
            drop(stream);
        });
        let unknown = timeout(
            Duration::from_secs(2),
            connect_quic(address, client("unknown.srcp", first_pin)),
        )
        .await;
        assert!(!matches!(unknown, Ok(Ok(_))), "未知 SNI 必须失败");
        let mut good = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("first.srcp", first_pin)),
        )
        .await
        .expect("连接超时")
        .expect("未知 SNI 之后监听器仍应可用");
        good.write_all(b"x").await.expect("写首字节");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn single_identity_accepts_custom_sni() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");
        let server = tokio::spawn(async move {
            let mut stream = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("单 identity 自定义 SNI 应被接受")
                .expect("接受连接");
            let mut byte = [0u8; 1];
            stream.read(&mut byte).await.expect("读");
        });

        let mut stream = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("custom.example", pin)),
        )
        .await
        .expect("连接超时")
        .expect("单 identity 端口应接受任意 SNI");
        stream.write_all(b"x").await.expect("写");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn connector_reuses_endpoint() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let listener = Arc::new(listener);
        let address = listener.local_addr().expect("本地地址");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut stream = timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("接受连接")
                    .expect("流");
                let mut byte = [0u8; 1];
                stream.read(&mut byte).await.expect("读");
            }
        });

        let connector = QuicConnector::new(address, client("a.srcp", pin)).expect("创建连接器");
        for _ in 0..2 {
            let stream = timeout(Duration::from_secs(5), connector.connect(address))
                .await
                .expect("连接超时")
                .expect("连接");
            let (_read, mut write) = stream.into_split();
            write.write_all(b"x").await.expect("写");
            write.shutdown().await.expect("关闭");
        }
        server.await.expect("服务端任务");
    }

    /// 回归：服务端丢弃已接受的流后，QUIC 连接必须及时关闭，而不是被单流守卫
    /// 任务持有的 Connection clone 拖到 60 s 空闲超时；客户端读应立即结束。
    #[tokio::test]
    async fn dropping_accepted_stream_closes_connection_promptly() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener =
            bind_quic_server("127.0.0.1:0".parse().expect("地址"), server(vec![identity]))
                .expect("绑定");
        let address = listener.local_addr().expect("本地地址");
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.expect("接受连接");
            // 不读业务数据也不调用 shutdown，直接丢弃：模拟服务端拒绝路径。
            drop(stream);
        });
        let mut client = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", pin)),
        )
        .await
        .expect("连接超时")
        .expect("连接");
        client.write_all(b"x").await.expect("写首字节");
        let mut buffer = [0u8; 4];
        let result = timeout(Duration::from_secs(2), client.read(&mut buffer))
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
    }
}
