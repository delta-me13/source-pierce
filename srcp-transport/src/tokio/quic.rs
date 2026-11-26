//! Tokio + QUIC 传输（P3）。
//!
//! 每个 QUIC 连接只承载一条双向流：控制连接一条、每条数据连接各一条，
//! 与 TCP/KCP 的“数据连接”语义一致（ADR-0016）。
//!
//! TLS 使用自签证书 + SPKI pin：客户端只校验 `SHA-256(SPKI)` 与有效期，
//! 不校验证书链与 SAN/hostname；服务端按 SNI 选择 identity 的证书。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::time::timeout;
use x509_cert::der::{Decode, Encode};

/// 固定 ALPN，与线协议主版本绑定。
pub const ALPN: &[u8] = b"srcp/1";

/// QUIC 建连后等待客户端打开首条双向流的超时。
const ACCEPT_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// 写半端关闭时等待对端确认流数据的超时。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// 证书有效期允许的时钟偏差。
const CLOCK_SKEW_SECS: u64 = 300;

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
}

/// QUIC 客户端 TLS 配置。
pub struct QuicClientOptions {
    /// SNI；默认 `<key_id_hex>.srcp`。
    pub server_name: String,
    /// 允许的服务端 SPKI `SHA-256` 指纹（全 32 字节）。
    pub pins: Vec<[u8; 32]>,
    /// 跳过 pin 与有效期校验，仅开发模式。
    pub insecure: bool,
}

/// QUIC 连接元数据，仅用于日志。
#[derive(Debug, Clone, Default)]
pub struct QuicInfo {
    /// 客户端发送的 SNI。
    pub server_name: Option<String>,
    /// 协商的 ALPN。
    pub alpn: Option<String>,
}

/// QUIC 监听器。
#[derive(Clone)]
pub struct QuicListener {
    endpoint: Arc<Endpoint>,
    local: SocketAddr,
}

impl QuicListener {
    /// 本端地址。
    pub const fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    /// 等待一条 QUIC 连接并接受其首条双向流。
    pub async fn accept(&self) -> io::Result<QuicStream> {
        self.accept_with(|_| {}).await
    }

    /// 同 [`Self::accept`]，并在 TLS/首流失败时把对端地址交给回调，
    /// 供服务端计入统一的失败限速。
    pub async fn accept_with<F>(&self, on_failure: F) -> io::Result<QuicStream>
    where
        F: Fn(SocketAddr),
    {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "QUIC 端点已关闭"))?;
        let peer = incoming.remote_address();
        let connecting = match incoming.accept() {
            Ok(connecting) => connecting,
            Err(error) => {
                on_failure(peer);
                return Err(io::Error::other(format!(
                    "QUIC 接受连接失败（来自 {peer}）：{error}"
                )));
            }
        };
        let connection = match connecting.await {
            Ok(connection) => connection,
            Err(error) => {
                on_failure(peer);
                return Err(io::Error::other(format!(
                    "QUIC 握手失败（来自 {peer}）：{error}"
                )));
            }
        };

        let (send, recv) = match timeout(ACCEPT_STREAM_TIMEOUT, connection.accept_bi()).await {
            Ok(Ok(streams)) => streams,
            Ok(Err(error)) => {
                on_failure(peer);
                connection.close(quinn::VarInt::from_u32(2), b"no bidi stream");
                return Err(io::Error::other(format!(
                    "QUIC 首条双向流失败（来自 {peer}）：{error}"
                )));
            }
            Err(_) => {
                on_failure(peer);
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
            connection.local_ip().unwrap_or(self.local.ip()),
            self.local.port(),
        );
        Ok(QuicStream {
            shared: Arc::new(QuicShared {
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

/// 绑定 QUIC 服务端监听器。
pub fn bind_quic_server(
    address: SocketAddr,
    options: QuicServerOptions,
) -> io::Result<QuicListener> {
    if options.identities.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC 至少需要一个 identity 证书",
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut by_name = HashMap::new();
    let mut first: Option<Arc<CertifiedKey>> = None;
    for identity in options.identities {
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
    config.transport_config(transport_config());

    let endpoint = Endpoint::server(config, address)?;
    let local = endpoint.local_addr()?;
    Ok(QuicListener {
        endpoint: Arc::new(endpoint),
        local,
    })
}

/// 建立一条 QUIC 连接并打开首条双向流。
pub async fn connect_quic(
    address: SocketAddr,
    options: QuicClientOptions,
) -> io::Result<QuicStream> {
    let bind: SocketAddr = if address.is_ipv4() {
        "0.0.0.0:0".parse().expect("IPv4 通配地址")
    } else {
        "[::]:0".parse().expect("IPv6 通配地址")
    };
    let mut endpoint = Endpoint::client(bind)?;
    let local = endpoint.local_addr()?;

    let tls = client_tls(&options)?;
    let crypto = QuicClientConfig::try_from(tls)
        .map_err(|error| io::Error::other(format!("QUIC 客户端配置失败：{error}")))?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport_config());
    endpoint.set_default_client_config(config);

    let connecting = endpoint
        .connect(address, &options.server_name)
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
            _endpoint: Arc::new(endpoint),
            connection,
            info,
        }),
        send,
        recv,
        peer,
        local,
    })
}

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).expect("60 秒是合法空闲超时"),
    ));
    config.keep_alive_interval(None);
    config.max_concurrent_bidi_streams(1u32.into());
    config.max_concurrent_uni_streams(0u32.into());
    config.stream_receive_window((32 * 1024 * 1024u32).into());
    config.receive_window((40 * 1024 * 1024u32).into());
    config.send_window(40 * 1024 * 1024);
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
    match data {
        Some(data) => QuicInfo {
            server_name: data.server_name.clone(),
            alpn: data
                .protocol
                .as_ref()
                .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
        },
        None => QuicInfo::default(),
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
            Some(name) => self.by_name.get(name).cloned(),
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

struct QuicShared {
    _endpoint: Arc<Endpoint>,
    connection: Connection,
    info: QuicInfo,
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
            Err(error) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                error.to_string(),
            )),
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
            Err(error) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                error.to_string(),
            )),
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
        }
    }

    #[tokio::test]
    async fn quic_stream_roundtrip() {
        let identity = make_identity("a.srcp");
        let pin = pin_of(&identity);
        let listener = bind_quic_server(
            "127.0.0.1:0".parse().expect("地址"),
            QuicServerOptions {
                identities: vec![identity],
            },
        )
        .expect("绑定");
        let address = listener.local_addr().expect("本地地址");

        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("接受连接");
            let mut buffer = [0u8; 4];
            let mut read = 0;
            while read < buffer.len() {
                read += stream.read(&mut buffer[read..]).await.expect("读");
            }
            assert_eq!(&buffer, b"ping");
            stream.write_all(b"pong").await.expect("写");
            stream.write_all(b"!").await.expect("写");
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
        let listener = bind_quic_server(
            "127.0.0.1:0".parse().expect("地址"),
            QuicServerOptions {
                identities: vec![identity],
            },
        )
        .expect("绑定");
        let address = listener.local_addr().expect("本地地址");

        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let result = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("a.srcp", [0u8; 32])),
        )
        .await
        .expect("连接超时");
        assert!(result.is_err(), "错误 pin 必须失败");
        server.await.expect("服务端任务");
    }

    #[tokio::test]
    async fn insecure_skips_pin() {
        let identity = make_identity("a.srcp");
        let listener = bind_quic_server(
            "127.0.0.1:0".parse().expect("地址"),
            QuicServerOptions {
                identities: vec![identity],
            },
        )
        .expect("绑定");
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
            QuicServerOptions {
                identities: vec![first, second],
            },
        )
        .expect("绑定");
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

        // 第二条：SNI=first，但 pin 是 second，证书选择后 pin 必须失败。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move { server_listener.accept().await.is_err() });
        let result = timeout(
            Duration::from_secs(5),
            connect_quic(address, client("first.srcp", second_pin)),
        )
        .await
        .expect("连接超时");
        assert!(result.is_err(), "pin 与所选证书不匹配时必须失败");
        assert!(
            server.await.expect("服务端任务"),
            "pin 不匹配时服务端也必须失败"
        );

        // 第三条：未知 SNI 没有证书可用，服务端握手必须失败。
        // 客户端可能等到空闲超时才报错，所以只等服务端结果并中止客户端任务。
        let server_listener = listener.clone();
        let server = tokio::spawn(async move { server_listener.accept().await.is_err() });
        let client_task = tokio::spawn(connect_quic(address, client("unknown.srcp", first_pin)));
        let server_failed = timeout(Duration::from_secs(5), server)
            .await
            .expect("服务端超时")
            .expect("服务端任务");
        assert!(server_failed, "未知 SNI 必须失败");
        client_task.abort();
    }
}
