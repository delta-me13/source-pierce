use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use kcp::{KCP_OVERHEAD, Kcp, get_sn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::{KcpConnector, KcpListener, KcpOptions, KcpServerOptions};

fn options() -> KcpOptions {
    KcpOptions {
        session_timeout: Duration::from_secs(30),
        close_timeout: Duration::from_secs(2),
        ..KcpOptions::default()
    }
}

fn server_options() -> KcpServerOptions {
    KcpServerOptions {
        kcp: options(),
        ..KcpServerOptions::default()
    }
}

#[tokio::test]
async fn two_streams_share_one_endpoint() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut first, peer_first) = listener.accept().await.unwrap();
        let (mut second, peer_second) = listener.accept().await.unwrap();
        assert_eq!(peer_first, peer_second, "两个 conv 必须来自同一个 UDP 端点");

        let mut buffer = [0u8; 5];
        first.read_exact(&mut buffer).await.unwrap();
        first.write_all(&buffer).await.unwrap();
        first.flush().await.unwrap();

        let mut buffer = [0u8; 5];
        second.read_exact(&mut buffer).await.unwrap();
        second.write_all(&buffer).await.unwrap();
        second.flush().await.unwrap();
        // 测试中保持监听器存活到客户端读完；生产环境由 run_control_listener 持续持有。
        std::mem::forget(listener);
    });

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut first = connector.connect().unwrap();
    let mut second = connector.connect().unwrap();
    assert_ne!(first.conv(), second.conv());

    first.write_all(b"alpha").await.unwrap();
    first.flush().await.unwrap();
    second.write_all(b"bravo").await.unwrap();
    second.flush().await.unwrap();

    let mut buffer = [0u8; 5];
    first.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"alpha");
    let mut buffer = [0u8; 5];
    second.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"bravo");

    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn admission_denies_before_accept() {
    let deny: super::mux::Admit = Arc::new(|_| false);
    let mut listener = KcpListener::bind_with_admission(
        "127.0.0.1:0".parse().unwrap(),
        server_options(),
        Some(deny),
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut stream = connector.connect().unwrap();
    let _ = stream.write_all(b"hello").await;

    assert!(
        timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_err(),
        "预认证拒绝后不应产生 accept"
    );
}

#[tokio::test]
async fn malformed_packet_does_not_break_listener() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"garbage", address).await.unwrap();
    socket.send_to(&[0u8; 24], address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        stream.write_all(&buffer).await.unwrap();
        stream.flush().await.unwrap();
        std::mem::forget(listener);
    });

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut stream = connector.connect().unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut buffer = [0u8; 4];
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"ping");
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn large_roundtrip_is_chunked() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    const SIZE: usize = 256 * 1024;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0u8; SIZE];
        stream.read_exact(&mut buffer).await.unwrap();
        stream.write_all(&buffer).await.unwrap();
        stream.flush().await.unwrap();
        std::mem::forget(listener);
    });

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut stream = connector.connect().unwrap();
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut received = vec![0u8; SIZE];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(payload, received);

    timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
}

/// 回归：会话关闭必须唤醒阻塞的读取者并返回 EOF。
///
/// KCP 没有 FIN，`data_tx` 又由会话 Arc 持有，接收通道永远不会自行关闭；
/// 若关闭路径不唤醒读侧，`poll_read` 会永久挂起（修复前的行为）。
#[tokio::test]
async fn closed_session_wakes_blocked_reader_with_eof() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let session = super::session::KcpSession::new(
        424242,
        address,
        address,
        socket.clone(),
        options(),
        Weak::new(),
    )
    .unwrap();
    let mut stream = super::stream::KcpStream::new(session.clone());
    session.spawn().expect("会话任务应能启动");

    // 读取者先挂起在接收通道上，再关闭会话。
    let reader = tokio::spawn(async move { stream.read(&mut [0u8; 4]).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    session.close_now();

    let count = timeout(Duration::from_secs(5), reader)
        .await
        .expect("会话关闭必须唤醒阻塞的读取者")
        .unwrap()
        .expect("关闭后读取应返回 EOF 而非错误");
    assert_eq!(count, 0, "关闭后应读到 EOF（0 字节）");
}

/// 回归：触发新会话创建的首包（PUSH sn=0）必须喂给会话。
///
/// 修复前该包被丢弃，对端首个数据段要等 KCP 重传才能到达；本测试用
/// 独立 KCP 状态机只发一个包（没有重传），修复前服务端永远读不到数据。
#[tokio::test]
async fn first_packet_is_fed_to_new_session() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    // 模拟客户端：独立 KCP 状态机发出首个 PUSH(sn=0) 数据包。
    let collector = Collector::default();
    let mut kcp = Kcp::new_stream(9527, collector.clone());
    kcp.update(0).unwrap();
    kcp.send(b"ping").unwrap();
    kcp.flush().unwrap();
    let packet = collector
        .take()
        .into_iter()
        .find(|packet| packet.len() > KCP_OVERHEAD && get_sn(packet) == 0)
        .expect("应产生一个 PUSH(sn=0) 数据包");

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&packet, address).await.unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        std::mem::forget(listener);
        buffer
    });
    let buffer = timeout(Duration::from_secs(2), server)
        .await
        .expect("服务端必须立即从触发首包读到数据，而不是等待重传")
        .unwrap();
    assert_eq!(&buffer, b"ping");
}

#[derive(Default, Clone)]
struct Collector(Arc<Mutex<Vec<Vec<u8>>>>);

impl Collector {
    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.0.lock().expect("collector 锁"))
    }
}

impl std::io::Write for Collector {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("collector 锁").push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 生成一个携带数据的 KCP PUSH(sn=0) 包（无 socket，独立状态机）。
fn push_packet(conv: u32, payload: &[u8]) -> Vec<u8> {
    let collector = Collector::default();
    let mut kcp = Kcp::new_stream(conv, collector.clone());
    kcp.update(0).unwrap();
    kcp.send(payload).unwrap();
    kcp.flush().unwrap();
    collector
        .take()
        .into_iter()
        .next()
        .expect("应产生一个数据报文")
}

/// P1-3：每 IP 会话计数 O(1)，会话关闭后计数释放。
#[tokio::test]
async fn per_ip_session_cap_is_enforced_and_released() {
    let mut listener = KcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        KcpServerOptions {
            kcp: options(),
            max_sessions: 4,
            max_sessions_per_ip: 2,
            accept_backlog: 8,
            ..KcpServerOptions::default()
        },
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // 同一 IP 的三个 conv，每 IP 上限 2：第三个被拒绝。
    for conv in [111u32, 222, 333] {
        socket
            .send_to(&push_packet(conv, b"x"), address)
            .await
            .unwrap();
    }
    let (first, _) = listener.accept().await.unwrap();
    let (second, _) = listener.accept().await.unwrap();
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "第三个会话应被每 IP 上限拒绝"
    );

    // 关闭一个会话后计数释放，新 conv 可以接入。
    drop(first);
    let accepted = loop {
        socket
            .send_to(&push_packet(444, b"x"), address)
            .await
            .unwrap();
        if let Ok(Ok((stream, _))) = timeout(Duration::from_millis(300), listener.accept()).await {
            break stream;
        }
    };
    drop(second);
    drop(accepted);
    std::mem::forget(listener);
}

/// P1-4：接收通道有界；慢读取者下背压生效且数据不丢。
#[tokio::test]
async fn receive_queue_stays_bounded_and_lossless() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    const SIZE: usize = 2 * 1024 * 1024;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // 先不读：等待接收通道填满（背压生效）。
        let bounded = timeout(Duration::from_secs(10), async {
            loop {
                if stream.data_queue_capacity() == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok();
        // 再读完全部，验证不丢数据。
        let mut received = Vec::with_capacity(SIZE);
        let mut chunk = vec![0u8; 4096];
        while received.len() < SIZE {
            let n = timeout(Duration::from_secs(30), stream.read(&mut chunk))
                .await
                .expect("读取超时")
                .expect("读取失败");
            assert!(n > 0, "连接在数据读完前关闭");
            received.extend_from_slice(&chunk[..n]);
            if received.len().is_multiple_of(256 * 1024) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        std::mem::forget(listener);
        (bounded, received)
    });

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut stream = connector.connect().unwrap();
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let (bounded, received) = timeout(Duration::from_secs(60), server)
        .await
        .unwrap()
        .unwrap();
    assert!(bounded, "慢读取者下接收通道应填满（背压生效）");
    assert_eq!(payload, received, "背压下数据不得丢失或损坏");
}

fn cookie_server_options() -> KcpServerOptions {
    KcpServerOptions {
        kcp: options(),
        cookie: true,
        ..KcpServerOptions::default()
    }
}

/// ADR-0021：cookie 门控下，伪造源（只发首包、不回显挑战）拿不到会话。
///
/// 服务端应向声称的源回一个 cmd=90 挑战包，但因对端无法回显，绝不建会话、
/// 不进 accept、不分配缓冲——这是无状态 cookie 抗源伪造的核心收益。
#[tokio::test]
async fn cookie_gate_blocks_session_without_echo() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), cookie_server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    // 模拟伪造源：独立 KCP 状态机发出 PUSH(sn=0)，但不会回显挑战。
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(7777, b"x"), address)
        .await
        .unwrap();

    let mut buffer = vec![0u8; 128];
    let (size, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("服务端应向声称的源回 cookie 挑战包（接收超时）")
        .expect("挑战包接收失败");
    assert!(size >= 6, "挑战包至少含头部");
    assert_eq!(buffer[4], 90, "应回 cmd=90 cookie 挑战包");
    assert_eq!(buffer[5], 1, "类型应为挑战");

    // 伪造源不回显 → 服务端不建会话、不进 accept。
    assert!(
        timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_err(),
        "未回显 cookie 不应建会话"
    );
    std::mem::forget(listener);
}

/// ADR-0021：合法客户端完成挑战/回显后建会话，数据正常往返。
///
/// 客户端 `KcpConnector` 的 mux 会自动回显挑战；服务端验证通过后建会话，
/// 客户端 KCP 重传的首包送达，会话建立并回显数据。建连增加约 1 个 RTO。
#[tokio::test]
async fn cookie_roundtrip_establishes_session_and_flows_data() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), cookie_server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 5];
        stream.read_exact(&mut buffer).await.unwrap();
        stream.write_all(&buffer).await.unwrap();
        stream.flush().await.unwrap();
        std::mem::forget(listener);
    });

    let connector = KcpConnector::new(address, options()).await.unwrap();
    let mut stream = connector.connect().unwrap();
    stream.write_all(b"alpha").await.unwrap();
    stream.flush().await.unwrap();

    let mut buffer = [0u8; 5];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buffer))
        .await
        .expect("cookie 回显后会话应建立并送达数据")
        .unwrap();
    assert_eq!(&buffer, b"alpha");

    timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
}

/// ADR-0021：cookie 关闭时维持止血版行为——首包即建会话（无挑战往返）。
#[tokio::test]
async fn cookie_disabled_creates_session_on_first_packet() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    // 独立 KCP 状态机发出 PUSH(sn=0)；cookie 关闭时无需回显即建会话。
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(8888, b"ping"), address)
        .await
        .unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        std::mem::forget(listener);
        buffer
    });
    let buffer = timeout(Duration::from_secs(5), server)
        .await
        .expect("cookie 关闭时首包应直接建会话")
        .unwrap();
    assert_eq!(&buffer, b"ping");
}

/// 构造一个伪造的 mux 级 cookie 包：conv(4 LE) + cmd=90 + kind + blob。
/// 长度与真实 cookie 包一致（`COOKIE_PACKET_LEN`），用于触发服务端处理路径。
fn forged_cookie_packet(conv: u32, kind: u8) -> Vec<u8> {
    let mut packet = vec![0u8; 6 + srcp_core::crypto::COOKIE_BLOB_LEN];
    packet[..4].copy_from_slice(&conv.to_le_bytes());
    packet[4] = 90; // COOKIE_CMD
    packet[5] = kind;
    packet
}

/// 审计项 ①：服务端不回显伪造的 cookie 挑战包。
///
/// 服务端只验证 `COOKIE_RETRY`；收到 `kind=1`（挑战）应直接丢弃、不回包。修复前
/// 服务端会把任何 `cmd=90`/`kind=1` 包原样回显为 `kind=2`，构成对伪造源的反射面。
#[tokio::test]
async fn server_does_not_echo_forged_cookie_challenge() {
    let listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), cookie_server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&forged_cookie_packet(4242, 1), address)
        .await
        .unwrap();

    let mut buffer = vec![0u8; 128];
    assert!(
        timeout(Duration::from_millis(500), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "服务端不应回显伪造的挑战包（kind=1）"
    );
    std::mem::forget(listener);
}

/// 审计项 ②：cookie 开启时，已封禁 IP 的首包直接丢弃，不回挑战。
///
/// 修复前 `admit` 只在 `create_session` 检查，已封禁 IP 会先收到 cookie 挑战回应，
/// 与 ADR-0020 第 8 条「已封禁 IP 的包直接丢弃」不符。
#[tokio::test]
async fn blocked_ip_gets_no_cookie_challenge() {
    let deny: super::mux::Admit = Arc::new(|_| false);
    let listener = KcpListener::bind_with_admission(
        "127.0.0.1:0".parse().unwrap(),
        cookie_server_options(),
        Some(deny),
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(5555, b"x"), address)
        .await
        .unwrap();

    let mut buffer = vec![0u8; 128];
    assert!(
        timeout(Duration::from_millis(500), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "已封禁 IP 不应收到 cookie 挑战"
    );
    std::mem::forget(listener);
}

/// 审计项 ③（服务端路径）：会话任务无法启动（configure 失败）时，会话表与 per_ip
/// 计数必须清理，不得泄漏容量。
///
/// configure 失败在正常参数校验下不可达，这里用 test-only 开关强制触发；首包经
/// `create_session` 建会话后 `spawn` 失败，应走 `finish` 清理（修复前只 `close_now`，
/// 会话表项与 per_ip 残留）。
#[tokio::test]
async fn failed_server_session_spawn_does_not_leak_capacity() {
    let listener = KcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        KcpServerOptions {
            kcp: KcpOptions {
                force_configure_error: true,
                ..KcpOptions::default()
            },
            max_sessions: 4,
            max_sessions_per_ip: 2,
            ..KcpServerOptions::default()
        },
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    // cookie 关闭（默认），首包即触发 create_session；configure 失败 → finish 清理。
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(9001, b"x"), address)
        .await
        .unwrap();
    // 给 recv_loop 足够时间处理首包（环回处理远快于此）。
    tokio::time::sleep(Duration::from_millis(300)).await;

    let local_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        listener.session_count(),
        0,
        "configure 失败的会话不应残留在会话表（审计项 ③）"
    );
    assert_eq!(
        listener.per_ip_count(local_ip),
        0,
        "configure 失败的会话不应残留 per_ip 计数（审计项 ③）"
    );
    std::mem::forget(listener);
}

/// 审计项 ③（客户端路径）：configure 失败时 `connect` 返回错误，且会话不残留。
///
/// 与上一条共用 `spawn` 的清理逻辑，这里直接观测 `add_client` 的返回值与会话表。
#[tokio::test]
async fn failed_client_session_spawn_returns_error_and_cleans_up() {
    let connector = KcpConnector::new(
        "127.0.0.1:9".parse().unwrap(),
        KcpOptions {
            force_configure_error: true,
            ..KcpOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(connector.session_count(), 0, "初始会话表应为空");
    assert!(
        connector.connect().is_err(),
        "configure 失败时 connect 应返回错误"
    );
    assert_eq!(
        connector.session_count(),
        0,
        "spawn 失败的会话不应残留会话表（审计项 ③）"
    );
}

/// 审计项 ⑧：cookie 验证通过后 `create_session` 仍复核 admit——挑战签发后
/// 才被 ban 的 IP，即使回显有效 cookie 也拿不到会话。
///
/// 审计项 ② 的测试覆盖「已封禁 IP 收不到挑战」；本条补上另一组合缺口：
/// 挑战签发时 admit 尚放行，随后该 IP 被封禁（如握手失败记账所致），客户端
/// 按挑战回显有效 cookie——服务端 admit 复核必须仍然拒绝、不建会话。
#[tokio::test]
async fn ip_banned_after_challenge_denies_valid_cookie_retry() {
    let denied = Arc::new(AtomicBool::new(false));
    let flag = denied.clone();
    let admit: super::mux::Admit = Arc::new(move |_| !flag.load(Ordering::Relaxed));
    let mut listener = KcpListener::bind_with_admission(
        "127.0.0.1:0".parse().unwrap(),
        cookie_server_options(),
        Some(admit),
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    // 首包（admit 放行）→ 收到有效挑战。
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(6006, b"x"), address)
        .await
        .unwrap();
    let mut buffer = vec![0u8; 128];
    let (size, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("应收到 cookie 挑战")
        .expect("挑战包接收失败");
    assert_eq!(buffer[4], 90, "应回 cmd=90 cookie 挑战包");
    assert_eq!(buffer[5], 1, "类型应为挑战");

    // 模拟挑战签发后封禁该 IP（如握手失败记账）。
    denied.store(true, Ordering::Relaxed);

    // 回显挑战（kind 改 2，与真实客户端 mux 行为一致）；cookie 本身仍有效。
    buffer[5] = 2;
    socket.send_to(&buffer[..size], address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(
        timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_err(),
        "挑战签发后封禁的 IP 即使回显有效 cookie 也不应建会话"
    );
    assert_eq!(listener.session_count(), 0, "admit 复核失败后不应建会话");

    // 对照组（审核建议：非空洞性自包含）：解封后走同样的「首包 → 收挑战 → 回显」
    // 流程能建会话——证明封禁组的「无会话」确因 admit 复核拒绝，而非回显流程
    // 本身建不了会话（cookie 无效也会表现为无会话）。
    denied.store(false, Ordering::Relaxed);
    let control = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    control
        .send_to(&push_packet(6007, b"y"), address)
        .await
        .unwrap();
    let mut control_buffer = vec![0u8; 128];
    let (control_size, _) = timeout(
        Duration::from_secs(2),
        control.recv_from(&mut control_buffer),
    )
    .await
    .expect("未封禁时应收到挑战")
    .expect("挑战包接收失败");
    control_buffer[5] = 2;
    control
        .send_to(&control_buffer[..control_size], address)
        .await
        .unwrap();
    let _control_stream = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("未封禁时同样的回显应能建会话");
    assert_eq!(listener.session_count(), 1, "会话表应只剩对照组会话");
    std::mem::forget(listener);
}

/// 审计缺口 1：mux 级 cookie TTL 到期自愈闭环（ADR-0021 Q4）。
///
/// 过期回显被拒（不建会话）；客户端重传首包触发重新挑战，回显新 cookie 后
/// 正常建会话——自愈闭环无需服务端记录重试次数（保持无状态）。
#[tokio::test]
async fn expired_cookie_retry_triggers_rechallenge_and_self_heals() {
    let mut listener = KcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        KcpServerOptions {
            kcp: options(),
            cookie: true,
            cookie_ttl: Duration::from_secs(1),
            ..KcpServerOptions::default()
        },
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    // 首包 → 挑战（TTL 1 s）。
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&push_packet(7101, b"x"), address)
        .await
        .unwrap();
    let mut buffer = vec![0u8; 128];
    let (size, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("应收到 cookie 挑战")
        .expect("挑战包接收失败");
    assert_eq!(buffer[4], 90, "应回 cmd=90 cookie 挑战包");

    // TTL 到期后回显过期 cookie → 应被拒、不建会话。
    tokio::time::sleep(Duration::from_millis(1200)).await;
    buffer[5] = 2;
    socket.send_to(&buffer[..size], address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "过期 cookie 回显不应建会话"
    );

    // 客户端重传首包 → 服务端重新挑战 → 回显新挑战 → 建会话。
    socket
        .send_to(&push_packet(7101, b"x"), address)
        .await
        .unwrap();
    let (size2, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("重传应触发重新挑战")
        .expect("挑战包接收失败");
    assert_eq!(buffer[4], 90, "重新挑战应为 cmd=90");
    assert_eq!(buffer[5], 1, "类型应为挑战");
    buffer[5] = 2;
    socket.send_to(&buffer[..size2], address).await.unwrap();
    let (_stream, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("重新挑战并回显后应建会话（自愈闭环）")
        .unwrap();
    std::mem::forget(listener);
}

/// 审计缺口 2：挑战-回显跨越密钥轮换边界仍建会话（ADR-0021 Q3 窗口）。
///
/// 挑战 A 密封后，挑战 B 触发轮换（A 的密钥降为上一把）；回显 A 用上一把
/// 密钥在窗口内仍可验证，B 用当前密钥验证——两条会话都建立。
#[tokio::test]
async fn cookie_retry_across_key_rotation_still_valid() {
    let mut listener = KcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        KcpServerOptions {
            kcp: options(),
            cookie: true,
            cookie_ttl: Duration::from_secs(30),
            cookie_rotation: Duration::from_millis(200),
            ..KcpServerOptions::default()
        },
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();

    // 连接 A：首包 → 挑战 A（首签只锚定基线，当前密钥 K0）。
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket_a
        .send_to(&push_packet(8101, b"x"), address)
        .await
        .unwrap();
    let mut buffer_a = vec![0u8; 128];
    let (size_a, _) = timeout(Duration::from_secs(2), socket_a.recv_from(&mut buffer_a))
        .await
        .expect("应收到挑战 A")
        .expect("挑战包接收失败");
    assert_eq!(buffer_a[4], 90, "应回 cmd=90 cookie 挑战包");

    // 轮换周期到期后，连接 B 首包触发第二次 seal → 轮换（K0 → previous）。
    tokio::time::sleep(Duration::from_millis(300)).await;
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket_b
        .send_to(&push_packet(8102, b"y"), address)
        .await
        .unwrap();
    let mut buffer_b = vec![0u8; 128];
    let (size_b, _) = timeout(Duration::from_secs(2), socket_b.recv_from(&mut buffer_b))
        .await
        .expect("应收到挑战 B")
        .expect("挑战包接收失败");
    assert_eq!(buffer_b[4], 90, "应回 cmd=90 cookie 挑战包");

    // 回显 A（K0 密封）：窗口内用上一把密钥可验证 → 建会话。
    buffer_a[5] = 2;
    socket_a
        .send_to(&buffer_a[..size_a], address)
        .await
        .unwrap();
    // 回显 B（K1 密封）：当前密钥 → 建会话。
    buffer_b[5] = 2;
    socket_b
        .send_to(&buffer_b[..size_b], address)
        .await
        .unwrap();

    let (first, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("挑战 A 回显应建会话（上一把密钥窗口）")
        .unwrap();
    let (second, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("挑战 B 回显应建会话（当前密钥）")
        .unwrap();
    drop(first);
    drop(second);
    std::mem::forget(listener);
}

/// 审计缺口 3：mux 级垃圾 blob retry（BadMac）与非法 kind 均静默丢弃。
///
/// kind=2 + 全零 blob（issued_at=0 超 TTL；即便在 TTL 内 HMAC 也不通过）被拒
/// 且不建会话；kind≥3 直接丢弃。两者都不回包、不入 accept。
#[tokio::test]
async fn garbage_cookie_blob_and_invalid_kind_are_dropped() {
    let mut listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), cookie_server_options())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // kind=2 + 全零 blob：TTL 检查先拒绝，HMAC 亦不通过。
    socket
        .send_to(&forged_cookie_packet(9101, 2), address)
        .await
        .unwrap();
    // 非法 kind=3：直接丢弃。
    socket
        .send_to(&forged_cookie_packet(9102, 3), address)
        .await
        .unwrap();

    let mut buffer = vec![0u8; 128];
    assert!(
        timeout(Duration::from_millis(500), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "垃圾 blob 与非法 kind 都不应回包"
    );
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "垃圾 blob 与非法 kind 不应建会话"
    );
    std::mem::forget(listener);
}
