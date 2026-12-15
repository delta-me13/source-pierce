use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use kcp::Kcp;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::mux::KcpMux;
use super::{KcpOptions, lock, now_millis, now_millis_u64};

/// 单次写入上限，避免 `Kcp::send` 因超过接收窗口而报错。
const MAX_WRITE_SEGMENTS: usize = 120;
/// 已入队但尚未交给 KCP 的字节上限。
const MAX_QUEUED_WRITE: usize = 1024 * 1024;
/// 输入通道容量；满时丢包，由 KCP 重传恢复。
const INPUT_QUEUE: usize = 256;
/// 接收通道容量（P1-4）：满时暂停从 KCP 读取，数据留在 KCP 接收队列，
/// 接收窗口收紧后对端自然限速，避免无界内存。
const DATA_QUEUE: usize = 64;
/// 等待发送的字节估算上限（`wait_snd × mtu`，P1-4）：超过时挂起写入，
/// 数据留在应用层，避免 KCP 发送队列在对端停滞时无界增长。
const MAX_SND_WAITING_BYTES: usize = 1024 * 1024;
/// 每次从 KCP 读取的缓冲区大小。
const RECV_CHUNK: usize = 16 * 1024;

/// KCP 输出先进入队列，由会话任务统一 `send_to`。
#[derive(Clone, Default)]
pub(crate) struct PacketSink {
    packets: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

impl PacketSink {
    fn drain(&self) -> Vec<Vec<u8>> {
        let mut packets = lock(&self.packets);
        packets.drain(..).collect()
    }
}

impl Write for PacketSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        lock(&self.packets).push_back(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct WakerSlot {
    waker: Mutex<Option<Waker>>,
}

impl WakerSlot {
    fn register(&self, cx: &mut Context<'_>) {
        *lock(&self.waker) = Some(cx.waker().clone());
    }

    fn wake(&self) {
        if let Some(waker) = lock(&self.waker).take() {
            waker.wake();
        }
    }
}

enum Command {
    Write(Vec<u8>),
    Flush,
    Close,
    CloseNow,
}

/// 一条 KCP 连接（一个 conv）的运行时会话。
pub(crate) struct KcpSession {
    pub(crate) conv: u32,
    pub(crate) peer: SocketAddr,
    pub(crate) local: SocketAddr,
    socket: Arc<UdpSocket>,
    options: KcpOptions,
    sink: PacketSink,
    input_tx: mpsc::Sender<Vec<u8>>,
    command_tx: mpsc::UnboundedSender<Command>,
    input_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    command_rx: Mutex<Option<mpsc::UnboundedReceiver<Command>>>,
    data_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    data_tx: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    /// 当前等待发送的段数（`wait_snd` 快照，由 run 任务每轮更新）。
    snd_waiting: AtomicUsize,
    write_waker: Arc<WakerSlot>,
    /// 读取侧唤醒槽：会话关闭时唤醒阻塞在 `poll_read` 上的读取者。
    read_waker: Arc<WakerSlot>,
    closed: AtomicBool,
    mux: Weak<KcpMux>,
}

impl KcpSession {
    pub(crate) fn new(
        conv: u32,
        peer: SocketAddr,
        local: SocketAddr,
        socket: Arc<UdpSocket>,
        options: KcpOptions,
        mux: Weak<KcpMux>,
    ) -> io::Result<Arc<Self>> {
        options.validate()?;
        let (input_tx, input_rx) = mpsc::channel(INPUT_QUEUE);
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE);
        Ok(Arc::new(Self {
            conv,
            peer,
            local,
            socket,
            options,
            sink: PacketSink::default(),
            input_tx,
            command_tx,
            input_rx: Mutex::new(Some(input_rx)),
            command_rx: Mutex::new(Some(command_rx)),
            data_rx: Mutex::new(Some(data_rx)),
            data_tx,
            queued: Arc::new(AtomicUsize::new(0)),
            snd_waiting: AtomicUsize::new(0),
            write_waker: Arc::new(WakerSlot::default()),
            read_waker: Arc::new(WakerSlot::default()),
            closed: AtomicBool::new(false),
            mux,
        }))
    }

    pub(crate) fn spawn(self: &Arc<Self>) -> io::Result<()> {
        let mut kcp = Kcp::new_stream(self.conv, self.sink.clone());
        if let Err(error) = self.options.configure(&mut kcp) {
            // 会话此时已入 mux 会话表并计过 per_ip；必须走 finish 清理表项与
            // 计数，否则泄漏（审计项 ③）。configure 失败在当前参数校验下不可达，
            // 这里是防御性清理。
            self.finish();
            return Err(error);
        }
        let _ = kcp.update(now_millis());
        let input_rx = lock(&self.input_rx).take();
        let command_rx = lock(&self.command_rx).take();
        if let (Some(input_rx), Some(command_rx)) = (input_rx, command_rx) {
            tokio::spawn(Arc::clone(self).run(kcp, input_rx, command_rx));
        }
        Ok(())
    }

    pub(crate) fn take_data_rx(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        lock(&self.data_rx).take()
    }

    /// 接收通道当前可用槽位；0 表示接收侧背压已生效。
    #[cfg(test)]
    pub(crate) fn data_queue_capacity(&self) -> usize {
        self.data_tx.capacity()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// 登记读取者的唤醒器；`poll_read` 在查询接收通道前调用。
    ///
    /// 关闭路径（`finish`/`close_now`）只唤醒写侧不够：KCP 没有 FIN，
    /// 阻塞在 `poll_recv` 上的读取者必须被显式唤醒才能观察到 EOF。
    pub(crate) fn register_read_waker(&self, cx: &mut Context<'_>) {
        self.read_waker.register(cx);
    }

    /// 收到一个属于本会话的 UDP 包。
    pub(crate) fn input(&self, packet: &[u8]) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        if self.input_tx.try_send(packet.to_vec()).is_err() {
            // 输入队列满时直接丢弃，KCP 会重传。
        }
    }

    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let limit = (self.options.mtu.saturating_sub(24))
            .saturating_mul(MAX_WRITE_SEGMENTS)
            .max(1);
        let len = buf.len().min(limit);
        // 两道闸门：命令通道积压 + KCP 内等待发送的段（P1-4 有界 snd_queue）。
        // `wait_snd × mtu` 是字节上界估计，宁可保守。
        let waiting_bytes = self
            .snd_waiting
            .load(Ordering::Relaxed)
            .saturating_mul(self.options.mtu);
        if self.queued.load(Ordering::Relaxed) + len > MAX_QUEUED_WRITE
            || waiting_bytes + len > MAX_SND_WAITING_BYTES
        {
            self.write_waker.register(cx);
            return Poll::Pending;
        }
        let data = buf[..len].to_vec();
        self.queued.fetch_add(len, Ordering::Relaxed);
        if self.command_tx.send(Command::Write(data)).is_err() {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        Poll::Ready(Ok(len))
    }

    pub(crate) fn request_flush(&self) {
        let _ = self.command_tx.send(Command::Flush);
    }

    pub(crate) fn shutdown(&self) {
        let _ = self.command_tx.send(Command::Close);
    }

    pub(crate) fn close(&self) {
        let _ = self.command_tx.send(Command::Close);
    }

    pub(crate) fn close_now(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.command_tx.send(Command::CloseNow);
        self.write_waker.wake();
        self.read_waker.wake();
    }

    async fn run(
        self: Arc<Self>,
        mut kcp: Kcp<PacketSink>,
        mut input_rx: mpsc::Receiver<Vec<u8>>,
        mut command_rx: mpsc::UnboundedReceiver<Command>,
    ) {
        let mut closing = false;
        let mut close_deadline: Option<u64> = None;
        let mut last_rx = now_millis_u64();
        let mut recv_buffer = vec![0u8; RECV_CHUNK];

        loop {
            let now = now_millis();
            if let Err(error) = kcp.update(now) {
                eprintln!("KCP conv={} update 失败：{error}", self.conv);
                break;
            }
            if let Err(error) = kcp.flush() {
                eprintln!("KCP conv={} flush 失败：{error}", self.conv);
                break;
            }
            if !self.send_packets().await {
                break;
            }
            self.pump_read(&mut kcp, &mut recv_buffer);
            // 更新等待发送快照；下降时唤醒写入者（发送配额恢复）。
            let waiting = kcp.wait_snd();
            if waiting < self.snd_waiting.swap(waiting, Ordering::Relaxed) {
                self.write_waker.wake();
            }

            if kcp.is_dead_link() {
                break;
            }
            if self.closed.load(Ordering::Relaxed) {
                break;
            }
            let now64 = now_millis_u64();
            if now64.saturating_sub(last_rx) > self.options.session_timeout.as_millis() as u64 {
                break;
            }
            if closing {
                if kcp.wait_snd() == 0 {
                    break;
                }
                let deadline = *close_deadline
                    .get_or_insert_with(|| now64 + self.options.close_timeout.as_millis() as u64);
                if now64 >= deadline {
                    break;
                }
            }

            let next = kcp.check(now).max(1);
            tokio::select! {
                command = command_rx.recv() => {
                    match command {
                        Some(Command::Write(data)) => {
                            self.queued.fetch_sub(data.len(), Ordering::Relaxed);
                            self.write_waker.wake();
                            if let Err(error) = kcp.send(&data) {
                                eprintln!("KCP conv={} send 失败：{error}", self.conv);
                                break;
                            }
                        }
                        Some(Command::Flush) => {}
                        Some(Command::Close) => closing = true,
                        Some(Command::CloseNow) => break,
                        None => closing = true,
                    }
                }
                packet = input_rx.recv() => {
                    if let Some(packet) = packet {
                        if kcp.input(&packet).is_ok() {
                            last_rx = now_millis_u64();
                        }
                    } else {
                        // mux 已释放；等待发送队列排空后关闭。
                        closing = true;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(u64::from(next))) => {}
            }
        }

        self.finish();
    }

    async fn send_packets(&self) -> bool {
        let packets = self.sink.drain();
        for packet in packets {
            if let Err(error) = self.socket.send_to(&packet, self.peer).await {
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) {
                    // UDP 丢包由 KCP 重传恢复。
                    continue;
                }
                eprintln!("KCP conv={} 发送失败：{error}", self.conv);
                return false;
            }
        }
        true
    }

    fn pump_read(&self, kcp: &mut Kcp<PacketSink>, buffer: &mut Vec<u8>) {
        loop {
            // 先预留再 recv：通道满时本轮停止读取，数据留在 KCP 接收队列，
            // 接收窗口收紧后对端自然限速（P1-4 有界 data_tx）。
            let Ok(permit) = self.data_tx.try_reserve() else {
                return;
            };
            match kcp.recv(buffer) {
                Ok(0) => return,
                Ok(n) => permit.send(buffer[..n].to_vec()),
                Err(kcp::Error::UserBufTooSmall) => match kcp.peeksize() {
                    Ok(size) => buffer.resize(size.max(RECV_CHUNK), 0),
                    Err(_) => return,
                },
                Err(_) => return,
            }
        }
    }

    fn finish(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.write_waker.wake();
        self.read_waker.wake();
        if let Some(mux) = self.mux.upgrade() {
            mux.remove(self.peer, self.conv);
        }
    }
}
