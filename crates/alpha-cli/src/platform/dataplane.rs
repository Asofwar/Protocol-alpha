//! Multi-threaded Linux packet pipeline (`ROADMAP.md` T-10, after T-11).
//!
//! Modelled on the wireguard-go data path:
//!
//! ```text
//! TUN reader --(order FIFO)--> UDP sender        (TUN -> UDP)
//!     |                            ^
//!     +--> crypto pool (seal) -----+
//!
//! UDP reader --(order FIFO)--> TUN writer        (UDP -> TUN)
//!     |                            ^
//!     +--> crypto pool (open) -----+
//! ```
//!
//! The readers hold the [`Endpoint`] lock only to plan a batch (reserve
//! counters, find the session of each datagram). AEAD work runs on the
//! crypto worker pool outside the lock, one batch per job, so several batches are
//! sealed or opened at once on different cores. Every batch also goes into
//! a FIFO, and the writer threads take batches strictly in order, waiting
//! for each to finish, so packets of a flow are never reordered. State
//! changes on receive (replay window, roaming, session promotion) happen in
//! the TUN writer under the lock, after AEAD succeeded (`CLAUDE.md` §6.9).

use std::io::{ErrorKind, IoSlice, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use alpha_cli::transport::https::HttpsHub;
use alpha_cli::transport::https_client::HttpsClient;
use alpha_cli::transport::select::{Supervisor, SupervisorAction, SupervisorInput};
use alpha_core::endpoint::{Action, DataTarget, Endpoint, PeerAddr, PeerId, PreparedSend};
use alpha_core::Tai64n;
use nix::sys::socket::{
    recvmsg, sendmsg, setsockopt, sockopt, ControlMessage, ControlMessageOwned, MsgFlags,
    SockaddrStorage,
};
use rand_core::OsRng;
use tracing::{debug, error, info, warn};
use tun_rs::{GROTable, SyncDevice, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};
use zeroize::Zeroize;

use crate::routing::RoutingTable;

/// Most datagrams the kernel accepts in one UDP GSO send (`UDP_MAX_SEGMENTS`).
pub(crate) const GSO_MAX_SEGMENTS: usize = 64;

/// Largest UDP GSO payload: one IPv4 datagram minus IP and UDP headers.
pub(crate) const GSO_MAX_BYTES: usize = 65_507;

/// Batches that may wait in each order FIFO before the reader blocks.
const FIFO_DEPTH: usize = 256;

/// Most datagrams one UDP read batch collects.
const UDP_BATCH: usize = 128;

/// Receive buffer for one (possibly GRO-coalesced) UDP read.
const UDP_READ_BUF: usize = 65_536;

/// Datagrams sealed for one destination, in order.
type Sealed = Vec<(PeerAddr, Vec<u8>)>;

/// Messages received on the HTTPS transport: the remote TCP address (a
/// client's on the server, the server's on the client) and bytes.
pub(crate) type HttpsInbound = Receiver<(SocketAddr, Vec<u8>)>;

/// The HTTPS transport of this tunnel (`SPEC.md` §12): the listener on a
/// server, the outgoing connection on a client.
pub(crate) enum HttpsSide {
    /// Server: connections accepted by the `[https]` listener.
    Server(Arc<HttpsHub>),
    /// Client: one connection to the server, run by the transport
    /// supervisor (`SPEC.md` §12.8).
    Client(Arc<HttpsClient>),
}

/// Period of the client transport supervisor (`SPEC.md` §12.8).
const SUPERVISOR_PERIOD: Duration = Duration::from_secs(1);

/// State shared by the pipeline threads of one tunnel.
pub(crate) struct Shared {
    endpoint: Mutex<Endpoint>,
    start: Instant,
    udp: UdpSocket,
    https: Option<HttpsSide>,
    dev: SyncDevice,
    routing: RoutingTable,
    mtu: u16,
    udp_gso: AtomicBool,
    timer: Timer,
    pool: CryptoPool,
    bufs: Arc<BufPool>,
    stopped_tx: mpsc::Sender<&'static str>,
    stopped_rx: Mutex<Option<Receiver<&'static str>>>,
}

/// Reports a pipeline thread that ended (it never should, so this is a
/// panic, for example in a dependency). Dropped on unwinding as well.
struct ThreadWatch {
    name: &'static str,
    stopped: mpsc::Sender<&'static str>,
}

impl Drop for ThreadWatch {
    fn drop(&mut self) {
        if thread::panicking() {
            error!(thread = self.name, "packet thread panicked");
        }
        let _ = self.stopped.send(self.name);
    }
}

/// Spawns a pipeline thread that reports to `stopped` when it ends.
fn spawn_watched(
    name: &'static str,
    stopped: &mpsc::Sender<&'static str>,
    body: impl FnOnce() + Send + 'static,
) -> std::io::Result<()> {
    let watch = ThreadWatch {
        name,
        stopped: stopped.clone(),
    };
    thread::Builder::new().name(name.into()).spawn(move || {
        let _watch = watch;
        body();
    })?;
    Ok(())
}

/// A job for the crypto pool: seal or open one batch.
type Job = Box<dyn FnOnce(&mut LocalBufs) + Send>;

/// Fixed pool of AEAD worker threads, one per CPU.
///
/// Idle workers block on a channel, so an idle tunnel costs no CPU. A
/// work-stealing pool (rayon) gave the same throughput in
/// `scripts/bench-netns.sh` but spun in `sched_yield` while idle.
struct CryptoPool {
    jobs: crossbeam_channel::Sender<Job>,
}

impl CryptoPool {
    fn new(stopped: &mpsc::Sender<&'static str>, bufs: &Arc<BufPool>) -> std::io::Result<Self> {
        let workers = thread::available_parallelism().map_or(2, usize::from);
        let (tx, rx) = crossbeam_channel::unbounded::<Job>();
        for _ in 0..workers {
            let rx = rx.clone();
            let mut bufs = LocalBufs::new(bufs);
            spawn_watched("alpha-crypto", stopped, move || {
                // Ends when the pool (the only sender) is dropped.
                while let Ok(job) = rx.recv() {
                    job(&mut bufs);
                }
            })?;
        }
        Ok(Self { jobs: tx })
    }

    fn run(&self, job: impl FnOnce(&mut LocalBufs) + Send + 'static) {
        // Workers only exit when the sender is dropped, so this cannot fail
        // while `self` is alive.
        let _ = self.jobs.send(Box::new(job));
    }
}

/// Buffers that move between a thread's cache and the shared pool at once.
const BUF_CHUNK: usize = 64;

/// Most chunks the shared pool keeps (`BUF_CHUNK` buffers each).
const BUF_POOL_CHUNKS: usize = 64;

/// Recycles packet-sized buffers between threads. A buffer is usually
/// allocated on one thread and freed on another; with plain `Vec`s that
/// cross-thread `free` cost more than the copy itself.
///
/// Threads do not touch the shared queue per packet: each keeps a
/// [`LocalBufs`] cache and trades whole chunks with the pool.
struct BufPool {
    put: crossbeam_channel::Sender<Vec<Vec<u8>>>,
    get: crossbeam_channel::Receiver<Vec<Vec<u8>>>,
}

impl BufPool {
    fn new() -> Self {
        let (put, get) = crossbeam_channel::bounded(BUF_POOL_CHUNKS);
        Self { put, get }
    }
}

/// One thread's cache of spare packet buffers in front of a [`BufPool`].
struct LocalBufs {
    shared: Arc<BufPool>,
    cache: Vec<Vec<u8>>,
}

impl LocalBufs {
    fn new(shared: &Arc<BufPool>) -> Self {
        Self {
            shared: Arc::clone(shared),
            cache: Vec::with_capacity(2 * BUF_CHUNK),
        }
    }

    /// An empty buffer, reused if one is available.
    fn take(&mut self) -> Vec<u8> {
        if self.cache.is_empty() {
            if let Ok(chunk) = self.shared.get.try_recv() {
                self.cache = chunk;
            }
        }
        self.cache.pop().unwrap_or_default()
    }

    /// Returns a buffer that held ciphertext only.
    fn give(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        self.cache.push(buf);
        if self.cache.len() >= 2 * BUF_CHUNK {
            let chunk = self.cache.split_off(BUF_CHUNK);
            // A full pool drops the chunk: memory use stays bounded.
            let _ = self.shared.put.try_send(chunk);
        }
    }

    /// Returns a buffer that held plaintext; it is wiped first
    /// (`CLAUDE.md` §6.4).
    fn give_secret(&mut self, mut buf: Vec<u8>) {
        buf.as_mut_slice().zeroize();
        self.give(buf);
    }
}

/// Wakes the timer thread early when the endpoint asks for a nearer tick.
struct Timer {
    deadline: Mutex<Option<Instant>>,
    changed: Condvar,
}

impl Timer {
    fn schedule(&self, at: Instant) {
        let mut deadline = self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        if deadline.is_none_or(|d| at < d) {
            *deadline = Some(at);
            self.changed.notify_one();
        }
    }
}

impl Shared {
    /// Creates the shared state; `udp` must be in blocking mode. `https` is
    /// the HTTPS transport, if configured (`SPEC.md` §12).
    pub(crate) fn new(
        endpoint: Endpoint,
        udp: UdpSocket,
        https: Option<HttpsSide>,
        dev: SyncDevice,
        routing: RoutingTable,
        mtu: u16,
    ) -> std::io::Result<Self> {
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let bufs = Arc::new(BufPool::new());
        Ok(Self {
            pool: CryptoPool::new(&stopped_tx, &bufs)?,
            bufs,
            stopped_tx,
            stopped_rx: Mutex::new(Some(stopped_rx)),
            endpoint: Mutex::new(endpoint),
            start: Instant::now(),
            udp,
            https,
            dev,
            routing,
            mtu,
            udp_gso: AtomicBool::new(true),
            timer: Timer {
                deadline: Mutex::new(None),
                changed: Condvar::new(),
            },
        })
    }

    fn endpoint(&self) -> MutexGuard<'_, Endpoint> {
        // A panic in another thread must not wedge the tunnel; every
        // Endpoint call leaves it consistent on its own.
        self.endpoint.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    /// Executes endpoint actions that do not belong to a data batch
    /// (handshakes, keepalives, queued packets) and arms the timer.
    ///
    /// These datagrams bypass the TX order FIFO, so a keepalive may overtake
    /// a sealed batch still in flight. That is intended: keepalives fire
    /// only on an idle link, and the replay window (`SPEC.md` §5) accepts
    /// counters that arrive out of order.
    fn dispatch(&self, actions: Vec<Action>, gro: &mut GROTable) {
        let mut tun_out = TunQueue::default();
        for action in actions {
            match action {
                Action::SendDatagram { addr, bytes } => self.send_one(addr, &bytes),
                Action::DeliverIpPacket { peer_id, bytes } => {
                    self.queue_tun(peer_id, &bytes, &mut tun_out);
                }
                Action::ScheduleTick { at } => self.timer.schedule(self.start + at),
            }
        }
        self.write_tun(&mut tun_out, gro);
    }

    /// Queues a decrypted packet for TUN if the peer may use its source
    /// address (cryptokey routing).
    fn queue_tun(&self, peer_id: PeerId, packet: &[u8], out: &mut TunQueue) {
        out.push(&self.routing, peer_id, packet);
    }

    fn write_tun(&self, out: &mut TunQueue, gro: &mut GROTable) {
        if out.packets.is_empty() {
            return;
        }
        if let Err(err) = self
            .dev
            .send_multiple(gro, &mut out.packets, VIRTIO_NET_HDR_LEN)
        {
            let packets = out.packets.len();
            warn!(%err, packets, "failed to write IP packets to TUN");
        }
        out.recycle();
    }

    /// Sends one protocol message on the transport of `addr`: a UDP
    /// datagram, or a WebSocket message queued on the HTTPS connection
    /// (`SPEC.md` §12.5). A message that cannot be sent is dropped like a
    /// lost datagram.
    fn send_one(&self, addr: PeerAddr, bytes: &[u8]) {
        match addr {
            PeerAddr::Udp(dst) => {
                if let Err(err) = self.udp.send_to(bytes, dst) {
                    warn!(%addr, %err, "failed to send UDP datagram");
                }
            }
            PeerAddr::Https(dst) => {
                let sent = match &self.https {
                    Some(HttpsSide::Server(hub)) => hub.send(dst, bytes),
                    // One connection: `dst` is its server address, which the
                    // supervisor keeps the peer on (`SPEC.md` §12.5). A
                    // message for an older address is dropped, not sent to
                    // another server.
                    Some(HttpsSide::Client(client)) => {
                        client.remote_addr() == Some(dst) && client.send(bytes)
                    }
                    None => false,
                };
                if !sent {
                    debug!(%addr, "HTTPS connection gone or queue full, dropping message");
                }
            }
        }
    }

    /// Tells the HTTPS server which connections carried messages that the
    /// core accepted in the last batch, so they stay open (`SPEC.md` §12.6).
    /// Empties `valid`. One hub lookup per connection and batch.
    fn touch_https(&self, valid: &mut Vec<SocketAddr>) {
        if let Some(HttpsSide::Server(hub)) = &self.https {
            for remote in valid.iter() {
                hub.touch(*remote);
            }
        }
        valid.clear();
    }

    /// Sends messages in order. Runs of equal-size UDP datagrams to one
    /// address go out with one UDP GSO `sendmsg`; HTTPS messages go one by
    /// one to their connection's queue.
    fn send_batch(&self, queued: &[(PeerAddr, Vec<u8>)]) {
        let mut rest = queued;
        while let Some(((addr, first), _)) = rest.split_first() {
            let PeerAddr::Udp(dst) = *addr else {
                self.send_one(*addr, first);
                rest = rest.get(1..).unwrap_or_default();
                continue;
            };
            let run = if self.udp_gso.load(Ordering::Relaxed) {
                gso_run_len(rest, dst, first.len())
            } else {
                1
            };
            let (now, later) = rest.split_at(run);
            rest = later;
            if run > 1 {
                match send_gso(&self.udp, dst, now) {
                    Ok(()) => continue,
                    Err(err) if gso_unsupported(&err) => {
                        warn!(%err, "UDP GSO unsupported, disabling GSO");
                        self.udp_gso.store(false, Ordering::Relaxed);
                    }
                    Err(err) => warn!(%err, datagrams = run, "UDP GSO send failed"),
                }
            }
            for (addr, bytes) in now {
                self.send_one(*addr, bytes);
            }
        }
    }
}

/// Capacity of a TUN write buffer. `send_multiple` merges TCP segments
/// (GRO) only into a buffer that can hold the merged packet plus twice the
/// virtio header; with smaller buffers every packet is written alone.
const TUN_BUF_CAP: usize = 2 * VIRTIO_NET_HDR_LEN + 65_535;

/// Most spare TUN buffers kept for reuse.
const TUN_SPARE_MAX: usize = 2 * IDEAL_BATCH_SIZE;

/// Packets waiting for one `send_multiple`, plus spare buffers to reuse.
#[derive(Default)]
struct TunQueue {
    packets: Vec<Vec<u8>>,
    spare: Vec<Vec<u8>>,
}

impl TunQueue {
    /// Frames a decrypted packet for `send_multiple` (virtio header room in
    /// front), or drops it when the peer may not use its source address
    /// (cryptokey routing, `allowed_ips` in the config).
    fn push(&mut self, routing: &RoutingTable, peer_id: PeerId, packet: &[u8]) -> bool {
        if packet.is_empty() || !routing.is_allowed_source(peer_id, packet) {
            return false;
        }
        let mut framed = self
            .spare
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(TUN_BUF_CAP));
        framed.clear();
        framed.resize(VIRTIO_NET_HDR_LEN, 0);
        framed.extend_from_slice(packet);
        self.packets.push(framed);
        true
    }

    /// Empties the queue after a write and keeps the buffers, wiping the
    /// plaintext they held (`CLAUDE.md` §6.4).
    fn recycle(&mut self) {
        for mut buf in self.packets.drain(..) {
            buf.as_mut_slice().zeroize();
            if self.spare.len() < TUN_SPARE_MAX && buf.capacity() >= TUN_BUF_CAP {
                self.spare.push(buf);
            }
        }
    }

    fn len(&self) -> usize {
        self.packets.len()
    }
}

/// One entry of the TUN -> UDP order FIFO.
enum TxItem {
    /// A batch being sealed on the pool; yields datagrams in packet order.
    Sealed(Receiver<Sealed>),
    /// Slow-path actions (queueing, handshake) for packets without a session.
    Actions(Vec<Action>),
}

/// One datagram of a UDP -> TUN batch.
struct RxItem {
    src: PeerAddr,
    bytes: Vec<u8>,
    target: Option<DataTarget>,
    plain: Vec<u8>,
    counter: Option<u64>,
}

/// Starts the pipeline threads. They run until the process exits.
///
/// `supervisor` is the client's transport choice for one peer
/// (`SPEC.md` §12.8); it runs only with an HTTPS client in `shared`.
///
/// The returned channel yields the name of any pipeline thread that ended
/// (crypto workers included); the caller must then shut the tunnel down,
/// because packets no longer flow.
pub(crate) fn spawn(
    shared: Arc<Shared>,
    https_inbound: Option<HttpsInbound>,
    supervisor: Option<(PeerId, Supervisor)>,
) -> std::io::Result<Receiver<&'static str>> {
    let stopped_rx = shared
        .stopped_rx
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or_else(|| std::io::Error::other("dataplane already started"))?;
    let stopped = shared.stopped_tx.clone();
    if let Err(err) = setsockopt(&shared.udp, sockopt::UdpGroSegment, &true) {
        info!(%err, "UDP GRO unavailable, reading datagrams one by one");
    }

    let (tx_fifo, tx_order) = mpsc::sync_channel::<TxItem>(FIFO_DEPTH);
    let (rx_fifo, rx_order) = mpsc::sync_channel::<Receiver<Vec<RxItem>>>(FIFO_DEPTH);

    let s = Arc::clone(&shared);
    spawn_watched("alpha-tun-rd", &stopped, move || tun_reader(&s, &tx_fifo))?;
    let s = Arc::clone(&shared);
    spawn_watched("alpha-udp-tx", &stopped, move || udp_sender(&s, &tx_order))?;
    if let Some(inbound) = https_inbound {
        let s = Arc::clone(&shared);
        let fifo = rx_fifo.clone();
        spawn_watched("alpha-https-rd", &stopped, move || {
            https_reader(&s, &inbound, &fifo);
        })?;
    }
    let s = Arc::clone(&shared);
    spawn_watched("alpha-udp-rd", &stopped, move || udp_reader(&s, &rx_fifo))?;
    let s = Arc::clone(&shared);
    spawn_watched("alpha-tun-wr", &stopped, move || tun_writer(&s, &rx_order))?;
    if let (Some((peer, sup)), Some(HttpsSide::Client(client))) = (supervisor, &shared.https) {
        let s = Arc::clone(&shared);
        let client = Arc::clone(client);
        spawn_watched("alpha-transport", &stopped, move || {
            transport_supervisor(&s, &client, peer, sup);
        })?;
    }
    let s = shared;
    spawn_watched("alpha-timer", &stopped, move || timer_loop(&s))?;
    Ok(stopped_rx)
}

/// Pause after a failed read so a lasting error (device gone) does not
/// spin a core and flood the log.
const ERROR_BACKOFF: Duration = Duration::from_millis(10);

fn unix_now() -> Option<Tai64n> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos()).ok()
}

/// TUN -> UDP, stage 1: read a TUN batch, plan it under the lock, hand
/// the sealing to the pool and its place in line to the sender.
fn tun_reader(shared: &Shared, fifo: &SyncSender<TxItem>) {
    let pkt_cap = usize::from(shared.mtu) + 64;
    let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN + 65_535];
    let mut bufs = vec![vec![0u8; pkt_cap]; IDEAL_BATCH_SIZE];
    let mut spare = LocalBufs::new(&shared.bufs);
    let mut sizes = vec![0usize; IDEAL_BATCH_SIZE];
    loop {
        let count = match shared.dev.recv_multiple(&mut raw, &mut bufs, &mut sizes, 0) {
            Ok(n) => n,
            Err(err) => {
                warn!(%err, "TUN receive error");
                thread::sleep(ERROR_BACKOFF);
                continue;
            }
        };
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };

        // Consecutive packets for the same peer form one batch.
        let mut runs: Vec<(PeerId, Vec<&[u8]>)> = Vec::new();
        for (buf, &len) in bufs.iter().zip(&sizes).take(count) {
            let Some(pkt) = buf.get(..len) else { continue };
            let Some(peer_id) = shared.routing.lookup_destination(pkt) else {
                continue;
            };
            match runs.last_mut() {
                Some((peer, run)) if *peer == peer_id => run.push(pkt),
                _ => runs.push((peer_id, vec![pkt])),
            }
        }

        for (peer_id, run) in runs {
            let planned = {
                let now = shared.now();
                let mut endpoint = shared.endpoint();
                let planned = endpoint.prepare_send(now, unix_now, peer_id, &run, &mut OsRng);
                if planned.is_ok() {
                    if let Some(at) = endpoint.timer_deadline(now) {
                        shared.timer.schedule(shared.start + at);
                    }
                }
                planned
            };
            match planned {
                Ok(prepared) => {
                    let item =
                        TxItem::Sealed(seal_on_pool(&shared.pool, &mut spare, prepared, &run));
                    if fifo.send(item).is_err() {
                        return;
                    }
                }
                Err(actions) => {
                    if fifo.send(TxItem::Actions(actions)).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

/// Copies a planned batch and seals it on the crypto pool.
fn seal_on_pool(
    pool: &CryptoPool,
    bufs: &mut LocalBufs,
    prepared: PreparedSend,
    packets: &[&[u8]],
) -> Receiver<Sealed> {
    let (done, result) = mpsc::sync_channel(1);
    let PreparedSend {
        addr,
        cipher,
        slots,
    } = prepared;
    let jobs: Vec<_> = slots
        .into_iter()
        .zip(packets.iter().map(|p| {
            let mut copy = bufs.take();
            copy.extend_from_slice(p);
            copy
        }))
        .collect();
    pool.run(move |bufs| {
        let mut sealed = Vec::with_capacity(jobs.len());
        for ((counter, pad), packet) in jobs {
            let mut out = bufs.take();
            if cipher.seal(counter, &packet, pad, &mut out).is_ok() {
                sealed.push((addr, out));
            } else {
                bufs.give(out);
            }
            bufs.give_secret(packet);
        }
        let _ = done.send(sealed);
    });
    result
}

/// TUN -> UDP, stage 2: send batches strictly in the order they were read.
fn udp_sender(shared: &Shared, order: &Receiver<TxItem>) {
    let mut spare = LocalBufs::new(&shared.bufs);
    let mut gro = GROTable::default();
    let mut pending: Option<TxItem> = None;
    let mut out: Sealed = Vec::new();
    loop {
        let item = match pending.take() {
            Some(item) => item,
            None => match order.recv() {
                Ok(item) => item,
                Err(_) => return,
            },
        };
        match item {
            TxItem::Sealed(batch) => {
                if let Ok(mut datagrams) = batch.recv() {
                    out.append(&mut datagrams);
                }
                // Batches already sealed behind this one join the same
                // send, so UDP GSO gets longer runs.
                while out.len() < GSO_MAX_SEGMENTS {
                    match order.try_recv() {
                        Ok(TxItem::Sealed(next)) => {
                            if let Ok(mut datagrams) = next.recv() {
                                out.append(&mut datagrams);
                            }
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                shared.send_batch(&out);
                for (_, datagram) in out.drain(..) {
                    spare.give(datagram);
                }
            }
            TxItem::Actions(actions) => shared.dispatch(actions, &mut gro),
        }
    }
}

/// UDP -> TUN, stage 1: read datagrams (GRO-coalesced when the kernel
/// allows), find their sessions under the lock, open them on the pool.
fn udp_reader(shared: &Shared, fifo: &SyncSender<Receiver<Vec<RxItem>>>) {
    let mut buf = vec![0u8; UDP_READ_BUF];
    let mut cmsg = nix::cmsg_space!(i32);
    let fd = shared.udp.as_raw_fd();
    let mut spare = LocalBufs::new(&shared.bufs);
    loop {
        let mut batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut flags = MsgFlags::empty(); // first read blocks
        while batch.len() < UDP_BATCH {
            match recv_coalesced(fd, &mut buf, &mut cmsg, flags) {
                Ok((src, len, segment)) => {
                    let data = buf.get(..len).unwrap_or(&[]);
                    split_segments(data, segment, |d| {
                        let mut copy = spare.take();
                        copy.extend_from_slice(d);
                        batch.push((src, copy));
                    });
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    warn!(%err, "UDP receive error");
                    thread::sleep(ERROR_BACKOFF);
                    break;
                }
            }
            flags = MsgFlags::MSG_DONTWAIT;
        }
        if batch.is_empty() {
            continue;
        }
        let batch = batch
            .into_iter()
            .map(|(src, bytes)| (PeerAddr::Udp(src), bytes));
        if !open_on_pool(shared, &mut spare, batch, fifo) {
            return;
        }
    }
}

/// HTTPS -> TUN, stage 1: the same as [`udp_reader`] for messages that the
/// HTTPS transport received (`SPEC.md` §12.4: each message is parsed like
/// a UDP datagram).
fn https_reader(shared: &Shared, inbound: &HttpsInbound, fifo: &SyncSender<Receiver<Vec<RxItem>>>) {
    let mut spare = LocalBufs::new(&shared.bufs);
    while let Ok(first) = inbound.recv() {
        let mut batch = vec![first];
        while batch.len() < UDP_BATCH {
            match inbound.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }
        let batch = batch
            .into_iter()
            .map(|(src, bytes)| (PeerAddr::Https(src), bytes));
        if !open_on_pool(shared, &mut spare, batch, fifo) {
            return;
        }
    }
}

/// Finds the sessions of received messages under the lock and opens them
/// on the crypto pool; the result joins the in-order FIFO to
/// [`tun_writer`]. Returns `false` once the FIFO is closed.
fn open_on_pool(
    shared: &Shared,
    spare: &mut LocalBufs,
    batch: impl Iterator<Item = (PeerAddr, Vec<u8>)>,
    fifo: &SyncSender<Receiver<Vec<RxItem>>>,
) -> bool {
    let items: Vec<RxItem> = {
        let now = shared.now();
        let endpoint = shared.endpoint();
        batch
            .map(|(src, bytes)| RxItem {
                target: endpoint.data_target(now, src, &bytes),
                src,
                bytes,
                plain: spare.take(),
                counter: None,
            })
            .collect()
    };

    let (done, result) = mpsc::sync_channel(1);
    shared.pool.run(move |_| {
        let mut items = items;
        for item in &mut items {
            if let Some(target) = &item.target {
                item.counter = target
                    .cipher
                    .open_with_header(&target.header, &item.bytes, &mut item.plain)
                    .ok();
            }
        }
        let _ = done.send(items);
    });
    fifo.send(result).is_ok()
}

/// Remembers that a message from `src` was accepted by the core, if it came
/// over HTTPS; each connection is listed once per batch.
fn note_valid_https(valid: &mut Vec<SocketAddr>, src: PeerAddr) {
    if let PeerAddr::Https(remote) = src {
        if !valid.contains(&remote) {
            valid.push(remote);
        }
    }
}

/// UDP -> TUN, stage 2: in arrival order, commit authenticated packets
/// (replay window, roaming, session confirmation) and write them to TUN;
/// everything else goes through the regular `handle_datagram` path.
fn tun_writer(shared: &Shared, order: &Receiver<Receiver<Vec<RxItem>>>) {
    let mut gro = GROTable::default();
    let mut tun_out = TunQueue::default();
    let mut udp_out: Sealed = Vec::new();
    let mut spare = LocalBufs::new(&shared.bufs);
    let mut next: Option<Receiver<Vec<RxItem>>> = None;
    // HTTPS connections that carried an accepted message (`SPEC.md` §12.6).
    let mut valid_https: Vec<SocketAddr> = Vec::new();
    loop {
        let batch = match next.take() {
            Some(batch) => batch,
            None => match order.recv() {
                Ok(batch) => batch,
                Err(_) => return,
            },
        };
        let Ok(items) = batch.recv() else { continue };
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        {
            let now = shared.now();
            let mut endpoint = shared.endpoint();
            let mut committed = false;
            for mut item in items {
                match (&item.target, item.counter) {
                    (Some(target), Some(counter)) => {
                        // A replay inside the window fails the commit and is
                        // dropped silently (`SPEC.md` §5, §6.6).
                        let keepalive = item.plain.is_empty();
                        if endpoint.commit_data(now, target, counter, item.src, keepalive) {
                            committed = true;
                            note_valid_https(&mut valid_https, item.src);
                            shared.queue_tun(target.peer_id, &item.plain, &mut tun_out);
                        }
                    }
                    _ => {
                        let actions = endpoint.handle_datagram(
                            now,
                            unix_now,
                            item.src,
                            &item.bytes,
                            &mut OsRng,
                        );
                        // The core answers an invalid message with no
                        // actions at all (`SPEC.md` §6.6). An accepted one
                        // always yields some: a Resp for a valid Init, or a
                        // timer tick for a data packet that passed AEAD and
                        // the replay window (its session has an expiry).
                        if !actions.is_empty() {
                            note_valid_https(&mut valid_https, item.src);
                        }
                        for action in actions {
                            match action {
                                Action::SendDatagram { addr, bytes } => {
                                    udp_out.push((addr, bytes));
                                }
                                Action::DeliverIpPacket { peer_id, bytes } => {
                                    shared.queue_tun(peer_id, &bytes, &mut tun_out);
                                }
                                Action::ScheduleTick { at } => {
                                    shared.timer.schedule(shared.start + at);
                                }
                            }
                        }
                    }
                }
                spare.give_secret(std::mem::take(&mut item.plain));
                spare.give(std::mem::take(&mut item.bytes));
            }
            if committed {
                if let Some(at) = endpoint.timer_deadline(now) {
                    shared.timer.schedule(shared.start + at);
                }
            }
        }
        // Outside the endpoint lock: the hub takes its own.
        shared.touch_https(&mut valid_https);
        // Batches already queued behind this one join the same
        // `send_multiple`, so TUN GRO merges across UDP reads.
        if tun_out.len() < IDEAL_BATCH_SIZE && udp_out.is_empty() {
            if let Ok(batch) = order.try_recv() {
                next = Some(batch);
                continue;
            }
        }
        shared.write_tun(&mut tun_out, &mut gro);
        for (addr, bytes) in udp_out.drain(..) {
            shared.send_one(addr, &bytes);
        }
    }
}

/// Handshake retries, keepalives, rekeys and expiry (`SPEC.md` §4.5, §5).
fn timer_loop(shared: &Shared) {
    let mut gro = GROTable::default();
    loop {
        {
            let mut deadline = shared
                .timer
                .deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            loop {
                let wake = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
                let now = Instant::now();
                if wake <= now {
                    break;
                }
                deadline = shared
                    .timer
                    .changed
                    .wait_timeout(deadline, wake - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            // Tick at least once a second even if nothing is scheduled.
            *deadline = Some(Instant::now() + Duration::from_secs(1));
        }
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        let actions = shared.endpoint().tick(shared.now(), unix_now, &mut OsRng);
        shared.dispatch(actions, &mut gro);
    }
}

/// Runs the client transport [`Supervisor`] (`SPEC.md` §12.8) once every
/// [`SUPERVISOR_PERIOD`]: reads the peer's handshake state under the
/// endpoint lock, applies the resulting address moves and handshakes under
/// the same lock, then turns the HTTPS client on or off and sends the
/// handshake messages. Logs carry modes and addresses only.
fn transport_supervisor(shared: &Shared, client: &HttpsClient, peer: PeerId, mut sup: Supervisor) {
    let mut gro = GROTable::default();
    let mut was_on_https = None;
    loop {
        thread::sleep(SUPERVISOR_PERIOD);
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        let https_remote = client.remote_addr();
        let mut toggles = Vec::new();
        let (actions, peer_addr) = {
            let now = shared.now();
            let mut endpoint = shared.endpoint();
            let Some(status) = endpoint.handshake_status(now, peer) else {
                continue;
            };
            let input = SupervisorInput {
                now,
                status,
                peer_addr: endpoint.peer_addr(peer),
                https_remote,
            };
            let mut out = Vec::new();
            for action in sup.step(&input) {
                match action {
                    SupervisorAction::EnableHttps => {
                        info!(mode = ?sup.mode(), "enabling HTTPS transport");
                        toggles.push(true);
                    }
                    SupervisorAction::DisableHttps => {
                        info!("tunnel works over UDP again, closing HTTPS transport");
                        toggles.push(false);
                    }
                    SupervisorAction::UseHttps { remote, handshake } => {
                        info!(%remote, handshake, "moving tunnel to HTTPS transport");
                        let addr = PeerAddr::Https(remote);
                        endpoint.set_peer_addr(peer, addr);
                        if handshake {
                            out.extend(
                                endpoint.start_handshake_via(now, unix_now, peer, addr, &mut OsRng),
                            );
                        }
                    }
                    SupervisorAction::ProbeUdp(udp) => {
                        info!(%udp, "probing UDP transport");
                        out.extend(endpoint.start_handshake_via(
                            now,
                            unix_now,
                            peer,
                            PeerAddr::Udp(udp),
                            &mut OsRng,
                        ));
                    }
                }
            }
            (out, endpoint.peer_addr(peer))
        };
        for on in toggles {
            client.set_enabled(on);
        }
        // A successful UDP probe moves the peer inside the endpoint.
        let on_https = peer_addr.map(|a| !a.is_udp());
        if on_https.is_some() && on_https != was_on_https {
            if let Some(addr) = peer_addr {
                info!(%addr, "tunnel transport");
            }
            was_on_https = on_https;
        }
        shared.dispatch(actions, &mut gro);
    }
}

/// One `recvmsg`; returns the source, the byte count and the GRO segment
/// size if the kernel coalesced several datagrams into the buffer.
// nix's `recvmsg` takes the control buffer as `&mut Vec<u8>`.
#[allow(clippy::ptr_arg)]
fn recv_coalesced(
    fd: std::os::fd::RawFd,
    buf: &mut [u8],
    cmsg: &mut Vec<u8>,
    flags: MsgFlags,
) -> std::io::Result<(SocketAddr, usize, Option<usize>)> {
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(fd, &mut iov, Some(cmsg), flags)
        .map_err(std::io::Error::from)?;
    let mut segment = None;
    if let Ok(cmsgs) = msg.cmsgs() {
        for c in cmsgs {
            if let ControlMessageOwned::UdpGroSegments(size) = c {
                segment = usize::try_from(size).ok().filter(|&s| s > 0);
            }
        }
    }
    let src = msg
        .address
        .and_then(|a| {
            a.as_sockaddr_in()
                .map(|v4| SocketAddr::from(std::net::SocketAddrV4::from(*v4)))
                .or_else(|| {
                    a.as_sockaddr_in6()
                        .map(|v6| SocketAddr::from(std::net::SocketAddrV6::from(*v6)))
                })
        })
        .ok_or_else(|| std::io::Error::other("datagram without IP source"))?;
    Ok((src, msg.bytes, segment))
}

/// Calls `each` for every datagram of a GRO buffer: `segment`-sized
/// pieces, the last one possibly shorter. Without GRO the buffer is one
/// datagram. Never panics on any length (`CLAUDE.md` §6.7).
fn split_segments(data: &[u8], segment: Option<usize>, mut each: impl FnMut(&[u8])) {
    match segment {
        Some(size) if size > 0 && data.len() > size => data.chunks(size).for_each(each),
        _ => {
            if !data.is_empty() {
                each(data);
            }
        }
    }
}

/// Sends a run of datagrams to one address with a single `sendmsg` and
/// `UDP_SEGMENT` (UDP GSO). The kernel cuts the buffer back into the
/// original datagrams, so what goes on the wire is unchanged.
pub(crate) fn send_gso(
    udp: &UdpSocket,
    addr: SocketAddr,
    run: &[(PeerAddr, Vec<u8>)],
) -> std::io::Result<()> {
    let Some((_, first)) = run.first() else {
        return Ok(());
    };
    let segment = u16::try_from(first.len()).map_err(|_| ErrorKind::InvalidInput)?;
    // One iovec per datagram: the kernel gathers them, no copy here.
    let iov: Vec<IoSlice<'_>> = run.iter().map(|(_, bytes)| IoSlice::new(bytes)).collect();
    let dest = SockaddrStorage::from(addr);
    let cmsg = [ControlMessage::UdpGsoSegments(&segment)];
    loop {
        match sendmsg(udp.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), Some(&dest)) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Errors after which UDP GSO will not start working, so it is switched off:
/// `EIO` (device cannot checksum/segment), `EINVAL` (rejected segment size),
/// `ENOPROTOOPT`/`EOPNOTSUPP` (kernel without `UDP_SEGMENT`).
pub(crate) fn gso_unsupported(err: &std::io::Error) -> bool {
    use nix::errno::Errno;

    err.raw_os_error().is_some_and(|code| {
        [
            Errno::EIO,
            Errno::EINVAL,
            Errno::ENOPROTOOPT,
            Errno::EOPNOTSUPP,
        ]
        .iter()
        .any(|e| *e as i32 == code)
    })
}

/// Length of the leading run of `queue` that one UDP GSO send can carry:
/// same destination, every datagram `segment` bytes long except that the
/// last may be shorter, at most [`GSO_MAX_SEGMENTS`] datagrams and
/// [`GSO_MAX_BYTES`] in total. Always at least 1 for a non-empty queue.
pub(crate) fn gso_run_len(
    queue: &[(PeerAddr, Vec<u8>)],
    addr: SocketAddr,
    segment: usize,
) -> usize {
    let mut total = 0usize;
    let mut run = 0usize;
    for (dst, bytes) in queue.iter().take(GSO_MAX_SEGMENTS) {
        if *dst != PeerAddr::Udp(addr) || bytes.len() > segment || bytes.is_empty() {
            break;
        }
        total += bytes.len();
        if total > GSO_MAX_BYTES {
            break;
        }
        run += 1;
        if bytes.len() < segment {
            break; // a short datagram can only be the last segment
        }
    }
    run.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn routing() -> RoutingTable {
        RoutingTable::new(vec![vec!["10.77.0.2/32".parse().unwrap()]])
    }

    #[test]
    fn tun_queue_frames_packets_with_room_for_gro() {
        let pkt = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
        let mut queue = TunQueue::default();
        assert!(queue.push(&routing(), PeerId(0), &pkt));
        let framed = &queue.packets[0];
        assert_eq!(&framed[..VIRTIO_NET_HDR_LEN], &[0u8; VIRTIO_NET_HDR_LEN]);
        assert_eq!(&framed[VIRTIO_NET_HDR_LEN..], &pkt[..]);
        // Regression: with exact-size buffers tun-rs refused every merge
        // (`InsufficientCap`) and wrote one packet per syscall.
        assert!(framed.capacity() >= TUN_BUF_CAP);
    }

    #[test]
    fn tun_queue_reuses_buffers_without_stale_bytes() {
        let long = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
        let mut queue = TunQueue::default();
        assert!(queue.push(&routing(), PeerId(0), &long));
        queue.recycle();
        assert!(queue.packets.is_empty());
        assert_eq!(queue.spare.len(), 1);
        let mut short = long.clone();
        short.truncate(20);
        assert!(queue.push(&routing(), PeerId(0), &short));
        assert!(queue.spare.is_empty());
        assert_eq!(queue.packets[0].len(), VIRTIO_NET_HDR_LEN + short.len());
    }

    #[test]
    fn tun_queue_recycle_wipes_plaintext() {
        let pkt = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
        let mut queue = TunQueue::default();
        assert!(queue.push(&routing(), PeerId(0), &pkt));
        queue.recycle();
        assert!(queue.spare[0].iter().all(|&b| b == 0));
    }

    #[test]
    fn local_bufs_reuse_buffers_empty() {
        let pool = Arc::new(BufPool::new());
        let mut bufs = LocalBufs::new(&pool);
        let mut buf = bufs.take();
        buf.extend_from_slice(&[0xAA; 1500]);
        let cap = buf.capacity();
        bufs.give_secret(buf);
        let again = bufs.take();
        assert!(again.is_empty());
        assert_eq!(again.capacity(), cap);
        assert_eq!(bufs.take().capacity(), 0, "holds only what was given");
    }

    #[test]
    fn local_bufs_trade_chunks_between_threads() {
        let pool = Arc::new(BufPool::new());
        let mut producer = LocalBufs::new(&pool);
        for _ in 0..2 * BUF_CHUNK {
            producer.give(vec![0u8; 8]);
        }
        assert_eq!(pool.get.len(), 1, "one chunk moved to the shared pool");
        assert_eq!(producer.cache.len(), BUF_CHUNK);
        let mut consumer = LocalBufs::new(&pool);
        assert_eq!(consumer.take().capacity(), 8);
        assert_eq!(consumer.cache.len(), BUF_CHUNK - 1);
        assert_eq!(pool.get.len(), 0);
    }

    #[test]
    fn buf_pool_is_bounded() {
        let pool = Arc::new(BufPool::new());
        let mut bufs = LocalBufs::new(&pool);
        for _ in 0..(BUF_POOL_CHUNKS + 4) * BUF_CHUNK {
            bufs.give(vec![0u8; 8]);
        }
        assert_eq!(pool.get.len(), BUF_POOL_CHUNKS);
        assert!(bufs.cache.len() < 2 * BUF_CHUNK);
    }

    #[test]
    fn note_valid_https_lists_each_connection_once_and_skips_udp() {
        let a: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:40000".parse().unwrap();
        let mut valid = Vec::new();
        for src in [
            PeerAddr::Https(a),
            PeerAddr::Udp(b),
            PeerAddr::Https(a),
            PeerAddr::Https(b),
            PeerAddr::Https(a),
        ] {
            note_valid_https(&mut valid, src);
        }
        assert_eq!(valid, vec![a, b]);
    }

    #[test]
    fn watched_thread_reports_panic() {
        let (tx, rx) = mpsc::channel();
        spawn_watched("test-panics", &tx, || panic!("boom")).unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "test-panics"
        );
    }

    #[test]
    fn negative_tun_queue_drops_foreign_source_and_empty_packet() {
        // Cryptokey routing: a peer may only inject its own allowed sources.
        let spoofed = ipv4_packet([10, 77, 0, 99].into(), [10, 77, 0, 1].into());
        let mut queue = TunQueue::default();
        assert!(!queue.push(&routing(), PeerId(0), &spoofed));
        assert!(!queue.push(&routing(), PeerId(0), &[]));
        assert!(queue.packets.is_empty());
    }

    fn dgrams(spec: &[(&str, usize)]) -> Vec<(PeerAddr, Vec<u8>)> {
        spec.iter()
            .map(|&(addr, len)| (PeerAddr::Udp(addr.parse().unwrap()), vec![0xAA; len]))
            .collect()
    }

    const A: &str = "198.51.100.1:51820";
    const B: &str = "198.51.100.2:51820";

    #[test]
    fn gso_run_takes_equal_datagrams_and_a_short_tail() {
        let q = dgrams(&[(A, 1400), (A, 1400), (A, 1400), (A, 700), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 1400), 4);
    }

    #[test]
    fn negative_gso_run_stops_at_other_peer_or_longer_datagram() {
        let q = dgrams(&[(A, 1400), (B, 1400), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 1400), 1);
        let q = dgrams(&[(A, 700), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 700), 1);
        let q = dgrams(&[(A, 100), (A, 0)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 100), 1);
    }

    #[test]
    fn negative_gso_run_stops_at_https_message_for_same_socket_addr() {
        // An HTTPS message to the same IP and port is another peer address
        // (`SPEC.md` §12.5) and must not be glued into a UDP GSO run.
        let mut q = dgrams(&[(A, 1400), (A, 1400)]);
        q.insert(1, (PeerAddr::Https(A.parse().unwrap()), vec![0xAA; 1400]));
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 1400), 1);
    }

    #[test]
    fn gso_run_respects_kernel_limits() {
        let q = dgrams(&[(A, 100); 100]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 100), GSO_MAX_SEGMENTS);
        let q = dgrams(&[(A, 1450); 64]);
        let run = gso_run_len(&q, A.parse().unwrap(), 1450);
        assert_eq!(run, GSO_MAX_BYTES / 1450);
        assert!(run * 1450 <= GSO_MAX_BYTES);
    }

    #[test]
    fn gso_unsupported_only_for_permanent_errors() {
        use std::io::Error;
        for code in [
            nix::libc::EIO,
            nix::libc::EINVAL,
            nix::libc::ENOPROTOOPT,
            nix::libc::EOPNOTSUPP,
        ] {
            assert!(gso_unsupported(&Error::from_raw_os_error(code)));
        }
        for code in [
            nix::libc::ENOBUFS,
            nix::libc::EAGAIN,
            nix::libc::ECONNREFUSED,
        ] {
            assert!(!gso_unsupported(&Error::from_raw_os_error(code)));
        }
        assert!(!gso_unsupported(&Error::other("not an OS error")));
    }

    #[test]
    fn split_segments_handles_every_length() {
        let data: Vec<u8> = (0..=250u8).collect();
        let mut parts = Vec::new();
        split_segments(&data, Some(100), |d| parts.push(d.to_vec()));
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2].len(), 51);
        assert_eq!(parts.concat(), data);

        let mut parts = Vec::new();
        split_segments(&data, None, |d| parts.push(d.len()));
        assert_eq!(parts, vec![251]);
    }

    #[test]
    fn negative_split_segments_ignores_empty_and_zero_segment() {
        let mut calls = 0;
        split_segments(&[], Some(100), |_| calls += 1);
        split_segments(&[], None, |_| calls += 1);
        assert_eq!(calls, 0);
        let mut parts = Vec::new();
        split_segments(&[1, 2, 3], Some(0), |d| parts.push(d.to_vec()));
        assert_eq!(parts, vec![vec![1, 2, 3]]);
    }

    /// Loopback, no root: GSO send then GRO receive must give back the
    /// original datagrams byte for byte, including a shorter last one.
    #[test]
    fn gso_send_and_gro_receive_round_trip_on_loopback() {
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gro = setsockopt(&rx, sockopt::UdpGroSegment, &true).is_ok();
        let dst = rx.local_addr().unwrap();
        let to = PeerAddr::Udp(dst);
        let mut sent: Vec<(PeerAddr, Vec<u8>)> = (0..5u8).map(|i| (to, vec![i; 1200])).collect();
        sent.push((to, vec![0xEE; 300]));
        assert_eq!(gso_run_len(&sent, dst, 1200), sent.len());

        match send_gso(&tx, dst, &sent) {
            Ok(()) => {}
            // Kernels without UDP_SEGMENT: nothing to check here.
            Err(err) if gso_unsupported(&err) => return,
            Err(err) => panic!("GSO send failed: {err}"),
        }

        let mut buf = vec![0u8; UDP_READ_BUF];
        let mut cmsg = nix::cmsg_space!(i32);
        let mut got: Vec<Vec<u8>> = Vec::new();
        while got.len() < sent.len() {
            let (src, len, segment) =
                recv_coalesced(rx.as_raw_fd(), &mut buf, &mut cmsg, MsgFlags::empty())
                    .expect("datagrams did not arrive");
            assert_eq!(src, tx.local_addr().unwrap());
            if !gro {
                assert!(segment.is_none());
            }
            split_segments(&buf[..len], segment, |d| got.push(d.to_vec()));
        }
        let expected: Vec<Vec<u8>> = sent.into_iter().map(|(_, d)| d).collect();
        assert_eq!(got, expected);
    }
}
