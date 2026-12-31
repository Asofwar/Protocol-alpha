//! Multi-threaded Linux packet pipeline (`ROADMAP.md` T-10, T-12, T-14).
//!
//! ```text
//! TUN reader: read, seal in place, send       (TUN -> UDP/HTTPS, one thread)
//!
//! UDP reader: read, open in place --(order FIFO)--> TUN writer: commit, write
//! ```
//!
//! Every hand-off between threads wakes a sleeping thread, and on a virtual
//! machine (where VPN servers usually run) a wake-up costs tens of
//! microseconds of CPU and latency. So each direction does as few hand-offs
//! as possible (T-14.3): the TUN reader seals each batch itself and sends
//! it, and the UDP reader opens each batch itself; only the TUN writer is a
//! separate thread, because writing to TUN (with GRO and the kernel's TCP
//! receive work) costs about as much as decrypting. The crypto worker pool
//! in the style of wireguard-go that this replaces used about 40% more CPU
//! per gigabyte and was slower in every paired run (`docs/benchmarks.md`).
//!
//! A server runs one such pipeline per core (T-14.6), each on its own TUN
//! queue and UDP socket ([`Queue`]): the kernel keeps every flow on one TUN
//! queue and every client address on one socket, so packets stay in order
//! while different clients use different cores. A client runs one.
//!
//! The readers hold the [`Endpoint`] lock only to plan a batch (reserve
//! counters, find the session of each datagram); AEAD runs outside the lock.
//! State changes on receive (replay window, roaming, session promotion)
//! happen in the TUN writer under the lock, in arrival order and after AEAD
//! succeeded (`CLAUDE.md` §6.9).

use std::io::{ErrorKind, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use alpha_cli::client::{handshake_after_move, udp_batch, STALLED_ATTEMPTS};
use alpha_cli::clock::TunnelClock;
use alpha_cli::transport::https::HttpsHub;
use alpha_cli::transport::https_client::HttpsClient;
use alpha_cli::transport::select::{Driven, Supervisor, TransportMode};
use alpha_cli::transport::TunWriter;
use alpha_cli::udp_family;
use alpha_core::constants::{AEAD_TAG_LEN, DATA_PACKET_OVERHEAD};
use alpha_core::data::SEAL_HEADROOM;
use alpha_core::endpoint::{Action, DataTarget, Endpoint, PeerAddr, PeerId, PreparedSend};
use alpha_core::Tai64n;
use nix::sys::socket::{
    recvmsg, setsockopt, sockopt, ControlMessageOwned, MsgFlags, SockaddrStorage,
};
use rand_core::OsRng;
use tracing::{debug, error, info, warn};
use tun_rs::{GROTable, SyncDevice, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};
use zeroize::{Zeroize, Zeroizing};

use super::channels::Mode;
use crate::routing::RoutingTable;

mod parallel;
#[cfg(feature = "openwrt")]
pub(super) mod transit;
use parallel::{Distribution, Routes};

/// Batches that may wait in the receive FIFO before the UDP reader blocks.
const FIFO_DEPTH: usize = 256;
const _: () = assert!(FIFO_DEPTH >= 4 && super::HTTPS_INBOUND_DEPTH >= 4);

/// Most datagrams one UDP read batch collects.
const UDP_BATCH: usize = 128;

/// Receive buffer for one (possibly GRO-coalesced) UDP read.
const UDP_READ_BUF: usize = 65_536;

/// A UDP read at least this long (a run of coalesced datagrams) keeps its
/// buffer for the batch instead of copying each datagram out, so a kept
/// buffer is at least a quarter full.
const KEEP_READ_MIN: usize = UDP_READ_BUF / 4;

/// Most read buffers one UDP batch keeps, which bounds the memory a full
/// receive FIFO can hold.
const KEEP_READ_MAX: usize = 4;

/// Spare UDP read buffers kept between the TUN writer and the UDP reader.
const READ_BUF_POOL: usize = 64;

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
    // When both locks are needed, always take endpoint before transit.
    #[cfg(feature = "openwrt")]
    transit: Option<Mutex<transit::Transit>>,
    clock: TunnelClock,
    /// One TUN queue and UDP socket per pipeline; never empty.
    queues: Arc<[Queue]>,
    https: Option<HttpsSide>,
    routing: RoutingTable,
    mtu: u16,
    udp_gso: AtomicBool,
    /// Set by [`Shared::network_changed`] for the transport supervisor.
    moved: AtomicBool,
    timer: Timer,
    bufs: Arc<BufPool>,
    read_bufs: ReadBufs,
    stopped_tx: mpsc::Sender<&'static str>,
    stopped_rx: Mutex<Option<Receiver<&'static str>>>,
}

/// The I/O of one pipeline: a TUN queue and a UDP socket (T-14.6).
///
/// A server opens one per core: the kernel spreads flows over the TUN
/// queues by their hash, and datagrams over the sockets (`SO_REUSEPORT`,
/// same port) by their source address, so the packets of one flow, and of
/// one client, always meet the same pipeline and keep their order.
pub(crate) struct Queue {
    dev: SyncDevice,
    udp: UdpSocket,
    /// `udp` is IPv6 (the dual-stack server socket, or a client of an IPv6
    /// server): IPv4 destinations go in mapped form
    /// ([`udp_family::for_socket`]).
    udp_v6: bool,
}

impl Queue {
    pub(crate) fn new(dev: SyncDevice, udp: UdpSocket) -> Self {
        let udp_v6 = udp_family::is_ipv6_socket(&udp);
        Self { dev, udp, udp_v6 }
    }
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
    max_capacity: usize,
}

impl LocalBufs {
    fn new(shared: &Arc<BufPool>, mtu: u16) -> Self {
        // Allow Vec to double when a recycled buffer just misses a full packet.
        // Larger reads already stay in ReadBufs. For ordinary MTUs the shared
        // pool keeps at most 4096 buffers of 4 KiB each (16 MiB of payload).
        let packet = usize::from(mtu) + DATA_PACKET_OVERHEAD;
        Self {
            max_capacity: (2 * packet.min(KEEP_READ_MIN)).max(4096),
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

    /// Returns a buffer that holds no plaintext: ciphertext only, or its
    /// plaintext already wiped (`RxBatch::recycle`).
    fn give(&mut self, mut buf: Vec<u8>) {
        if buf.capacity() > self.max_capacity {
            return;
        }
        buf.clear();
        self.cache.push(buf);
        if self.cache.len() >= 2 * BUF_CHUNK {
            let chunk = self.cache.split_off(BUF_CHUNK);
            // A full pool drops the chunk: memory use stays bounded.
            let _ = self.shared.put.try_send(chunk);
        }
    }
}

/// UDP read buffers that hold a run of coalesced datagrams (UDP GRO) kept
/// whole: their datagrams are opened where they lie and written to TUN
/// from there, with no copy per datagram. They cycle between the UDP reader
/// and the TUN writer at full length, so a reused buffer needs no zeroing
/// before the next read.
struct ReadBufs {
    put: crossbeam_channel::Sender<Vec<u8>>,
    get: crossbeam_channel::Receiver<Vec<u8>>,
}

impl ReadBufs {
    fn new() -> Self {
        let (put, get) = crossbeam_channel::bounded(READ_BUF_POOL);
        Self { put, get }
    }

    /// A buffer of [`UDP_READ_BUF`] bytes, reused if one is available.
    fn take(&self) -> Vec<u8> {
        match self.get.try_recv() {
            Ok(buf) if buf.len() == UDP_READ_BUF => buf,
            _ => vec![0; UDP_READ_BUF],
        }
    }

    /// Returns a read buffer whose plaintext was already wiped. A full pool
    /// drops it, so memory use stays bounded.
    fn give(&self, buf: Vec<u8>) {
        let _ = self.put.try_send(buf);
    }
}

/// Wakes the timer thread early when the endpoint asks for a nearer tick.
struct Timer {
    /// Next tick, in the time of [`Shared::now`].
    deadline: Mutex<Option<Duration>>,
    changed: Condvar,
}

impl Timer {
    fn schedule(&self, at: Duration) {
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
        queues: Arc<[Queue]>,
        https: Option<HttpsSide>,
        routing: RoutingTable,
        mtu: u16,
        #[cfg(feature = "openwrt")] transit: Option<transit::Transit>,
    ) -> std::io::Result<Self> {
        if queues.is_empty() {
            return Err(std::io::Error::other("no TUN queue and UDP socket"));
        }
        // Old kernels may ignore UDP_SEGMENT and concatenate the packets.
        let udp_gso = queues.iter().all(|io| udp_batch::probe(&io.udp));
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let bufs = Arc::new(BufPool::new());
        Ok(Self {
            bufs,
            read_bufs: ReadBufs::new(),
            stopped_tx,
            stopped_rx: Mutex::new(Some(stopped_rx)),
            endpoint: Mutex::new(endpoint),
            #[cfg(feature = "openwrt")]
            transit: transit.map(Mutex::new),
            clock: TunnelClock::new(),
            queues,
            https,
            routing,
            mtu,
            udp_gso: AtomicBool::new(udp_gso),
            moved: AtomicBool::new(false),
            timer: Timer {
                deadline: Mutex::new(None),
                changed: Condvar::new(),
            },
        })
    }

    /// The I/O of pipeline `q`; out-of-range numbers get the first one,
    /// which also carries the timer's and the HTTPS side's traffic.
    fn io(&self, q: usize) -> &Queue {
        match self.queues.get(q) {
            Some(io) => io,
            // `new` refuses an empty list.
            None => &self.queues[0],
        }
    }

    fn endpoint(&self) -> MutexGuard<'_, Endpoint> {
        // A panic in another thread must not wedge the tunnel; every
        // Endpoint call leaves it consistent on its own.
        self.endpoint.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(feature = "openwrt")]
    fn transit(&self) -> Option<MutexGuard<'_, transit::Transit>> {
        self.transit
            .as_ref()
            .map(|t| t.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn prepare_run(
        &self,
        now: Duration,
        wall: Tai64n,
        peer: PeerId,
        packets: &[&[u8]],
    ) -> Result<PreparedSend, Vec<Action>> {
        let plan = |ep: &mut Endpoint, id| {
            let planned = ep.prepare_send(now, wall, id, packets, &mut OsRng);
            if planned.is_ok() {
                if let Some(at) = ep.data_timer_deadline(now, [id]) {
                    self.timer.schedule(at);
                }
            }
            planned
        };
        #[cfg(feature = "openwrt")]
        if peer == PeerId(1) {
            if let Some(mut second) = self.transit() {
                return plan(&mut second.endpoint, PeerId(0));
            }
        }
        plan(&mut self.endpoint(), peer)
    }

    fn now(&self) -> Duration {
        self.clock.now()
    }

    /// The computer is on another network: shakes hands again with every
    /// server in use and replaces the HTTPS connection, as
    /// `client::Control::network_changed` does in the portable loop.
    pub(super) fn network_changed(&self) {
        self.moved.store(true, Ordering::Relaxed);
        if let Some(HttpsSide::Client(client)) = &self.https {
            client.wake_blocking_supervisor();
        }
        let Some(unix_now) = unix_now() else { return };
        let now = self.now();
        let actions = {
            let mut endpoint = self.endpoint();
            (0..endpoint.peer_count())
                .flat_map(|id| handshake_after_move(&mut endpoint, PeerId(id), now, unix_now))
                .collect()
        };
        // Init messages only: nothing goes to the TUN device.
        self.dispatch(self.io(0), actions, &mut GROTable::default());
    }

    /// True while some server leaves handshakes unanswered.
    pub(super) fn is_stalled(&self) -> bool {
        let (endpoint, now) = (self.endpoint(), self.now());
        (0..endpoint.peer_count())
            .filter_map(|id| endpoint.handshake_status(now, PeerId(id)))
            .any(|status| status.pending_attempts >= STALLED_ATTEMPTS)
    }

    /// Publish one validated registry under the existing packet lock.
    pub(super) fn replace_clients(
        &self,
        slots: Vec<Option<alpha_core::endpoint::ResponderPeer>>,
    ) -> bool {
        self.endpoint().replace_responder_peers(slots)
    }

    /// Report pre-session losses once, without logging from the TUN reader.
    pub(super) fn log_pending_drops(&self) {
        let losses: Vec<_> = {
            let ep = self.endpoint();
            (0..ep.peer_count())
                .filter_map(|id| {
                    let drops = ep.pending_drops(PeerId(id))?;
                    (drops != Default::default()).then_some((id, drops))
                })
                .collect()
        };
        for (peer, drops) in losses {
            info!(peer, ?drops, "IP packets dropped before session");
        }
    }

    /// Identify the actual open TUN only while its sole peer has a session.
    #[cfg(any(feature = "openwrt", feature = "keenetic", feature = "routeros"))]
    pub(super) fn active_client_tun(&self) -> Option<u32> {
        if !self
            .endpoint()
            .handshake_status(self.now(), PeerId(0))?
            .has_session
        {
            return None;
        }
        self.queues.first()?.dev.if_index().ok()
    }

    /// A local management snapshot, in configuration order. Do not expose
    /// remote IPs, peer keys or endpoints to the router web application.
    #[cfg(feature = "keenetic")]
    pub(super) fn router_sessions(&self) -> Vec<super::keenetic::Session> {
        let ep = self.endpoint();
        let now = self.now();
        (0..ep.peer_count())
            .map(PeerId)
            .map(|id| {
                let hs = ep.handshake_status(now, id);
                let drops = ep.pending_drops(id).unwrap_or_default();
                super::keenetic::Session {
                    connected: hs.is_some_and(|s| s.has_session),
                    attempts: hs.map_or(0, |s| s.pending_attempts),
                    age: hs
                        .and_then(|s| s.session_started_at)
                        .map(|at| now.saturating_sub(at).as_secs()),
                    dropped: drops
                        .full
                        .saturating_add(drops.expired)
                        .saturating_add(drops.abandoned)
                        .saturating_add(drops.no_session),
                }
            })
            .collect()
    }

    /// Copy a small snapshot for LuCI. No I/O while holding the packet lock.
    #[cfg(feature = "openwrt")]
    pub(super) fn sessions(
        &self,
    ) -> Vec<(alpha_core::endpoint::HandshakeStatus, Option<PeerAddr>)> {
        let ep = self.endpoint();
        let second = self.transit();
        transit::sessions(&ep, second.as_deref(), self.now())
    }

    /// Executes endpoint actions that do not belong to a data batch
    /// (handshakes, keepalives, queued packets) and arms the timer.
    ///
    /// Datagrams from the timer and the receive path are sent from their own
    /// threads, so a keepalive may overtake a batch the TUN reader is still
    /// sealing. That is intended: keepalives fire only on an idle link, and
    /// the replay window (`SPEC.md` §5) accepts counters that arrive out of
    /// order.
    fn dispatch(&self, io: &Queue, actions: Vec<Action>, gro: &mut GROTable) {
        let mut tun_out = TunQueue::default();
        for action in actions {
            match action {
                Action::SendDatagram { addr, bytes } => self.send_one(io, addr, &bytes),
                Action::DeliverIpPacket { peer_id, bytes } => {
                    self.queue_tun(peer_id, &Zeroizing::new(bytes), &mut tun_out);
                }
                Action::ScheduleTick { at } => self.timer.schedule(at),
            }
        }
        self.write_tun(io, &mut tun_out, gro);
    }

    /// Queues a decrypted packet for TUN if the peer may use its source
    /// address (cryptokey routing).
    fn queue_tun(&self, peer_id: PeerId, packet: &[u8], out: &mut TunQueue) {
        out.push(&self.routing, peer_id, packet);
    }

    fn write_tun(&self, io: &Queue, out: &mut TunQueue, gro: &mut GROTable) {
        if out.packets.is_empty() {
            return;
        }
        if let Err(err) = io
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
    fn send_one(&self, io: &Queue, addr: PeerAddr, bytes: &[u8]) {
        match addr {
            PeerAddr::Udp(dst) => {
                let to = udp_family::for_socket(dst, io.udp_v6);
                if let Err(err) = io.udp.send_to(bytes, to) {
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
    /// address use UDP GSO, or `sendmmsg` when GSO is unavailable.
    /// On a dedicated HTTPS link
    /// the TUN reader reserves queue space for a burst at a time.
    fn send_batch(&self, io: &Queue, queued: &[(PeerAddr, Vec<u8>)], writer: &mut TunWriter) {
        let mut rest = queued;
        while let Some((addr, _)) = rest.first() {
            let dst = match *addr {
                PeerAddr::Udp(dst) => dst,
                PeerAddr::Https(remote) => {
                    let count = rest.iter().take_while(|(a, _)| a == addr).count();
                    let (batch, later) = rest.split_at(count);
                    let packets = batch.iter().map(|(_, bytes)| bytes.as_slice());
                    let sent = match &self.https {
                        Some(HttpsSide::Server(hub)) => hub.send_from_tun(remote, packets, writer),
                        Some(HttpsSide::Client(client)) => {
                            client.send_from_tun(remote, packets, writer)
                        }
                        None => 0,
                    };
                    if sent < count {
                        debug!(%addr, dropped = count - sent, "HTTPS send queue full or closed");
                    }
                    rest = later;
                    continue;
                }
            };
            let mut gso = self.udp_gso.load(Ordering::Relaxed);
            let run = udp_run_len(rest, dst, gso);
            let (mut unsent, later) = rest.split_at(run);
            rest = later;
            if run > 1 {
                let to = udp_family::for_socket(dst, io.udp_v6);
                if gso {
                    match send_gso(&io.udp, to, unsent) {
                        Ok(()) => continue,
                        Err(err) if udp_batch::unsupported(&err) => {
                            warn!(%err, "UDP GSO unsupported, disabling GSO");
                            self.udp_gso.store(false, Ordering::Relaxed);
                            gso = false;
                        }
                        Err(err) => warn!(%err, datagrams = run, "UDP GSO send failed"),
                    }
                }
                if !gso {
                    unsent = unsent_after_mmsg(&io.udp, to, unsent);
                }
            }
            for (addr, bytes) in unsent {
                self.send_one(io, *addr, bytes);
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
        // push() pops from the back. Keep the leading GRO slots in order,
        // even when a batch overflows the spare pool.
        let keep = TUN_SPARE_MAX.saturating_sub(self.spare.len());
        for (i, mut buf) in self.packets.drain(..).enumerate().rev() {
            buf.as_mut_slice().zeroize();
            if i < keep && buf.capacity() >= TUN_BUF_CAP {
                self.spare.push(buf);
            }
        }
    }

    fn len(&self) -> usize {
        self.packets.len()
    }
}

/// A UDP or HTTPS batch: the buffers its messages were received in, and the
/// messages, opened in place by the reader.
#[derive(Default)]
struct RxBatch {
    bufs: Vec<Vec<u8>>,
    items: Vec<RxItem>,
}

/// One received message (datagram) of an [`RxBatch`].
struct RxItem {
    src: PeerAddr,
    /// Index of the buffer in [`RxBatch::bufs`] that holds the message.
    buf: usize,
    /// The message's bytes in that buffer.
    range: Range<usize>,
    target: Option<DataTarget>,
    /// Counter and IP packet range (in the buffer) when the message passed
    /// AEAD with `target`; those bytes are plaintext until wiped.
    opened: Option<(u64, Range<usize>)>,
}

impl RxBatch {
    /// A UDP relay can hand HTTPS packets out of order. Restore sender order
    /// only within a run committed for one source and session. The replay
    /// window and roaming already saw arrival order.
    /// Sort references, never the payload buffers or the protocol state.
    fn order_committed(&self, outcomes: &mut [(usize, RxOutcome)]) {
        let delivered = |(i, result): &(usize, RxOutcome)| match result {
            RxOutcome::Deliver(_) => self.items.get(*i),
            _ => None,
        };
        for run in outcomes.chunk_by_mut(|a, b| {
            let (Some(a), Some(b)) = (delivered(a), delivered(b)) else {
                return false;
            };
            a.src == b.src
                && a.target
                    .as_ref()
                    .zip(b.target.as_ref())
                    .is_some_and(|(x, y)| Arc::ptr_eq(&x.cipher, &y.cipher))
        }) {
            if run.len() > 1 {
                run.sort_unstable_by_key(|entry| {
                    delivered(entry)?
                        .opened
                        .as_ref()
                        .map(|(counter, _)| *counter)
                });
            }
        }
    }

    /// Adds a message that fills a buffer of its own.
    fn push_owned(&mut self, src: PeerAddr, bytes: Vec<u8>) {
        self.items.push(RxItem {
            src,
            buf: self.bufs.len(),
            range: 0..bytes.len(),
            target: None,
            opened: None,
        });
        self.bufs.push(bytes);
    }

    /// Adds a read buffer holding a run of coalesced datagrams, `len` bytes
    /// cut into `segment`-sized messages (UDP GRO).
    fn push_coalesced(&mut self, src: PeerAddr, buf: Vec<u8>, len: usize, segment: Option<usize>) {
        let index = self.bufs.len();
        for range in segment_ranges(len.min(buf.len()), segment) {
            self.items.push(RxItem {
                src,
                buf: index,
                range,
                target: None,
                opened: None,
            });
        }
        self.bufs.push(buf);
    }

    /// The bytes of `item`, which belongs to this batch.
    fn message(&self, item: &RxItem) -> &[u8] {
        self.bufs
            .get(item.buf)
            .and_then(|buf| buf.get(item.range.clone()))
            .unwrap_or_default()
    }

    /// The IP packet of an opened `item`, empty if it was not opened.
    fn packet(&self, item: &RxItem) -> &[u8] {
        item.opened
            .as_ref()
            .and_then(|(_, ip)| self.bufs.get(item.buf)?.get(ip.clone()))
            .unwrap_or_default()
    }

    /// Only UDP readers take buffers from these pools. One reader owns a
    /// batch, so its first item identifies the transport of the whole batch.
    fn recycle(mut self, read_bufs: &ReadBufs, spare: &mut LocalBufs) {
        if self
            .items
            .first()
            .is_some_and(|item| matches!(item.src, PeerAddr::Https(_)))
        {
            // Drop wipes the opened records before releasing their storage.
            return;
        }
        self.wipe_plaintext();
        for buf in std::mem::take(&mut self.bufs) {
            if buf.len() == UDP_READ_BUF {
                read_bufs.give(buf);
            } else {
                spare.give(buf);
            }
        }
    }

    /// Wipes the IP packet of every opened message and forgets that it was
    /// opened, so wiping twice costs nothing.
    fn wipe_plaintext(&mut self) {
        for item in &mut self.items {
            if let Some((_, ip)) = item.opened.take() {
                if let Some(plain) = self.bufs.get_mut(item.buf).and_then(|b| b.get_mut(ip)) {
                    plain.zeroize();
                }
            }
        }
    }
}

/// Wipe opened records on drop, including HTTPS batches and unfinished
/// writes during shutdown (`CLAUDE.md` §6.4).
impl Drop for RxBatch {
    fn drop(&mut self) {
        self.wipe_plaintext();
    }
}

/// What [`tun_writer`] decided for one [`RxItem`] under the endpoint lock.
enum RxOutcome {
    /// Authenticated and committed: write the IP packet to TUN for this peer.
    Deliver(PeerId),
    /// No fast-path session: the endpoint's actions for the datagram.
    Slow(Vec<Action>),
    /// Failed AEAD, a replay or a session that is gone: drop silently
    /// (`SPEC.md` §6.6).
    Drop,
}

/// Starts the pipeline threads. They run until the process exits.
///
/// `supervisor` is the client's transport choice for one peer
/// (`SPEC.md` §12.8); it runs only with an HTTPS client in `shared`.
///
/// The returned channel yields the name of any pipeline thread that ended;
/// the caller must then shut the tunnel down, because packets no longer
/// flow.
pub(crate) fn spawn(
    shared: Arc<Shared>,
    https_inbound: Option<HttpsInbound>,
    supervisor: Option<(PeerId, Supervisor)>,
    mode: Mode,
    additional: Vec<(Arc<Shared>, HttpsInbound)>,
) -> std::io::Result<Receiver<&'static str>> {
    let stopped_rx = shared
        .stopped_rx
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or_else(|| std::io::Error::other("dataplane already started"))?;
    let stopped = shared.stopped_tx.clone();
    if mode != Mode::Standard {
        let mut clients = Vec::new();
        for (lane, inbound) in additional {
            let client = Supervisor::new(alpha_cli::transport::select::TransportMode::Https, None);
            spawn_threads(
                Arc::clone(&lane),
                Some(inbound),
                Some((PeerId(0), client)),
                stopped.clone(),
                mode,
            )?;
            clients.push(lane);
        }
        let s = Arc::clone(&shared);
        let routes = Distribution::new(mode, clients);
        spawn_watched("alpha-tun-rd", &stopped, move || tun_reader(&s, 0, routes))?;
    }
    spawn_threads(shared, https_inbound, supervisor, stopped, mode)?;
    Ok(stopped_rx)
}

fn spawn_threads(
    shared: Arc<Shared>,
    https_inbound: Option<HttpsInbound>,
    supervisor: Option<(PeerId, Supervisor)>,
    stopped: mpsc::Sender<&'static str>,
    mode: Mode,
) -> std::io::Result<()> {
    let single = mode == Mode::Standard;
    // All clients share one receive budget. A server has a single HTTPS reader.
    let depth = match &shared.https {
        Some(HttpsSide::Client(_)) => mode.receive_depth(FIFO_DEPTH),
        _ => FIFO_DEPTH,
    };
    let mut https_inbound = https_inbound;
    for q in 0..shared.queues.len() {
        let (rx_fifo, rx_order) = mpsc::sync_channel::<RxBatch>(depth);
        // The HTTPS side joins the first pipeline.
        if let Some(inbound) = https_inbound.take() {
            let s = Arc::clone(&shared);
            let fifo = rx_fifo.clone();
            spawn_watched("alpha-https-rd", &stopped, move || {
                https_reader(&s, &inbound, &fifo);
            })?;
        }
        // A group has one shared TUN reader and accepts no UDP traffic.
        if single {
            if let Err(err) = setsockopt(&shared.io(q).udp, sockopt::UdpGroSegment, &true) {
                info!(%err, "UDP GRO unavailable, reading datagrams one by one");
            }
            let s = Arc::clone(&shared);
            spawn_watched("alpha-tun-rd", &stopped, move || tun_reader(&s, q, ()))?;
            let s = Arc::clone(&shared);
            spawn_watched("alpha-udp-rd", &stopped, move || {
                udp_reader(&s, q, &rx_fifo)
            })?;
        }
        let s = Arc::clone(&shared);
        spawn_watched("alpha-tun-wr", &stopped, move || {
            if single {
                tun_writer::<true>(&s, q, &rx_order);
            } else {
                tun_writer::<false>(&s, q, &rx_order);
            }
        })?;
    }
    if let (Some((peer, sup)), Some(HttpsSide::Client(client))) = (supervisor, &shared.https) {
        let s = Arc::clone(&shared);
        let client = Arc::clone(client);
        spawn_watched("alpha-transport", &stopped, move || {
            transport_supervisor(&s, &client, peer, sup);
        })?;
    }
    let s = shared;
    spawn_watched("alpha-timer", &stopped, move || timer_loop(&s))?;
    Ok(())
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

/// Bytes in front of a packet in a TUN read buffer: room for the data
/// header and the inner length prefix, so the packet is sealed where it
/// was read (`SendCipher::seal_in_place`).
const TUN_READ_OFFSET: usize = SEAL_HEADROOM;

/// TUN -> UDP: reads a TUN batch straight into send buffers, plans it under
/// the lock, seals each packet in place and sends the batch, all on this
/// thread (no hand-off, see the module docs).
///
/// The thread reuses sealed slots. Any IP bytes that were not sealed
/// are wiped before the next read, including the original offload frame.
fn tun_reader(shared: &Shared, q: usize, mut routes: impl Routes) {
    let io = shared.io(q);
    let read_len = tun_read_len(shared.mtu);
    let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN + 65_535];
    let mut bufs = tun_read_bufs(shared.mtu, IDEAL_BATCH_SIZE);
    let mut sizes = vec![0usize; IDEAL_BATCH_SIZE];
    let mut gro = GROTable::default();
    // Destination peer and buffer index of each routable packet, in order.
    let mut writer = TunWriter::default();
    let mut routed: Vec<(PeerId, usize)> = Vec::with_capacity(IDEAL_BATCH_SIZE);
    // Sealed datagrams and the buffer index each came from.
    let mut out: Sealed = Vec::with_capacity(IDEAL_BATCH_SIZE);
    let mut origin: Vec<usize> = Vec::with_capacity(IDEAL_BATCH_SIZE);
    // Only buffers used in the previous read could have been truncated.
    let mut used = bufs.len();
    loop {
        for buf in bufs.iter_mut().take(used) {
            buf.resize(read_len, 0);
        }
        let count = match io
            .dev
            .recv_multiple(&mut raw, &mut bufs, &mut sizes, TUN_READ_OFFSET)
        {
            Ok(n) => n,
            Err(err) => {
                wipe_tun_frame(&mut raw, &[]);
                wipe_tun_slots(&mut bufs, 0..IDEAL_BATCH_SIZE);
                warn!(%err, "TUN receive error");
                thread::sleep(ERROR_BACKOFF);
                continue;
            }
        };
        let Some(frame) = sizes.get(..count) else {
            wipe_tun_frame(&mut raw, &[]);
            wipe_tun_slots(&mut bufs, 0..IDEAL_BATCH_SIZE);
            warn!("invalid TUN read count");
            continue;
        };
        used = count;
        wipe_tun_frame(&mut raw, frame);
        let Some(unix_now) = unix_now() else {
            wipe_tun_slots(&mut bufs, 0..frame.len());
            warn!("system clock unavailable");
            continue;
        };
        routes.begin(shared);
        route_tun_read(&shared.routing, &mut routes, &mut bufs, frame, &mut routed);

        // Consecutive packets for the same peer form one run.
        if shared.https.is_some() {
            writer.begin_read(shared.now(), &routed);
        }
        let mut rest = routed.as_slice();
        while let Some(&(peer_id, _)) = rest.first() {
            let run_len = rest.iter().take_while(|(p, _)| *p == peer_id).count();
            let (run, later) = rest.split_at(run_len);
            rest = later;
            let Some((shared, peer_id)) = routes.channel(shared, peer_id) else {
                wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                continue;
            };
            let planned = {
                let mut refs = [&[][..]; IDEAL_BATCH_SIZE];
                let Some(packets) = refs.get_mut(..run.len()) else {
                    wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                    continue;
                };
                let complete = packets.iter_mut().zip(run).all(|(slot, &(_, i))| {
                    let Some(packet) = sizes.get(i).and_then(|&len| read_packet(&bufs, i, len))
                    else {
                        return false;
                    };
                    *slot = packet;
                    true
                });
                if !complete {
                    wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                    continue;
                }
                shared.prepare_run(shared.now(), unix_now, peer_id, packets)
            };
            match planned {
                Ok(prepared) => {
                    seal_run(prepared, run, &mut bufs, &sizes, &mut out, &mut origin);
                    // Two clients can share the same remote socket address.
                    // Flush each run through exactly the client that sealed it.
                    if routes.flush_run() {
                        send_and_return(shared, io, &mut out, &mut origin, &mut bufs, &mut writer);
                    }
                }
                Err(actions) => {
                    wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                    // Keep the order of this batch: what is sealed goes first.
                    send_and_return(shared, io, &mut out, &mut origin, &mut bufs, &mut writer);
                    shared.dispatch(io, actions, &mut gro);
                }
            }
        }
        send_and_return(shared, io, &mut out, &mut origin, &mut bufs, &mut writer);
    }
}

/// With offload, tun-rs splits a frame from raw into one or more TUN
/// slots. The split packets include duplicate headers, so their total
/// length bounds the original frame. A failed or empty split gives no
/// such bound. Never use a stale size from a preceding read.
fn wipe_tun_frame(raw: &mut [u8], sizes: &[usize]) {
    let n = if sizes.is_empty() {
        raw.len()
    } else {
        sizes
            .iter()
            .fold(VIRTIO_NET_HDR_LEN, |n, &len| n.saturating_add(len))
            .min(raw.len())
    };
    raw[..n].zeroize();
}

/// A skipped packet was not sealed in place. Preserve its slot and length.
fn wipe_tun_slots(bufs: &mut [Vec<u8>], indices: impl IntoIterator<Item = usize>) {
    for i in indices {
        if let Some(buf) = bufs.get_mut(i) {
            buf.as_mut_slice().zeroize();
        }
    }
}

fn route_tun_read(
    routing: &RoutingTable,
    routes: &mut impl Routes,
    bufs: &mut [Vec<u8>],
    sizes: &[usize],
    routed: &mut Vec<(PeerId, usize)>,
) {
    routed.clear();
    for (i, &len) in sizes.iter().enumerate() {
        let peer = read_packet(bufs, i, len).and_then(|pkt| {
            let matched = routing.lookup_destination(pkt)?;
            routes.select(pkt, matched)
        });
        if let Some(peer_id) = peer {
            routed.push((peer_id, i));
        } else {
            wipe_tun_slots(bufs, [i]);
        }
    }
}

/// Length of a TUN read buffer: the headroom and the largest packet
/// `recv_multiple` may hand over.
fn tun_read_len(mtu: u16) -> usize {
    TUN_READ_OFFSET + usize::from(mtu) + 64
}

/// `count` empty TUN read buffers for [`tun_reader`].
///
/// Padding never takes the inner frame past the MTU (`SPEC.md` §6.4), so
/// sealing a packet in its buffer appends at most the tag: the capacity
/// covers it, and no reallocation leaves plaintext behind in freed memory.
fn tun_read_bufs(mtu: u16, count: usize) -> Vec<Vec<u8>> {
    let cap = tun_read_len(mtu) + AEAD_TAG_LEN;
    (0..count).map(|_| Vec::with_capacity(cap)).collect()
}

/// The IP packet `recv_multiple` put in buffer `i`: `len` bytes behind
/// [`TUN_READ_OFFSET`].
fn read_packet(bufs: &[Vec<u8>], i: usize, len: usize) -> Option<&[u8]> {
    let end = TUN_READ_OFFSET.checked_add(len)?;
    bufs.get(i)?.get(TUN_READ_OFFSET..end)
}

/// Seals the packets of one planned run in their read buffers and moves
/// the datagrams to `out`, noting in `origin` which buffer each came from.
/// A packet that fails to seal is wiped by `seal_in_place` and dropped.
fn seal_run(
    prepared: PreparedSend,
    run: &[(PeerId, usize)],
    bufs: &mut [Vec<u8>],
    sizes: &[usize],
    out: &mut Sealed,
    origin: &mut Vec<usize>,
) {
    let PreparedSend {
        addr,
        cipher,
        slots,
    } = prepared;
    // `prepare_send` returns one slot per packet; a run whose packets could
    // not all be read again (never expected) is dropped whole, so a
    // padding length never meets another packet.
    if slots.len() != run.len() {
        wipe_tun_slots(bufs, run.iter().map(|&(_, i)| i));
        return;
    }
    for ((counter, pad), &(_, i)) in slots.into_iter().zip(run) {
        let (Some(buf), Some(&len)) = (bufs.get_mut(i), sizes.get(i)) else {
            wipe_tun_slots(bufs, [i]);
            continue;
        };
        buf.truncate(TUN_READ_OFFSET.saturating_add(len));
        let mut datagram = std::mem::take(buf);
        if cipher.seal_in_place(counter, &mut datagram, pad).is_ok() {
            out.push((addr, datagram));
            origin.push(i);
        } else {
            *buf = datagram;
        }
    }
}

/// Sends the sealed datagrams in `out` and gives their buffers back to the
/// TUN reader's read buffers.
fn send_and_return(
    shared: &Shared,
    io: &Queue,
    out: &mut Sealed,
    origin: &mut Vec<usize>,
    bufs: &mut [Vec<u8>],
    writer: &mut TunWriter,
) {
    if out.is_empty() {
        return;
    }
    shared.send_batch(io, out, writer);
    return_bufs(out, origin, bufs);
}

/// Moves sent datagrams back to the read buffers they were sealed in.
fn return_bufs(out: &mut Sealed, origin: &mut Vec<usize>, bufs: &mut [Vec<u8>]) {
    for ((_, datagram), i) in out.drain(..).zip(origin.drain(..)) {
        if let Some(buf) = bufs.get_mut(i) {
            *buf = datagram;
        }
    }
}

/// UDP -> TUN, stage 1: read datagrams (GRO-coalesced when the kernel
/// allows), find their sessions under the lock, open them in place and
/// pass the batch to [`tun_writer`].
fn udp_reader(shared: &Shared, q: usize, fifo: &SyncSender<RxBatch>) {
    let mut buf = shared.read_bufs.take();
    let mut cmsg = nix::cmsg_space!(i32);
    let fd = shared.io(q).udp.as_raw_fd();
    let mut spare = LocalBufs::new(&shared.bufs, shared.mtu);
    loop {
        let mut batch = RxBatch::default();
        let mut kept = 0;
        let mut flags = MsgFlags::empty(); // first read blocks
        while batch.items.len() < UDP_BATCH && kept < KEEP_READ_MAX {
            match recv_coalesced(fd, &mut buf, &mut cmsg, flags) {
                Ok((src, len, segment)) if len >= KEEP_READ_MIN => {
                    // A long coalesced run stays in its buffer, and the
                    // next read takes another one.
                    let full = std::mem::replace(&mut buf, shared.read_bufs.take());
                    batch.push_coalesced(PeerAddr::Udp(src), full, len, segment);
                    kept += 1;
                }
                Ok((src, len, segment)) => {
                    // A short read is copied out, so the buffer is reused.
                    let data = buf.get(..len).unwrap_or_default();
                    for range in segment_ranges(data.len(), segment) {
                        let mut copy = spare.take();
                        copy.extend_from_slice(data.get(range).unwrap_or_default());
                        batch.push_owned(PeerAddr::Udp(src), copy);
                    }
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
        if batch.items.is_empty() {
            batch.recycle(&shared.read_bufs, &mut spare);
            continue;
        }
        open_batch(shared, &mut batch);
        if fifo.send(batch).is_err() {
            return;
        }
    }
}

/// HTTPS -> TUN, stage 1: the same as [`udp_reader`] for messages that the
/// HTTPS transport received (`SPEC.md` §12.4: each message is parsed like
/// a UDP datagram).
fn https_reader(shared: &Shared, inbound: &HttpsInbound, fifo: &SyncSender<RxBatch>) {
    while let Ok((src, bytes)) = inbound.recv() {
        let mut batch = RxBatch::default();
        batch.push_owned(PeerAddr::Https(src), bytes);
        while batch.items.len() < UDP_BATCH {
            match inbound.try_recv() {
                Ok((src, bytes)) => batch.push_owned(PeerAddr::Https(src), bytes),
                Err(_) => break,
            }
        }
        open_batch(shared, &mut batch);
        if fifo.send(batch).is_err() {
            return;
        }
    }
}

/// Finds the sessions of received messages under the lock, then opens each
/// data packet in place outside it (`RecvCipher::open_in_place`). Nothing
/// is committed here: [`tun_writer`] does that in order (`CLAUDE.md` §6.9).
///
/// A packet whose header names a session but fails AEAD is wiped by
/// `open_in_place` and later dropped silently (`SPEC.md` §6.6).
fn open_batch(shared: &Shared, batch: &mut RxBatch) {
    {
        let now = shared.now();
        let endpoint = shared.endpoint();
        #[cfg(feature = "openwrt")]
        let transit = shared.transit();
        find_selected_targets(now, batch, |_src| {
            #[cfg(feature = "openwrt")]
            if let Some(second) = &transit {
                return second.select(&endpoint, _src);
            }
            Some(&*endpoint)
        });
    }
    open_targets(batch);
}

#[cfg(test)]
fn find_targets(endpoint: &Endpoint, now: Duration, batch: &mut RxBatch) {
    find_selected_targets(now, batch, |_| Some(endpoint));
}

/// Finds the session of each message of `batch` (`Endpoint::data_target`).
fn find_selected_targets<'a>(
    now: Duration,
    batch: &mut RxBatch,
    select: impl Fn(PeerAddr) -> Option<&'a Endpoint>,
) {
    let RxBatch { bufs, items } = batch;
    for item in items {
        let message = bufs
            .get(item.buf)
            .and_then(|buf| buf.get(item.range.clone()))
            .unwrap_or_default();
        item.target = select(item.src).and_then(|ep| ep.data_target(now, item.src, message));
    }
}

/// Opens each message of `batch` that has a target where it lies in its
/// buffer, and notes the counter and the IP packet's range in the buffer.
fn open_targets(batch: &mut RxBatch) {
    let RxBatch { bufs, items } = batch;
    for item in items {
        let Some(target) = &item.target else { continue };
        let Some(bytes) = bufs
            .get_mut(item.buf)
            .and_then(|buf| buf.get_mut(item.range.clone()))
        else {
            continue;
        };
        let start = item.range.start;
        item.opened =
            target
                .cipher
                .open_in_place(&target.header, bytes)
                .ok()
                .map(|(counter, ip)| {
                    (
                        counter,
                        start.saturating_add(ip.start)..start.saturating_add(ip.end),
                    )
                });
    }
}

fn commit_item(
    endpoint: &mut Endpoint,
    now: Duration,
    unix_now: Tai64n,
    batch: &RxBatch,
    item: &RxItem,
) -> RxOutcome {
    match (&item.target, &item.opened) {
        (Some(target), Some((counter, ip))) => {
            // A replay inside the window fails the commit and is
            // dropped silently (`SPEC.md` §5, §6.6).
            let keepalive = ip.is_empty();
            if endpoint.commit_data(now, target, *counter, item.src, keepalive) {
                RxOutcome::Deliver(target.peer_id)
            } else {
                RxOutcome::Drop
            }
        }
        // Failed AEAD: `open_in_place` wiped it (`SPEC.md` §6.6).
        // A handshake whose masked bytes happen to unmask to a
        // session's index (2^-32 per session) is lost with it,
        // like any lost datagram, and is sent again.
        (Some(_), None) => RxOutcome::Drop,
        (None, _) => RxOutcome::Slow(endpoint.handle_datagram(
            now,
            unix_now,
            item.src,
            batch.message(item),
            &mut OsRng,
        )),
    }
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

/// UDP or HTTPS -> TUN, stage 2: in arrival order, commit authenticated packets
/// (replay window, roaming, session confirmation) and write them to TUN;
/// everything else goes through the regular `handle_datagram` path.
fn tun_writer<const UDP: bool>(shared: &Shared, q: usize, order: &Receiver<RxBatch>) {
    let io = shared.io(q);
    let mut gro = GROTable::default();
    let mut tun_out = TunQueue::default();
    let mut udp_out: Sealed = Vec::new();
    let mut spare = UDP.then(|| LocalBufs::new(&shared.bufs, shared.mtu));
    let mut next: Option<RxBatch> = None;
    let mut outcomes: Vec<(usize, RxOutcome)> = Vec::new();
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
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        // Under the endpoint lock only what needs it: the replay window,
        // roaming and session promotion of each authenticated packet, and
        // the slow path. Copying into TUN buffers and wiping buffers happen
        // after the lock is released, so the UDP reader is not held up.
        let now = shared.now();
        {
            let mut endpoint = shared.endpoint();
            #[cfg(feature = "openwrt")]
            let mut transit = shared.transit();
            for (i, item) in batch.items.iter().enumerate() {
                #[cfg(feature = "openwrt")]
                if let Some(second) = &mut transit {
                    let outcome = second.commit(&mut endpoint, now, unix_now, &batch, item);
                    outcomes.push((i, outcome));
                    continue;
                }
                let outcome = commit_item(&mut endpoint, now, unix_now, &batch, item);
                outcomes.push((i, outcome));
            }
            #[cfg(feature = "openwrt")]
            if let Some(second) = &transit {
                if let Some(at) = second.endpoint.data_timer_deadline(now, [PeerId(0)]) {
                    shared.timer.schedule(at);
                }
            }
            let committed = outcomes.iter().filter_map(|(_, outcome)| match outcome {
                RxOutcome::Deliver(peer) => Some(*peer),
                RxOutcome::Slow(_) | RxOutcome::Drop => None,
            });
            if let Some(at) = endpoint.data_timer_deadline(now, committed) {
                shared.timer.schedule(at);
            }
        }
        batch.order_committed(&mut outcomes);
        for (i, outcome) in outcomes.drain(..) {
            let Some(item) = batch.items.get(i) else {
                continue;
            };
            match outcome {
                RxOutcome::Deliver(peer_id) => {
                    note_valid_https(&mut valid_https, item.src);
                    shared.queue_tun(peer_id, batch.packet(item), &mut tun_out);
                }
                RxOutcome::Slow(actions) => {
                    // The core answers an invalid message with no actions at
                    // all (`SPEC.md` §6.6). An accepted one always yields
                    // some: a Resp for a valid Init, or a timer tick for a
                    // data packet that passed AEAD and the replay window
                    // (its session has an expiry).
                    if !actions.is_empty() {
                        note_valid_https(&mut valid_https, item.src);
                    }
                    for action in actions {
                        match action {
                            Action::SendDatagram { addr, bytes } => {
                                udp_out.push((addr, bytes));
                            }
                            Action::DeliverIpPacket { peer_id, bytes } => {
                                shared.queue_tun(peer_id, &Zeroizing::new(bytes), &mut tun_out);
                            }
                            Action::ScheduleTick { at } => {
                                shared.timer.schedule(at);
                            }
                        }
                    }
                }
                RxOutcome::Drop => {}
            }
        }
        // HTTPS-only links have no UDP reader to consume the recycled buffers.
        // Dropping the batch wipes plaintext without filling an unused pool.
        if let Some(spare) = &mut spare {
            batch.recycle(&shared.read_bufs, spare);
        } else {
            drop(batch);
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
        shared.write_tun(io, &mut tun_out, &mut gro);
        for (addr, bytes) in udp_out.drain(..) {
            shared.send_one(io, addr, &bytes);
        }
    }
}

/// Handshake retries, keepalives, rekeys and expiry (`SPEC.md` §4.5, §5).
fn timer_loop(shared: &Shared) {
    let mut gro = GROTable::default();
    #[cfg(feature = "openwrt")]
    if shared.transit.is_some() {
        shared.timer.schedule(Duration::ZERO);
    }
    loop {
        {
            let mut deadline = shared
                .timer
                .deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            loop {
                let now = shared.now();
                let wake = deadline.unwrap_or(now + Duration::from_secs(1));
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
            *deadline = Some(shared.now() + Duration::from_secs(1));
        }
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        let actions = {
            let mut endpoint = shared.endpoint();
            let now = shared.now();
            let actions = endpoint.tick(now, unix_now, &mut OsRng);
            #[cfg(feature = "openwrt")]
            let mut actions = actions;
            #[cfg(feature = "openwrt")]
            if let Some(mut second) = shared.transit() {
                second.tick(&mut endpoint, now, unix_now, &mut actions);
            }
            actions
        };
        shared.dispatch(shared.io(0), actions, &mut gro);
    }
}

/// Drive the supervisor every second (§12.8). Explicit HTTPS also runs at
/// startup, on a new connection or uplink, without shifting the periodic check.
fn transport_supervisor(shared: &Shared, client: &HttpsClient, peer: PeerId, mut sup: Supervisor) {
    let mut gro = GROTable::default();
    let mut was_on_https = None;
    let ready = match sup.mode() {
        TransportMode::Https => client.ready_receiver(),
        _ => None,
    };
    let mut next = Instant::now();
    loop {
        if let Some(ready) = &ready {
            let _ = ready.recv_timeout(next.saturating_duration_since(Instant::now()));
            let now = Instant::now();
            if now >= next {
                next = now + SUPERVISOR_PERIOD;
            }
        } else {
            thread::sleep(SUPERVISOR_PERIOD);
        }
        let Some(unix_now) = unix_now() else {
            warn!("system clock unavailable");
            continue;
        };
        if shared.moved.swap(false, Ordering::Relaxed) {
            sup.network_changed();
        }
        let https_remote = client.remote_addr();
        let driven = {
            let now = shared.now();
            let mut endpoint = shared.endpoint();
            sup.drive(&mut endpoint, peer, now, unix_now, https_remote, &mut OsRng)
        };
        let Some(Driven {
            https_toggles: toggles,
            reconnect_https,
            actions,
            peer_addr,
        }) = driven
        else {
            continue;
        };
        for on in toggles {
            client.set_enabled(on);
        }
        if reconnect_https {
            client.reconnect();
        }
        // A successful UDP probe moves the peer inside the endpoint.
        let on_https = peer_addr.map(|a| !a.is_udp());
        if on_https.is_some() && on_https != was_on_https {
            if let Some(addr) = peer_addr {
                info!(%addr, "tunnel transport");
            }
            was_on_https = on_https;
        }
        shared.dispatch(shared.io(0), actions, &mut gro);
    }
}

/// One `recvmsg`; returns the source, the byte count and the GRO segment
/// size if the kernel coalesced several datagrams into the buffer. An IPv4
/// sender on the dual-stack server socket comes back as its IPv4 address
/// ([`udp_family::canonical`]).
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
    Ok((udp_family::canonical(src), msg.bytes, segment))
}

/// The datagrams of a UDP read of `len` bytes: `segment`-sized pieces when
/// the kernel coalesced several (UDP GRO, the last one may be shorter), or
/// the whole read. An empty read yields nothing. Never panics on any
/// length (`CLAUDE.md` §6.7).
fn segment_ranges(len: usize, segment: Option<usize>) -> impl Iterator<Item = Range<usize>> {
    let step = match segment {
        Some(size) if size > 0 => size,
        _ => len.max(1),
    };
    (0..len)
        .step_by(step)
        .map(move |start| start..start.saturating_add(step).min(len))
}

/// Sends a run of datagrams to one address with a single `sendmsg` and
/// `UDP_SEGMENT` (UDP GSO). The kernel cuts the buffer back into the
/// original datagrams, so what goes on the wire is unchanged.
pub(crate) fn send_gso(
    udp: &UdpSocket,
    addr: SocketAddr,
    run: &[(PeerAddr, Vec<u8>)],
) -> std::io::Result<()> {
    let mut refs = [&[][..]; udp_batch::MAX_SEGMENTS];
    let packets = refs.get_mut(..run.len()).ok_or(ErrorKind::InvalidInput)?;
    for (packet, (_, bytes)) in packets.iter_mut().zip(run) {
        *packet = bytes;
    }
    udp_batch::send_segments(udp, addr, packets)
}

/// Try sendmmsg once. Send only the unaccepted suffix with send_one,
/// including any tail beyond the limit when GSO has just been disabled.
fn unsent_after_mmsg<'a>(
    udp: &UdpSocket,
    addr: SocketAddr,
    run: &'a [(PeerAddr, Vec<u8>)],
) -> &'a [(PeerAddr, Vec<u8>)] {
    let packets = run.iter().map(|(_, packet)| packet.as_slice());
    let sent = udp_batch::send_messages(udp, addr, packets).unwrap_or(0);
    run.get(sent..).unwrap_or_default()
}

/// Length of a sendable prefix. Never combine peers or transports.
fn udp_run_len(queue: &[(PeerAddr, Vec<u8>)], addr: SocketAddr, gso: bool) -> usize {
    if queue.is_empty() {
        return 0;
    }
    let same = queue
        .iter()
        .take_while(|(dst, _)| *dst == PeerAddr::Udp(addr));
    if gso {
        udp_batch::run_len(same.map(|(_, packet)| packet.len())).max(1)
    } else {
        same.take(udp_batch::MAX_MESSAGES).count().max(1)
    }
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
    fn tun_queue_reuses_the_same_prefix_across_batch_sizes() {
        let routing = routing();
        let pkt = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
        let mut queue = TunQueue::default();
        let mut slots = Vec::new();
        for count in [4, 1, 3, 4, TUN_SPARE_MAX + 1, 4] {
            let retained = queue.spare.len().max(count).min(TUN_SPARE_MAX);
            for _ in 0..count {
                assert!(queue.push(&routing, PeerId(0), &pkt));
            }
            if slots.is_empty() {
                slots.extend(queue.packets.iter().map(Vec::as_ptr));
            }
            for (frame, &slot) in queue.packets.iter_mut().zip(&slots) {
                assert_eq!(frame.as_ptr(), slot);
                assert_eq!(&frame[..VIRTIO_NET_HDR_LEN], &[0; VIRTIO_NET_HDR_LEN]);
                assert_eq!(&frame[VIRTIO_NET_HDR_LEN..], &pkt[..]);
                // A GRO merge can leave a longer plaintext tail in this slot.
                frame.resize(4096, 0xa5);
            }
            queue.recycle();
            assert!(queue.packets.is_empty());
            assert_eq!(queue.spare.len(), retained);
            assert!(queue.spare.iter().flatten().all(|&b| b == 0));
        }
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
        let mut bufs = LocalBufs::new(&pool, MTU);
        let mut buf = bufs.take();
        buf.extend_from_slice(&[0xAA; 1500]);
        let cap = buf.capacity();
        bufs.give(buf);
        let again = bufs.take();
        assert!(again.is_empty());
        assert_eq!(again.capacity(), cap);
        assert_eq!(bufs.take().capacity(), 0, "holds only what was given");
    }

    #[test]
    fn local_bufs_limit_capacity_before_sharing() {
        for (mtu, limit) in [
            (1500, 4096),
            (9000, 2 * (9000 + DATA_PACKET_OVERHEAD)),
            (alpha_cli::config::MAX_TUN_MTU, 2 * KEEP_READ_MIN),
        ] {
            let pool = Arc::new(BufPool::new());
            let mut bufs = LocalBufs::new(&pool, mtu);
            for _ in 0..2 * BUF_CHUNK {
                let mut buf = Vec::with_capacity(limit + 1);
                buf.push(0);
                bufs.give(buf);
            }
            assert!(pool.get.is_empty());
            assert!(bufs.cache.is_empty());
            bufs.give(Vec::with_capacity(limit));
            assert_eq!(bufs.take().capacity(), limit);
        }
    }

    #[test]
    fn local_bufs_reuse_grown_mtu_packets() {
        for mtu in [MTU, 1500, alpha_cli::config::MAX_HTTPS_TUN_MTU, 9000] {
            let pool = Arc::new(BufPool::new());
            let mut bufs = LocalBufs::new(&pool, mtu);
            let data = vec![0; usize::from(mtu) + DATA_PACKET_OVERHEAD];
            // A slightly smaller previous packet can make Vec double its capacity.
            let mut buf = Vec::with_capacity(data.len() - 1);
            buf.extend_from_slice(&data);
            let ptr = buf.as_ptr();
            bufs.give(buf);
            let mut again = bufs.take();
            assert!(again.capacity() >= data.len());
            again.extend_from_slice(&data);
            assert_eq!(again.as_ptr(), ptr);
        }
    }

    #[test]
    fn local_bufs_trade_chunks_between_threads() {
        let pool = Arc::new(BufPool::new());
        let mut producer = LocalBufs::new(&pool, MTU);
        for _ in 0..2 * BUF_CHUNK {
            producer.give(vec![0u8; 8]);
        }
        assert_eq!(pool.get.len(), 1, "one chunk moved to the shared pool");
        assert_eq!(producer.cache.len(), BUF_CHUNK);
        let mut consumer = LocalBufs::new(&pool, MTU);
        assert_eq!(consumer.take().capacity(), 8);
        assert_eq!(consumer.cache.len(), BUF_CHUNK - 1);
        assert_eq!(pool.get.len(), 0);
    }

    #[test]
    fn buf_pool_is_bounded() {
        let pool = Arc::new(BufPool::new());
        let mut bufs = LocalBufs::new(&pool, MTU);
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
    fn without_gso_batch_distinct_packet_sizes_to_one_udp_address() {
        let dst = A.parse().unwrap();
        let mut q = dgrams(&[(A, 19), (A, 0), (A, 1400), (B, 80), (A, 100)]);
        assert_eq!(udp_run_len(&q, dst, false), 3);
        q.insert(1, (PeerAddr::Https(dst), vec![1]));
        assert_eq!(udp_run_len(&q, dst, false), 1);
        assert_eq!(udp_run_len(&q[..1], dst, false), 1);
        assert_eq!(udp_run_len(&[], dst, false), 0);
        let many = dgrams(&[(A, 1400); udp_batch::MAX_MESSAGES + 1]);
        assert_eq!(udp_run_len(&many, dst, false), udp_batch::MAX_MESSAGES);
    }

    #[test]
    fn udp_runs_handle_empty_batches_and_short_tails() {
        let q = dgrams(&[(A, 1400), (A, 1400), (A, 700)]);
        let dst = A.parse().unwrap();
        assert_eq!(udp_run_len(&q, dst, false), 3);
        assert_eq!(udp_run_len(&q, dst, true), 3);
        assert_eq!(udp_run_len(&[], dst, true), 0);
    }

    // Exercise the actual syscall and the single-packet fallback without
    // a TUN device. A 65536-byte UDP payload reliably fails with EMSGSIZE.
    fn mmsg_loopback(tx: &UdpSocket, rx: &UdpSocket, sizes: &[usize], accepted: usize) {
        let dst = rx.local_addr().unwrap();
        let to = udp_family::for_socket(dst, udp_family::is_ipv6_socket(tx));
        let queue: Sealed = sizes
            .iter()
            .enumerate()
            .map(|(i, &len)| (PeerAddr::Udp(dst), vec![i as u8; len]))
            .collect();
        let unsent = unsent_after_mmsg(tx, to, &queue);
        assert_eq!(queue.len() - unsent.len(), accepted, "accepted prefix");
        assert_eq!(unsent, &queue[accepted..]);
        for (_, packet) in unsent {
            let result = tx.send_to(packet, to);
            if packet.len() > udp_batch::MAX_BYTES {
                assert_eq!(
                    result.unwrap_err().raw_os_error(),
                    Some(nix::libc::EMSGSIZE)
                );
            } else {
                assert_eq!(result.unwrap(), packet.len());
            }
        }

        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 1500];
        // UDP can reorder even on loopback. Match each complete datagram once.
        let mut expected: Vec<_> = queue
            .iter()
            .map(|(_, packet)| packet.as_slice())
            .filter(|packet| packet.len() <= udp_batch::MAX_BYTES)
            .collect();
        while !expected.is_empty() {
            let (n, src) = rx.recv_from(&mut buf).unwrap();
            assert_eq!(src, udp_family::canonical(tx.local_addr().unwrap()));
            let index = expected
                .iter()
                .position(|&packet| packet == &buf[..n])
                .expect("duplicate or unexpected datagram");
            expected.swap_remove(index);
        }
        rx.set_nonblocking(true).unwrap();
        assert_eq!(
            rx.recv_from(&mut buf).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        rx.set_nonblocking(false).unwrap();
    }

    #[test]
    fn mmsg_keeps_boundaries_and_never_replays_an_accepted_prefix() {
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        mmsg_loopback(&tx, &rx, &[], 0);
        mmsg_loopback(&tx, &rx, &[23, 0, 1400, 91], 4);
        mmsg_loopback(&tx, &rx, &[23, 65536, 91], 1);
        mmsg_loopback(&tx, &rx, &[65536, 91], 0);
        let max = udp_batch::MAX_MESSAGES;
        mmsg_loopback(&tx, &rx, &[73; udp_batch::MAX_MESSAGES + 1], max);
    }

    #[test]
    fn mmsg_submits_packets_in_queue_order() {
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        // EMSGSIZE at position i must stop sendmmsg after exactly i packets,
        // regardless of the order in which the receiver sees them.
        for i in 0..udp_batch::MAX_MESSAGES {
            let mut sizes = [73; udp_batch::MAX_MESSAGES + 1];
            sizes[i] = 65_536;
            mmsg_loopback(&tx, &rx, &sizes, i);
        }
    }

    #[test]
    fn mmsg_handles_ipv6_and_mapped_ipv4_destinations() {
        let tx = match UdpSocket::bind("[::1]:0") {
            Ok(socket) => socket,
            Err(err)
                if err.kind() == ErrorKind::AddrNotAvailable
                    || err.raw_os_error() == Some(nix::libc::EAFNOSUPPORT) =>
            {
                return
            }
            Err(err) => panic!("IPv6 loopback: {err}"),
        };
        let rx = UdpSocket::bind("[::1]:0").unwrap();
        mmsg_loopback(&tx, &rx, &[10, 900, 51], 3);

        let tx = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        tx.set_only_v6(false).unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        tx.bind(&mapped.into()).unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        mmsg_loopback(&tx.into(), &rx, &[111, 125, 8], 3);
    }

    #[test]
    fn negative_gso_rejects_too_many_datagrams_before_sending() {
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = tx.local_addr().unwrap();
        let q = dgrams(&[(A, 1); 65]);
        assert_eq!(
            send_gso(&tx, dst, &q).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn gso_run_takes_equal_datagrams_and_a_short_tail() {
        let q = dgrams(&[(A, 1400), (A, 1400), (A, 1400), (A, 700), (A, 1400)]);
        assert_eq!(udp_run_len(&q, A.parse().unwrap(), true), 4);
    }

    #[test]
    fn negative_gso_run_stops_at_other_peer_or_longer_datagram() {
        let q = dgrams(&[(A, 1400), (B, 1400), (A, 1400)]);
        assert_eq!(udp_run_len(&q, A.parse().unwrap(), true), 1);
        let q = dgrams(&[(A, 700), (A, 1400)]);
        assert_eq!(udp_run_len(&q, A.parse().unwrap(), true), 1);
        let q = dgrams(&[(A, 100), (A, 0)]);
        assert_eq!(udp_run_len(&q, A.parse().unwrap(), true), 1);
    }

    #[test]
    fn negative_gso_run_stops_at_https_message_for_same_socket_addr() {
        // An HTTPS message to the same IP and port is another peer address
        // (`SPEC.md` §12.5) and must not be glued into a UDP GSO run.
        let mut q = dgrams(&[(A, 1400), (A, 1400)]);
        q.insert(1, (PeerAddr::Https(A.parse().unwrap()), vec![0xAA; 1400]));
        assert_eq!(udp_run_len(&q, A.parse().unwrap(), true), 1);
    }

    #[test]
    fn gso_run_respects_kernel_limits() {
        let q = dgrams(&[(A, 100); 100]);
        assert_eq!(
            udp_run_len(&q, A.parse().unwrap(), true),
            udp_batch::MAX_SEGMENTS
        );
        let q = dgrams(&[(A, 1450); 64]);
        let run = udp_run_len(&q, A.parse().unwrap(), true);
        assert_eq!(run, udp_batch::MAX_BYTES / 1450);
        assert!(run * 1450 <= udp_batch::MAX_BYTES);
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
            assert!(udp_batch::unsupported(&Error::from_raw_os_error(code)));
        }
        for code in [
            nix::libc::ENOBUFS,
            nix::libc::EAGAIN,
            nix::libc::ECONNREFUSED,
        ] {
            assert!(!udp_batch::unsupported(&Error::from_raw_os_error(code)));
        }
        assert!(!udp_batch::unsupported(&Error::other("not an OS error")));
    }

    #[test]
    fn segment_ranges_handle_every_length() {
        let ranges: Vec<_> = segment_ranges(251, Some(100)).collect();
        assert_eq!(ranges, [0..100, 100..200, 200..251]);
        let ranges: Vec<_> = segment_ranges(200, Some(100)).collect();
        assert_eq!(ranges, [0..100, 100..200]);
        let ranges: Vec<_> = segment_ranges(251, None).collect();
        assert_eq!(ranges, vec![Range { start: 0, end: 251 }]);
        let ranges: Vec<_> = segment_ranges(usize::MAX, Some(usize::MAX - 1)).collect();
        assert_eq!(ranges, [0..usize::MAX - 1, usize::MAX - 1..usize::MAX]);
    }

    #[test]
    fn negative_segment_ranges_ignore_empty_and_zero_segment() {
        assert_eq!(segment_ranges(0, Some(100)).count(), 0);
        assert_eq!(segment_ranges(0, None).count(), 0);
        let ranges: Vec<_> = segment_ranges(3, Some(0)).collect();
        assert_eq!(ranges, vec![Range { start: 0, end: 3 }]);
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
        assert_eq!(udp_run_len(&sent, dst, true), sent.len());

        if !udp_batch::probe(&tx) {
            return;
        }
        match send_gso(&tx, dst, &sent) {
            Ok(()) => {}
            // Kernels without UDP_SEGMENT: nothing to check here.
            Err(err) if udp_batch::unsupported(&err) => return,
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
            got.extend(segment_ranges(len, segment).map(|r| buf[r].to_vec()));
        }
        let expected: Vec<Vec<u8>> = sent.into_iter().map(|(_, d)| d).collect();
        assert_eq!(got, expected);
    }

    const CLIENT: &str = "192.0.2.10:40000";
    const SERVER: &str = "203.0.113.1:51820";
    const MTU: u16 = 1380;

    fn udp(addr: &str) -> PeerAddr {
        PeerAddr::Udp(addr.parse().unwrap())
    }

    fn unix_at(now: Duration) -> Tai64n {
        Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).unwrap()
    }

    /// A client and a server endpoint after a completed handshake.
    pub(super) fn established_pair(now: Duration) -> (Endpoint, Endpoint) {
        use alpha_core::endpoint::{EndpointConfig, EndpointRole, PeerConfig};
        use alpha_core::handshake::StaticKeyPair;

        let client_static = StaticKeyPair::generate(&mut OsRng);
        let server_static = StaticKeyPair::generate(&mut OsRng);
        let peer = |public_key, endpoint| PeerConfig {
            public_key,
            psk: None,
            endpoint,
            keepalive_secs: None,
        };
        let server_pub = server_static.public_bytes();
        let client_pub = client_static.public_bytes();
        let mut client = Endpoint::new(
            EndpointConfig::new(EndpointRole::Initiator, client_static),
            vec![peer(server_pub, Some(udp(SERVER)))],
        );
        let mut server = Endpoint::new(
            EndpointConfig::new(EndpointRole::Responder, server_static),
            vec![peer(client_pub, None)],
        );
        let probe = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
        let Err(mut to_server) =
            client.prepare_send(now, unix_at(now), PeerId(0), &[&probe], &mut OsRng)
        else {
            panic!("a fresh client has no session");
        };
        for _ in 0..4 {
            let mut to_client = Vec::new();
            for action in to_server.drain(..) {
                if let Action::SendDatagram { bytes, .. } = action {
                    to_client.extend(server.handle_datagram(
                        now,
                        unix_at(now),
                        udp(CLIENT),
                        &bytes,
                        &mut OsRng,
                    ));
                }
            }
            for action in to_client {
                if let Action::SendDatagram { bytes, .. } = action {
                    to_server.extend(client.handle_datagram(
                        now,
                        unix_at(now),
                        udp(SERVER),
                        &bytes,
                        &mut OsRng,
                    ));
                }
            }
        }
        (client, server)
    }

    /// The plan of a send on an established session.
    fn planned(result: Result<PreparedSend, Vec<Action>>) -> PreparedSend {
        match result {
            Ok(prepared) => prepared,
            Err(_) => panic!("the session is established"),
        }
    }

    /// Fills TUN read buffers the way `recv_multiple` does: each packet
    /// behind [`TUN_READ_OFFSET`], the rest of the buffer stale.
    fn read_into(packets: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<usize>) {
        let mut bufs = tun_read_bufs(MTU, packets.len());
        let mut sizes = Vec::new();
        for (buf, pkt) in bufs.iter_mut().zip(packets) {
            buf.resize(tun_read_len(MTU), 0xEE);
            buf[TUN_READ_OFFSET..TUN_READ_OFFSET + pkt.len()].copy_from_slice(pkt);
            sizes.push(pkt.len());
        }
        (bufs, sizes)
    }

    fn packets_of_len(lens: &[usize]) -> Vec<Vec<u8>> {
        lens.iter()
            .enumerate()
            .map(|(n, &len)| {
                let mut pkt = ipv4_packet([10, 77, 0, 2].into(), [10, 77, 0, 1].into());
                pkt.resize(len, u8::try_from(n).unwrap() + 1);
                pkt
            })
            .collect()
    }

    #[test]
    fn tun_reader_seals_packets_in_their_read_buffers() {
        let now = Duration::from_secs(5);
        let (mut client, mut server) = established_pair(now);
        let packets = packets_of_len(&[20, 100, 1000, usize::from(MTU)]);
        let (mut bufs, sizes) = read_into(&packets);
        let run: Vec<(PeerId, usize)> = (0..packets.len()).map(|i| (PeerId(0), i)).collect();
        let prepared = {
            let read: Vec<&[u8]> = run
                .iter()
                .map(|&(_, i)| read_packet(&bufs, i, sizes[i]).unwrap())
                .collect();
            assert_eq!(read[3], &packets[3][..]);
            planned(client.prepare_send(now, unix_at(now), PeerId(0), &read, &mut OsRng))
        };
        let caps: Vec<usize> = bufs.iter().map(Vec::capacity).collect();
        let (mut out, mut origin) = (Vec::new(), Vec::new());

        seal_run(prepared, &run, &mut bufs, &sizes, &mut out, &mut origin);

        assert_eq!(origin, [0, 1, 2, 3]);
        for ((addr, datagram), (&i, pkt)) in out.iter().zip(origin.iter().zip(&packets)) {
            assert_eq!(*addr, udp(SERVER));
            // Sealed where it was read: no reallocation left plaintext in
            // freed memory, and no plaintext bytes are left in the datagram.
            assert_eq!(datagram.capacity(), caps[i]);
            assert!(!datagram.windows(pkt.len()).any(|w| w == &pkt[..]));
            // The server opens it in place and gets the packet back.
            let mut bytes = datagram.clone();
            let target = server.data_target(now, udp(CLIENT), &bytes).unwrap();
            let (counter, ip) = target
                .cipher
                .open_in_place(&target.header, &mut bytes)
                .unwrap();
            assert_eq!(bytes.get(ip.clone()), Some(&pkt[..]));
            assert!(server.commit_data(now, &target, counter, udp(CLIENT), ip.is_empty()));
        }

        // The buffers go back to the reader, in the slots they came from.
        return_bufs(&mut out, &mut origin, &mut bufs);
        assert!(out.is_empty() && origin.is_empty());
        for (buf, cap) in bufs.iter().zip(caps) {
            assert_eq!(buf.capacity(), cap);
            assert!(!buf.is_empty());
        }
    }

    #[test]
    fn negative_sealed_datagram_tampered_or_replayed_is_not_delivered() {
        let now = Duration::from_secs(5);
        let (mut client, mut server) = established_pair(now);
        let packets = packets_of_len(&[200]);
        let (mut bufs, sizes) = read_into(&packets);
        let run = [(PeerId(0), 0)];
        let prepared =
            planned(client.prepare_send(now, unix_at(now), PeerId(0), &[&packets[0]], &mut OsRng));
        let (mut out, mut origin) = (Vec::new(), Vec::new());
        seal_run(prepared, &run, &mut bufs, &sizes, &mut out, &mut origin);
        let datagram = &out[0].1;

        // A flipped tag bit fails AEAD, and the buffer is wiped
        // (`tun_writer` then drops it silently, `SPEC.md` §6.6).
        let mut bad = datagram.clone();
        *bad.last_mut().unwrap() ^= 1;
        let target = server.data_target(now, udp(CLIENT), &bad).unwrap();
        assert!(target
            .cipher
            .open_in_place(&target.header, &mut bad)
            .is_err());
        assert!(bad.iter().all(|&b| b == 0));

        // The genuine datagram commits once; its replay does not.
        for expect_commit in [true, false] {
            let mut bytes = datagram.clone();
            let target = server.data_target(now, udp(CLIENT), &bytes).unwrap();
            let (counter, _) = target
                .cipher
                .open_in_place(&target.header, &mut bytes)
                .unwrap();
            assert_eq!(
                server.commit_data(now, &target, counter, udp(CLIENT), false),
                expect_commit
            );
        }
    }

    #[test]
    fn negative_seal_run_seals_nothing_when_slots_do_not_match_packets() {
        let now = Duration::from_secs(5);
        let (mut client, _server) = established_pair(now);
        let packets = packets_of_len(&[60, 70, 80]);
        let (mut bufs, sizes) = read_into(&packets);
        let lengths: Vec<_> = bufs.iter().map(Vec::len).collect();
        // Two slots planned for a run of three packets.
        let prepared = planned(client.prepare_send(
            now,
            unix_at(now),
            PeerId(0),
            &[&packets[0], &packets[1]],
            &mut OsRng,
        ));
        let run = [(PeerId(0), 0), (PeerId(0), 1), (PeerId(0), 2)];
        let (mut out, mut origin) = (Vec::new(), Vec::new());

        seal_run(prepared, &run, &mut bufs, &sizes, &mut out, &mut origin);

        assert!(out.is_empty() && origin.is_empty());
        assert!(bufs.iter().map(Vec::len).eq(lengths));
        assert!(bufs.iter().flatten().all(|&byte| byte == 0));
    }

    #[test]
    fn tun_wipe_bounds_original_frame() {
        for (sizes, end) in [
            (&[128][..], VIRTIO_NET_HDR_LEN + 128),
            (&[90, 42][..], VIRTIO_NET_HDR_LEN + 132),
            (&[usize::MAX, 42][..], 512),
            (&[][..], 512),
        ] {
            let mut raw = [0xa5; 512];
            wipe_tun_frame(&mut raw, sizes);
            assert!(raw[..end].iter().all(|&v| v == 0));
            assert!(raw[end..].iter().all(|&v| v == 0xa5));
        }
    }

    #[test]
    fn tun_wipe_skips_only_unrouted_and_invalid_slots() {
        let mut packets = packets_of_len(&[80, 60, 90]);
        packets[1][16..20].copy_from_slice(&[10, 77, 0, 2]);
        let (mut bufs, mut sizes) = read_into(&packets);
        sizes[2] = usize::MAX;
        let mut routed = vec![(PeerId(8), 1)];
        route_tun_read(&routing(), &mut (), &mut bufs, &sizes, &mut routed);
        assert_eq!(routed, vec![(PeerId(0), 1)]);
        assert!(read_packet(&bufs, 1, sizes[1]).unwrap() == packets[1]);
        assert!(bufs[0].iter().chain(&bufs[2]).all(|&v| v == 0));
    }

    #[test]
    fn tun_wipe_covers_packets_without_a_ready_channel() {
        let mut packets = packets_of_len(&[80]);
        packets[0][16..20].copy_from_slice(&[10, 77, 0, 2]);
        let (mut bufs, sizes) = read_into(&packets);
        let mut routes = Distribution::new(Mode::Balanced, Vec::new());
        let mut routed = Vec::new();
        route_tun_read(&routing(), &mut routes, &mut bufs, &sizes, &mut routed);
        assert!(routed.is_empty());
        assert!(bufs[0].iter().all(|&v| v == 0));
    }

    #[test]
    fn negative_read_packet_rejects_lengths_past_the_buffer() {
        let (bufs, _) = read_into(&packets_of_len(&[20]));
        let room = usize::from(MTU) + 64;
        assert_eq!(read_packet(&bufs, 0, room).map(<[u8]>::len), Some(room));
        assert!(read_packet(&bufs, 0, room + 1).is_none());
        assert!(read_packet(&bufs, 0, usize::MAX).is_none());
        assert!(read_packet(&bufs, 1, 20).is_none());
    }

    /// Seals `packets` on the client as the TUN reader does and returns
    /// the datagrams.
    fn sealed(client: &mut Endpoint, now: Duration, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (mut bufs, sizes) = read_into(packets);
        let run: Vec<(PeerId, usize)> = (0..packets.len()).map(|i| (PeerId(0), i)).collect();
        let refs: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
        let prepared =
            planned(client.prepare_send(now, unix_at(now), PeerId(0), &refs, &mut OsRng));
        let (mut out, mut origin) = (Vec::new(), Vec::new());
        seal_run(prepared, &run, &mut bufs, &sizes, &mut out, &mut origin);
        out.into_iter().map(|(_, datagram)| datagram).collect()
    }

    /// A UDP read buffer holding `datagrams` back to back, as UDP GRO
    /// delivers them, and the read length.
    fn coalesced(datagrams: &[Vec<u8>]) -> (Vec<u8>, usize) {
        let mut buf = vec![0u8; UDP_READ_BUF];
        let mut len = 0;
        for d in datagrams {
            buf[len..len + d.len()].copy_from_slice(d);
            len += d.len();
        }
        (buf, len)
    }

    #[test]
    fn delivery_restores_order_after_commit_without_crossing_replays_or_sources() {
        let now = Duration::from_secs(5);
        let (mut client, mut server) = established_pair(now);
        let packets = packets_of_len(&[500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 510, 511]);
        let wires = sealed(&mut client, now, &packets);
        let mut batch = RxBatch::default();
        let from = udp(CLIENT);
        let moved = udp("192.0.2.17:51821");
        let https = PeerAddr::Https(CLIENT.parse().unwrap());
        let other = PeerAddr::Https("192.0.2.10:40001".parse().unwrap());
        for (src, i) in [
            (from, 5),
            (from, 0),
            (from, 1),
            (from, 5),
            (from, 4),
            (from, 3),
            (moved, 2),
            (https, 11),
            (https, 10),
            (https, 11),
            (https, 9),
            (https, 8),
            (other, 7),
            (other, 6),
        ] {
            batch.push_owned(src, wires[i].clone());
        }
        find_targets(&server, now, &mut batch);
        open_targets(&mut batch);
        let mut outcomes = Vec::new();
        for (i, item) in batch.items.iter().enumerate() {
            let target = item.target.as_ref().unwrap();
            let (counter, _) = item.opened.as_ref().unwrap();
            let outcome = if server.commit_data(now, target, *counter, item.src, false) {
                RxOutcome::Deliver(target.peer_id)
            } else {
                RxOutcome::Drop
            };
            outcomes.push((i, outcome));
        }

        batch.order_committed(&mut outcomes);
        assert!(matches!(outcomes[3], (3, RxOutcome::Drop)));
        assert!(matches!(outcomes[9], (9, RxOutcome::Drop)));
        let delivered: Vec<_> = outcomes
            .iter()
            .filter(|(_, outcome)| matches!(outcome, RxOutcome::Deliver(_)))
            .map(|(i, _)| batch.packet(&batch.items[*i]).len())
            .collect();
        assert_eq!(
            delivered,
            [500, 501, 505, 503, 504, 502, 510, 511, 508, 509, 506, 507]
        );
    }

    #[test]
    fn https_delivery_never_merges_session_counters_at_the_same_address() {
        let now = Duration::from_secs(5);
        let src = PeerAddr::Https(CLIENT.parse().unwrap());
        let mut batch = RxBatch::default();
        let mut outcomes = Vec::new();
        // Both sessions have peer 0 and start their counters at the same value.
        for _ in 0..2 {
            let (mut client, mut server) = established_pair(now);
            let wires = sealed(&mut client, now, &packets_of_len(&[500, 501]));
            for mut wire in wires.into_iter().rev() {
                let target = server.data_target(now, src, &wire).unwrap();
                let (counter, ip) = target
                    .cipher
                    .open_in_place(&target.header, &mut wire)
                    .unwrap();
                assert!(server.commit_data(now, &target, counter, src, false));
                outcomes.push((batch.items.len(), RxOutcome::Deliver(target.peer_id)));
                batch.push_owned(src, wire);
                let item = batch.items.last_mut().unwrap();
                item.target = Some(target);
                item.opened = Some((counter, ip));
            }
        }
        batch.order_committed(&mut outcomes);
        let order: Vec<_> = outcomes.iter().map(|(i, _)| *i).collect();
        assert_eq!(order, [1, 0, 3, 2]);
    }

    #[test]
    fn recycle_https_leaves_udp_caches_empty() {
        let pool = Arc::new(BufPool::new());
        let mut spare = LocalBufs::new(&pool, MTU);
        let reads = ReadBufs::new();
        let mut batch = RxBatch::default();
        for _ in 0..2 * BUF_CHUNK {
            batch.push_owned(PeerAddr::Https(CLIENT.parse().unwrap()), vec![0x5a; 512]);
        }
        batch.recycle(&reads, &mut spare);
        assert!(pool.get.is_empty());
        assert!(spare.cache.is_empty());
        assert!(reads.get.is_empty());
    }

    #[test]
    fn recycle_https_preserves_an_existing_udp_buffer() {
        let pool = Arc::new(BufPool::new());
        let mut spare = LocalBufs::new(&pool, MTU);
        let reads = ReadBufs::new();
        let mut udp_batch = RxBatch::default();
        let packet = vec![0x5a; 120];
        let ptr = packet.as_ptr();
        udp_batch.push_owned(udp(CLIENT), packet);
        udp_batch.recycle(&reads, &mut spare);

        let mut https_batch = RxBatch::default();
        https_batch.push_owned(PeerAddr::Https(CLIENT.parse().unwrap()), vec![0xa5; 120]);
        https_batch.recycle(&reads, &mut spare);
        let recycled = spare.take();
        assert_eq!(recycled.as_ptr(), ptr);
        assert!(spare.cache.is_empty());
    }

    #[test]
    fn rx_batch_opens_coalesced_datagrams_where_they_lie() {
        let now = Duration::from_secs(5);
        let (mut client, mut server) = established_pair(now);
        // Equal packets pad to equal datagrams (`SPEC.md` §6.4 buckets), the
        // last one is shorter: the shape of one UDP GRO read.
        let packets = packets_of_len(&[500, 500, 500, 200]);
        let datagrams = sealed(&mut client, now, &packets);
        let segment = datagrams[0].len();
        assert!(datagrams[..3].iter().all(|d| d.len() == segment));
        let (read, len) = coalesced(&datagrams);
        let mut batch = RxBatch::default();
        batch.push_coalesced(udp(CLIENT), read, len, Some(segment));
        // A message that is no data packet goes the slow path.
        batch.push_owned(udp(CLIENT), vec![0x5A; 120]);

        find_targets(&server, now, &mut batch);
        open_targets(&mut batch);

        assert_eq!(batch.items.len(), 5);
        for (item, pkt) in batch.items.iter().zip(&packets) {
            assert_eq!(item.buf, 0);
            assert_eq!(batch.packet(item), &pkt[..]);
            let (counter, ip) = item.opened.clone().unwrap();
            let target = item.target.as_ref().unwrap();
            assert!(server.commit_data(now, target, counter, item.src, ip.is_empty()));
        }
        let slow = &batch.items[4];
        assert!(slow.target.is_none() && slow.opened.is_none());
        assert_eq!(batch.message(slow), &[0x5A; 120][..]);
        assert!(batch.packet(slow).is_empty());

        // Plaintext is wiped, the read buffer goes back at full length and
        // the owned one to the packet buffer pool.
        let read_bufs = ReadBufs::new();
        let pool = Arc::new(BufPool::new());
        let mut spare = LocalBufs::new(&pool, MTU);
        batch.recycle(&read_bufs, &mut spare);
        let back = read_bufs.get.try_recv().unwrap();
        assert_eq!(back.len(), UDP_READ_BUF);
        for pkt in &packets {
            assert!(!back.windows(pkt.len()).any(|w| w == &pkt[..]));
        }
        assert!(read_bufs.get.try_recv().is_err());
        let owned = spare.take();
        assert!(owned.is_empty() && owned.capacity() >= 120);
    }

    #[test]
    fn negative_rx_batch_tampered_datagram_is_wiped_in_its_range_only() {
        let now = Duration::from_secs(5);
        let (mut client, server) = established_pair(now);
        let packets = packets_of_len(&[300, 300]);
        let mut datagrams = sealed(&mut client, now, &packets);
        *datagrams[1].last_mut().unwrap() ^= 1;
        let segment = datagrams[0].len();
        let (read, len) = coalesced(&datagrams);
        let mut batch = RxBatch::default();
        batch.push_coalesced(udp(CLIENT), read, len, Some(segment));

        find_targets(&server, now, &mut batch);
        open_targets(&mut batch);

        let (good, bad) = (&batch.items[0], &batch.items[1]);
        assert_eq!(batch.packet(good), &packets[0][..]);
        // Failed AEAD: the session was found, the bytes wiped, nothing opened
        // (`tun_writer` drops it silently, `SPEC.md` §6.6).
        assert!(bad.target.is_some() && bad.opened.is_none());
        assert!(batch.message(bad).iter().all(|&b| b == 0));
        assert!(batch.packet(bad).is_empty());
    }

    #[test]
    fn negative_rx_batch_clamps_lengths_and_bad_indexes() {
        let mut batch = RxBatch::default();
        // A read length past the buffer (never returned by the kernel).
        batch.push_coalesced(udp(CLIENT), vec![7u8; 100], 250, Some(60));
        let ranges: Vec<_> = batch.items.iter().map(|i| i.range.clone()).collect();
        assert_eq!(ranges, [0..60, 60..100]);
        let stray = RxItem {
            src: udp(CLIENT),
            buf: 9,
            range: 0..10,
            target: None,
            opened: Some((1, 0..10)),
        };
        assert!(batch.message(&stray).is_empty());
        assert!(batch.packet(&stray).is_empty());
    }

    #[test]
    fn read_bufs_reuse_only_full_length_buffers() {
        let read_bufs = ReadBufs::new();
        assert_eq!(read_bufs.take().len(), UDP_READ_BUF);
        read_bufs.give(vec![1u8; 10]);
        assert_eq!(read_bufs.take(), vec![0u8; UDP_READ_BUF]);
        let mut full = vec![0u8; UDP_READ_BUF];
        full[0] = 3;
        read_bufs.give(full);
        assert_eq!(read_bufs.take()[0], 3, "a returned read buffer is reused");
        for _ in 0..READ_BUF_POOL + 5 {
            read_bufs.give(vec![0u8; UDP_READ_BUF]);
        }
        assert_eq!(read_bufs.get.len(), READ_BUF_POOL, "the pool stays bounded");
    }

    #[test]
    fn rx_batch_wipe_plaintext_clears_opened_packets_only() {
        // `Drop for RxBatch` calls `wipe_plaintext`, so a batch that is
        // dropped without `recycle` leaves no plaintext behind either.
        let now = Duration::from_secs(5);
        let (mut client, server) = established_pair(now);
        let packets = packets_of_len(&[400]);
        let datagrams = sealed(&mut client, now, &packets);
        let mut batch = RxBatch::default();
        batch.push_owned(udp(CLIENT), datagrams[0].clone());
        batch.push_owned(udp(CLIENT), vec![0x5A; 64]);
        find_targets(&server, now, &mut batch);
        open_targets(&mut batch);
        assert_eq!(batch.packet(&batch.items[0]), &packets[0][..]);

        batch.wipe_plaintext();

        assert!(batch.items[0].opened.is_none());
        let left = &batch.bufs[0];
        assert!(!left.windows(packets[0].len()).any(|w| w == &packets[0][..]));
        // Bytes that were never plaintext stay as they were.
        assert_eq!(batch.bufs[1], vec![0x5A; 64]);
        batch.wipe_plaintext();
    }
}
