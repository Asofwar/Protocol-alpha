//! The portable tunnel loop on OS threads (`ROADMAP.md` T-14.7): what the
//! Linux data plane does (`platform/dataplane.rs`), with one packet per
//! system call so that it runs on every platform.
//!
//! The single tokio task of [`super::run`] handles every packet itself:
//! encryption and decryption share one core, and each packet costs a round
//! through `select!`. On Windows it is worse: `tun-rs` waits for a Wintun
//! packet on a helper thread with a fresh event for every wait, and
//! `select!` cancels that wait on every UDP datagram. Here each direction
//! has its own thread with blocking I/O:
//!
//! - `alpha-tun-rd` reads IP packets (draining what is already queued),
//!   plans them under the endpoint lock, seals each one in place outside
//!   the lock and sends it;
//! - `alpha-udp-rd` and `alpha-https-rd` find the session of each message
//!   under the lock, open it in place outside the lock, commit it under the
//!   lock (`CLAUDE.md` §6.9) and write the IP packet to TUN;
//! - the tokio task keeps the rest: timers, the transport supervisor
//!   (`SPEC.md` §12.8), the status events and stopping.
//!
//! [`Control`]'s counters and events mean the same as in [`super::run`].

use crate::AtomicU64;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use alpha_core::constants::AEAD_TAG_LEN;
use alpha_core::data::SEAL_HEADROOM;
use alpha_core::endpoint::{Action, Endpoint, PeerAddr, PeerId, PreparedSend};
use rand_core::OsRng;
use tokio::sync::{mpsc, Notify};
use tokio::time::{interval, sleep_until, timeout, Instant, MissedTickBehavior};
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use super::{
    current_tai64n, handshake_after_move, ClientError, ClientHttps, Control, HttpsInbound,
    StatusTracker, TunnelEvent, TunnelSetup, MAX_UDP_BUF, SUPERVISOR_PERIOD, TUN_BUF_SLACK,
};
use crate::clock::TunnelClock;
use crate::routing::RoutingTable;
use crate::transport::https_client::HttpsClient;
use crate::transport::TunWriter;
use crate::udp_family;

pub mod batch;

/// A TUN device that the packet threads read and write with blocking calls.
///
/// One thread calls [`BlockingTun::recv`] and [`BlockingTun::try_recv`],
/// others call [`BlockingTun::send`] at the same time.
pub trait BlockingTun: Send + Sync + 'static {
    /// Reads one IP packet into `buf`, waiting until one arrives. After
    /// [`BlockingTun::close`] it must return (an error is fine) instead of
    /// waiting.
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Reads one IP packet if one is already waiting, otherwise fails with
    /// [`ErrorKind::WouldBlock`]. Lets the reader take what queued up while
    /// it was sealing; the default never has one.
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let _ = buf;
        Err(ErrorKind::WouldBlock.into())
    }

    /// Writes one IP packet.
    fn send(&self, packet: &[u8]) -> io::Result<usize>;

    /// Makes a waiting [`BlockingTun::recv`] return; called once when the
    /// tunnel stops.
    fn close(&self);
}

#[cfg(target_os = "windows")]
impl BlockingTun for tun_rs::SyncDevice {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        tun_rs::SyncDevice::recv(self, buf)
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        tun_rs::SyncDevice::try_recv(self, buf)
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        tun_rs::SyncDevice::send(self, packet)
    }

    fn close(&self) {
        // Wakes the Wintun wait in `recv`, which then fails.
        if let Err(err) = self.shutdown() {
            warn!(%err, "cannot shut down the TUN device");
        }
    }
}

/// A `tun-rs` device for [`run_threaded`] on Linux and macOS: non-blocking,
/// with an event that wakes a waiting [`BlockingTun::recv`] when the tunnel
/// stops (`tun-rs` has no shutdown for Unix devices).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct InterruptibleTun {
    dev: tun_rs::SyncDevice,
    stop: tun_rs::InterruptEvent,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl InterruptibleTun {
    /// Makes `dev` non-blocking, so that [`BlockingTun::try_recv`] can
    /// drain it, and creates its stop event.
    pub fn new(dev: tun_rs::SyncDevice) -> io::Result<Self> {
        dev.set_nonblocking(true)?;
        Ok(Self {
            dev,
            stop: tun_rs::InterruptEvent::new()?,
        })
    }

    /// The device, for its name and settings.
    #[must_use]
    pub fn device(&self) -> &tun_rs::SyncDevice {
        &self.dev
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl BlockingTun for InterruptibleTun {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // Waits in `poll` on the device and the stop event; after `close`
        // it fails with `Interrupted` at once.
        self.dev.recv_intr(buf, &self.stop)
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // Non-blocking: `WouldBlock` when nothing is queued.
        self.dev.recv(buf)
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        // The kernel queue is almost never full: try first, and only then
        // pay for a `poll` that waits for room (or for the stop).
        match self.dev.send(packet) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                self.dev.send_intr(packet, &self.stop)
            }
            other => other,
        }
    }

    fn close(&self) {
        if let Err(err) = self.stop.trigger() {
            warn!(%err, "cannot wake the TUN reader");
        }
    }
}

/// Most IP packets the TUN reader takes per wake-up.
const TUN_BATCH: usize = 64;

/// UDP reads (each up to 64 KiB) that may wait for the TUN writer.
const RX_QUEUE: usize = 32;

/// How often a blocked UDP or HTTPS read wakes up to check for a stop.
const STOP_POLL: Duration = Duration::from_millis(200);

/// How long stopping waits for the packet threads to end.
const JOIN_WAIT: Duration = Duration::from_secs(2);

/// UDP socket buffers: room for bursts at several Gbit/s. The OS may grant
/// less (Linux caps it at `net.core.rmem_max` without privileges).
const UDP_SOCKET_BUF: usize = 4 << 20;

/// Pause after a failed read so a lasting error does not spin a core and
/// flood the log.
const ERROR_BACKOFF: Duration = Duration::from_millis(10);

/// Runs the tunnel like [`super::run`], with the packets on OS threads (see
/// the module docs). Returns after [`Control::stop`] or a fatal error, once
/// the packet threads have ended; ends with a [`TunnelEvent::Stopped`].
pub async fn run_threaded<T: BlockingTun>(
    setup: TunnelSetup,
    tun: Arc<T>,
    control: &Arc<Control>,
) -> Result<(), ClientError> {
    let result = run_inner(setup, tun, control).await;
    control.emit(TunnelEvent::Stopped {
        error: result.as_ref().err().map(ToString::to_string),
    });
    result
}

async fn run_inner<T: BlockingTun>(
    setup: TunnelSetup,
    tun: Arc<T>,
    control: &Arc<Control>,
) -> Result<(), ClientError> {
    if setup.server.is_some() {
        setup.note_servers(control);
    }
    let TunnelSetup {
        endpoint,
        routing,
        https,
        server,
        mtu,
        bind,
        role,
        clock,
        ..
    } = setup;
    let udp = udp_family::bind_tunnel_udp(bind, role)?;
    #[cfg(test)]
    if let Some(bound) = setup.bound_port {
        let _ = bound.send(udp.local_addr()?.port());
    }
    let udp_v6 = udp_family::is_ipv6_socket(&udp);
    tune_udp(&udp)?;
    let batch_sends = batch::probe(&udp);
    let gro = batch::enable_gro(&udp);
    info!(bind = %udp.local_addr()?, batch_sends, gro, "UDP socket bound");
    let (mut https, https_inbound) = match https {
        Some(peer) => {
            let mode = peer.mode;
            let (https, inbound) = ClientHttps::start_blocking(peer, control);
            info!(?mode, "HTTPS transport client ready");
            (Some(https), Some(inbound))
        }
        None => (None, None),
    };
    let shared = Arc::new(Shared {
        endpoint: Mutex::new(endpoint),
        routing,
        udp,
        udp_v6,
        https: https.as_ref().map(|h| Arc::clone(&h.client)),
        tun,
        control: Arc::clone(control),
        clock,
        mtu,
        timer: Timer::new(),
        stopping: AtomicBool::new(false),
        batch_sends: AtomicBool::new(batch_sends),
        gro,
    });
    let (failed_tx, mut failed) = mpsc::unbounded_channel();
    let threads = match spawn_threads(&shared, https_inbound, &failed_tx) {
        Ok(threads) => threads,
        Err(err) => {
            stop_threads(&shared, Vec::new()).await;
            return Err(err.into());
        }
    };
    drop(failed_tx);

    let mut second = interval(SUPERVISOR_PERIOD);
    second.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ready = https.as_ref().and_then(ClientHttps::explicit_client);
    let mut tracker = StatusTracker::new(server);
    if server.is_some() {
        control.emit(TunnelEvent::Connecting);
    }
    shared.timer.start(shared.now());

    let result = loop {
        let tick_at = Instant::now() + shared.timer.deadline().saturating_sub(shared.now());
        tokio::select! {
            () = control.stopped() => {
                info!("stopping the tunnel");
                break Ok(());
            }
            Some(err) = failed.recv() => break Err(err),
            () = shared.timer.changed.notified() => {}
            () = control.network.notified() => {
                if let Some(https) = https.as_mut() {
                    https.sup.network_changed();
                    second.reset_immediately();
                }
                tracker.network_changed(control);
                if let (Some(peer), Some(unix_now)) = (server, current_tai64n()) {
                    let now = shared.now();
                    let actions = handshake_after_move(&mut shared.endpoint(), peer, now, unix_now);
                    shared.dispatch(actions);
                }
            }
            () = super::supervisor_tick(&mut second, ready.as_deref()) => {
                let now = shared.now();
                let mut actions = Vec::new();
                let mut seen = None;
                {
                    let mut endpoint = shared.endpoint();
                    if let Some(https) = https.as_mut() {
                        if let Some(unix_now) = current_tai64n() {
                            actions = https.step(&mut endpoint, now, unix_now);
                        }
                        tracker.https = https.link;
                        tracker.falls_back = https.toggles.contains(&true);
                    }
                    if let Some(peer) = server {
                        seen = Some((endpoint.handshake_status(now, peer), endpoint.peer_addr(peer)));
                    }
                }
                // The journal may write to the disk: not under the lock that
                // the packets need.
                if let Some((status, addr)) = seen {
                    tracker.observe(status, addr, now, std::time::SystemTime::now(), control);
                }
                if let Some(https) = https.as_mut() {
                    https.switch(control);
                }
                shared.dispatch(actions);
            }
            () = sleep_until(tick_at) => {
                let now = shared.now();
                let wall = current_tai64n();
                let actions = shared.timer.tick(&mut shared.endpoint(), now, wall);
                shared.dispatch(actions);
            }
        }
    };
    stop_threads(&shared, threads).await;
    // `https` closes the HTTPS connection on drop.
    drop(https);
    result
}

/// What the packet threads and the tokio task share.
struct Shared<T> {
    endpoint: Mutex<Endpoint>,
    routing: RoutingTable,
    udp: UdpSocket,
    /// `udp` is IPv6 (a dual-stack server socket, or a client of an IPv6
    /// server): IPv4 destinations go in mapped form
    /// ([`udp_family::for_socket`]).
    udp_v6: bool,
    https: Option<Arc<HttpsClient>>,
    tun: Arc<T>,
    control: Arc<Control>,
    clock: TunnelClock,
    mtu: u16,
    timer: Timer,
    stopping: AtomicBool,
    /// Batched UDP sends are on: the platform has them and has not refused
    /// one (`batch.rs`).
    batch_sends: AtomicBool,
    /// The kernel joins received datagrams (UDP GRO): reads come in
    /// batches, and a TUN writer thread of its own pays off.
    gro: bool,
}

impl<T: BlockingTun> Shared<T> {
    fn endpoint(&self) -> MutexGuard<'_, Endpoint> {
        // A panic in another thread must not wedge the tunnel; every
        // Endpoint call leaves it consistent on its own.
        self.endpoint.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.clock.now()
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Dispatches only control actions from timers and transport changes.
    fn dispatch(&self, actions: Vec<Action>) {
        self.dispatch_with_tx(actions.into_iter().map(|action| (action, 0)));
    }

    /// Executes endpoint actions, including data flushed from the queue.
    ///
    /// Datagrams from the timer and the receive path go out from their own
    /// threads, so a keepalive may overtake a packet the TUN reader is still
    /// sealing; the replay window (`SPEC.md` §5) accepts that.
    fn dispatch_with_tx(&self, actions: impl IntoIterator<Item = (Action, usize)>) {
        for (action, ip_bytes) in actions {
            match action {
                Action::SendDatagram { addr, bytes } => {
                    if self.send_message(addr, &bytes) {
                        self.control.sent_ip(ip_bytes);
                    }
                }
                Action::DeliverIpPacket { peer_id, bytes } => {
                    self.deliver(peer_id, &Zeroizing::new(bytes));
                }
                Action::ScheduleTick { at } => self.timer.schedule(at),
            }
        }
    }

    /// Sends one protocol message on the transport of `addr`. A message
    /// that cannot be sent is dropped like a lost datagram.
    fn send_message(&self, addr: PeerAddr, bytes: &[u8]) -> bool {
        match addr {
            PeerAddr::Udp(dst) => {
                let to = udp_family::for_socket(dst, self.udp_v6);
                match batch::send_to(&self.udp, bytes, to) {
                    Ok(n) => n == bytes.len(),
                    Err(err) => {
                        debug!(%addr, %err, "failed to send UDP datagram");
                        self.control.send_failed(&err);
                        false
                    }
                }
            }
            PeerAddr::Https(dst) => {
                // One connection: `dst` is its server address, which the
                // supervisor keeps the peer on (`SPEC.md` §12.5).
                let sent = self
                    .https
                    .as_ref()
                    .is_some_and(|c| c.remote_addr() == Some(dst) && c.send(bytes));
                if !sent {
                    debug!(%addr, "HTTPS connection gone or queue full, dropping message");
                }
                sent
            }
        }
    }

    /// Sends sealed datagrams for `dst` in as few system calls as the
    /// platform allows (`batch.rs`); falls back to one call per datagram
    /// for good once the platform refuses. Returns the original IP bytes
    /// of all datagrams the socket accepted.
    fn send_batched(&self, dst: SocketAddr, datagrams: &[&[u8]], mut sizes: &[usize]) -> usize {
        let mut accepted = 0;
        let mut rest = datagrams;
        while !rest.is_empty() {
            let can_batch = rest.len() > 1 && self.batch_sends.load(Ordering::Relaxed);
            let count = if can_batch {
                batch::run_len(rest.iter().map(|d| d.len()))
            } else {
                rest.len()
            };
            let (run, later) = rest.split_at(count.min(rest.len()));
            let (ip_sizes, remaining) = sizes.split_at(run.len());
            rest = later;
            sizes = remaining;
            if can_batch && run.len() > 1 {
                let to = udp_family::for_socket(dst, self.udp_v6);
                match batch::send_segments(&self.udp, to, run) {
                    Ok(()) => {
                        accepted += ip_sizes.iter().sum::<usize>();
                        continue;
                    }
                    Err(err) if batch::unsupported(&err) => {
                        info!(%err, "batched UDP sends unavailable, sending one by one");
                        self.batch_sends.store(false, Ordering::Relaxed);
                    }
                    // A passing error (a full socket buffer) loses the
                    // whole batch, like datagrams lost on the way; TCP
                    // inside the tunnel sends them again.
                    Err(err) => {
                        debug!(%dst, %err, "failed to send UDP datagrams");
                        self.control.send_failed(&err);
                        continue;
                    }
                }
            }
            for (message, &len) in run.iter().zip(ip_sizes) {
                if self.send_message(PeerAddr::Udp(dst), message) {
                    accepted += len;
                }
            }
        }
        accepted
    }

    /// Writes a decrypted IP packet to TUN if the peer may use its source
    /// address (cryptokey routing).
    fn deliver(&self, peer_id: PeerId, packet: &[u8]) {
        if !self.routing.is_allowed_source(peer_id, packet) {
            return;
        }
        match self.tun.send(packet) {
            Ok(_) => {
                self.control
                    .rx_bytes
                    .fetch_add(packet.len() as u64, Ordering::Relaxed);
            }
            Err(err) => debug!(?peer_id, %err, "failed to write IP packet to TUN"),
        }
    }

    /// Handles one received message (`SPEC.md` §6.5, §12.4): a data packet
    /// is opened in place outside the endpoint lock and committed under it
    /// only after AEAD succeeded (`CLAUDE.md` §6.9); anything else goes
    /// through `Endpoint::handle_datagram`. The plaintext is wiped from
    /// `message` once it is written to TUN.
    fn receive(&self, src: PeerAddr, message: &mut [u8]) {
        if let Some((peer_id, ip)) = self.open(src, message) {
            if let Some(packet) = message.get_mut(ip) {
                self.deliver(peer_id, packet);
                packet.zeroize();
            }
        }
    }

    /// The first half of [`Shared::receive`]: opens and commits a data
    /// message, or handles anything else. Returns the peer and where the IP
    /// packet lies in `message` when there is one to deliver; the caller
    /// writes it to TUN and then wipes it. Every other plaintext is wiped
    /// here.
    fn open(&self, src: PeerAddr, message: &mut [u8]) -> Option<(PeerId, Range<usize>)> {
        let now = self.now();
        let target = self.endpoint().data_target(now, src, message);
        let Some(target) = target else {
            let unix_now = current_tai64n()?;
            let actions = self
                .endpoint()
                .handle_datagram_with_tx(now, unix_now, src, message, &mut OsRng);
            self.dispatch_with_tx(actions);
            return None;
        };
        // Failed AEAD: `open_in_place` wiped the message; drop it silently
        // (`SPEC.md` §6.6). A handshake whose masked bytes happen to unmask
        // to a session's index (2^-32 per session) is lost with it, like any
        // lost datagram, and is sent again.
        let Ok((counter, ip)) = target.cipher.open_in_place(&target.header, message) else {
            return None;
        };
        let keepalive = ip.is_empty();
        let committed = {
            let mut endpoint = self.endpoint();
            // A replay inside the window fails the commit and is dropped
            // silently (`SPEC.md` §5, §6.6).
            let committed = endpoint.commit_data(now, &target, counter, src, keepalive);
            if committed {
                self.timer.schedule_data(&endpoint, now, target.peer_id);
            }
            committed
        };
        if committed && !keepalive {
            return Some((target.peer_id, ip));
        }
        if let Some(packet) = message.get_mut(ip) {
            packet.zeroize();
        }
        None
    }
}

/// Opened IP packets of one UDP read on their way to the TUN writer: the
/// read buffer and where each packet lies in it. Every packet is wiped
/// once written, and on drop if it never was.
#[derive(Default)]
struct RxBatch {
    buf: Vec<u8>,
    packets: Vec<(PeerId, Range<usize>)>,
}

impl RxBatch {
    /// Pass both allocations back together. Never queue plaintext, even if
    /// the reader has stopped or the free list is already full.
    fn recycle(mut self, free: &std::sync::mpsc::SyncSender<Self>) {
        self.wipe();
        let _ = free.try_send(self);
    }

    fn wipe(&mut self) {
        for (_, range) in self.packets.drain(..) {
            if let Some(packet) = self.buf.get_mut(range) {
                packet.zeroize();
            }
        }
    }
}

impl Drop for RxBatch {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Wakes the tokio task when a packet thread asks for an earlier timer
/// tick than the one it waits for.
struct Timer {
    /// Next tick, in nanoseconds of [`Shared::now`].
    deadline: AtomicU64,
    changed: Notify,
    /// Accessed only with the endpoint locked, together with the tick reset.
    missed_tick: AtomicBool,
}

impl Timer {
    fn new() -> Self {
        Self {
            deadline: AtomicU64::new(u64::MAX),
            changed: Notify::new(),
            missed_tick: AtomicBool::new(false),
        }
    }

    fn nanos(at: Duration) -> u64 {
        u64::try_from(at.as_nanos()).unwrap_or(u64::MAX)
    }

    /// The packet threads are running already. Keep their earlier deadline
    /// without waking the task before it starts waiting.
    fn start(&self, now: Duration) {
        self.deadline
            .fetch_min(Self::nanos(now + Duration::from_secs(1)), Ordering::SeqCst);
    }

    /// The same lock protects packet commits and the reset. A packet cannot
    /// observe a new periodic deadline before learning that the sweep failed.
    fn tick(
        &self,
        endpoint: &mut MutexGuard<'_, Endpoint>,
        now: Duration,
        wall: Option<alpha_core::Tai64n>,
    ) -> Vec<Action> {
        self.reset(now + Duration::from_secs(1));
        self.missed_tick.store(wall.is_none(), Ordering::Relaxed);
        match wall {
            Some(wall) => endpoint.tick(now, wall, &mut OsRng),
            None => Vec::new(),
        }
    }

    /// A successful send or commit changes one peer. Keep other deadlines
    /// via fetch_min, or recover them all if the clock prevented a full tick.
    fn schedule_data(&self, endpoint: &MutexGuard<'_, Endpoint>, now: Duration, peer: PeerId) {
        // Scanning one or two peers is already cheap and also covers any
        // deadlines the timer task has not yet dispatched.
        let at = if endpoint.peer_count() <= 2 || self.missed_tick.load(Ordering::Relaxed) {
            endpoint.timer_deadline(now)
        } else {
            endpoint.data_timer_deadline(now, [peer])
        };
        if let Some(at) = at {
            self.schedule(at);
        }
    }

    /// Moves the next tick to `at` if that is earlier.
    fn schedule(&self, at: Duration) {
        let at = Self::nanos(at);
        if at < self.deadline.fetch_min(at, Ordering::SeqCst) {
            self.changed.notify_one();
        }
    }

    /// Sets the next tick to `at`, earlier or later.
    fn reset(&self, at: Duration) {
        self.deadline.store(Self::nanos(at), Ordering::SeqCst);
    }

    fn deadline(&self) -> Duration {
        Duration::from_nanos(self.deadline.load(Ordering::SeqCst))
    }
}

/// Large socket buffers and a bounded wait so the UDP reader notices a stop.
fn tune_udp(udp: &UdpSocket) -> io::Result<()> {
    let sock = socket2::SockRef::from(udp);
    for (what, result) in [
        ("receive", sock.set_recv_buffer_size(UDP_SOCKET_BUF)),
        ("send", sock.set_send_buffer_size(UDP_SOCKET_BUF)),
    ] {
        if let Err(err) = result {
            info!(%err, "cannot enlarge the UDP {what} buffer");
        }
    }
    // Winsock can lose a datagram arriving at the SO_RCVTIMEO deadline.
    // Wait for readiness in `batch`, never time out a receive in progress.
    #[cfg(target_os = "windows")]
    {
        udp.set_nonblocking(true)
    }
    #[cfg(not(target_os = "windows"))]
    udp.set_read_timeout(Some(STOP_POLL))
}

/// Reports a packet thread that ended while the tunnel was running, also by
/// a panic, so the tokio task stops the tunnel: packets no longer flow.
struct Watch<T: BlockingTun> {
    name: &'static str,
    shared: Arc<Shared<T>>,
    failed: mpsc::UnboundedSender<ClientError>,
}

impl<T: BlockingTun> Drop for Watch<T> {
    fn drop(&mut self) {
        if self.shared.is_stopping() {
            return;
        }
        // A panic is a bug: say so, but never pass on its message, which
        // is not checked for secrets like error messages are.
        let why = if thread::panicking() {
            format!("internal error: packet thread {} panicked", self.name)
        } else {
            format!("packet thread {} ended", self.name)
        };
        let _ = self.failed.send(why.into());
    }
}

fn spawn_threads<T: BlockingTun>(
    shared: &Arc<Shared<T>>,
    https_inbound: Option<HttpsInbound>,
    failed: &mpsc::UnboundedSender<ClientError>,
) -> io::Result<Vec<JoinHandle<()>>> {
    let tun_failed = failed.clone();
    let mut threads = vec![spawn_watched("alpha-tun-rd", shared, failed, move |s| {
        if let Err(err) = tun_reader(s) {
            let _ = tun_failed.send(err);
        }
    })?];
    if shared.gro {
        // Reads come in batches: the reader opens them and a writer thread
        // writes them to TUN, one hand-off per batch. Bounded, so a slow
        // TUN holds the reader back instead of growing a queue.
        let (to_writer, batches) = std::sync::mpsc::sync_channel::<RxBatch>(RX_QUEUE);
        let (recycle, free) = std::sync::mpsc::sync_channel::<RxBatch>(RX_QUEUE + 2);
        threads.push(spawn_watched("alpha-tun-wr", shared, failed, move |s| {
            tun_writer(s, &batches, &recycle);
        })?);
        threads.push(spawn_watched("alpha-udp-rd", shared, failed, move |s| {
            udp_reader_batched(s, &to_writer, &free);
        })?);
    } else {
        threads.push(spawn_watched("alpha-udp-rd", shared, failed, udp_reader)?);
    }
    if let Some(inbound) = https_inbound {
        threads.push(spawn_watched("alpha-https-rd", shared, failed, move |s| {
            https_reader(s, &inbound)
        })?);
    }
    Ok(threads)
}

/// Starts a packet thread watched by a [`Watch`].
fn spawn_watched<T: BlockingTun>(
    name: &'static str,
    shared: &Arc<Shared<T>>,
    failed: &mpsc::UnboundedSender<ClientError>,
    body: impl FnOnce(&Shared<T>) + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    let watch = Watch {
        name,
        shared: Arc::clone(shared),
        failed: failed.clone(),
    };
    thread::Builder::new().name(name.into()).spawn(move || {
        body(&watch.shared);
        drop(watch);
    })
}

/// Stops the packet threads and waits for them, at most [`JOIN_WAIT`].
async fn stop_threads<T: BlockingTun>(shared: &Shared<T>, threads: Vec<JoinHandle<()>>) {
    shared.stopping.store(true, Ordering::SeqCst);
    shared.tun.close();
    // Joined on a thread of its own, not on the runtime's blocking pool: a
    // runtime waits for its blocking tasks when it is dropped, so a TUN read
    // that the stop did not wake would keep the process from exiting.
    let (done, joined) = tokio::sync::oneshot::channel();
    let joiner = thread::Builder::new()
        .name("alpha-join".into())
        .spawn(move || {
            for handle in threads {
                let _ = handle.join();
            }
            let _ = done.send(());
        });
    if let Err(err) = joiner {
        warn!(%err, "cannot wait for the packet threads");
        return;
    }
    if timeout(JOIN_WAIT, joined).await.is_err() {
        warn!("packet threads did not stop in time");
    }
}

/// Room in a TUN read buffer: the headroom for sealing in place, the
/// largest packet a device may hand over, and the tag.
fn tun_buf_capacity(mtu: u16) -> usize {
    SEAL_HEADROOM + usize::from(mtu) + TUN_BUF_SLACK + AEAD_TAG_LEN
}

/// TUN -> network: reads IP packets straight into send buffers behind the
/// headroom, plans them under the endpoint lock, seals each in place and
/// sends it, all on this thread.
///
/// Sealing replaces the packet in place or wipes it on failure. Clear
/// only the slots that did not reach the sealer before the next read.
fn tun_reader<T: BlockingTun>(s: &Shared<T>) -> Result<(), ClientError> {
    let read_len = tun_buf_capacity(s.mtu) - AEAD_TAG_LEN;
    let mut bufs: Vec<Vec<u8>> = (0..TUN_BATCH)
        .map(|_| Vec::with_capacity(tun_buf_capacity(s.mtu)))
        .collect();
    let mut sizes = [0usize; TUN_BATCH];
    // Destination peer and buffer index of each routable packet, in order.
    let mut writer = TunWriter::default();
    let mut routed: Vec<(PeerId, usize)> = Vec::with_capacity(TUN_BATCH);
    loop {
        let count = read_tun_batch(s, &mut bufs, &mut sizes, read_len)?;
        if count == 0 {
            return Ok(());
        }
        let Some(unix_now) = current_tai64n() else {
            wipe_tun_slots(&mut bufs, 0..count);
            continue;
        };
        routed.clear();
        for (i, &len) in sizes.iter().enumerate().take(count) {
            if let Some(peer_id) =
                packet_at(&bufs, i, len).and_then(|packet| s.routing.lookup_destination(packet))
            {
                routed.push((peer_id, i));
            } else {
                wipe_tun_slots(&mut bufs, [i]);
            }
        }
        // Consecutive packets for the same peer are planned together.
        if s.https.is_some() {
            writer.begin_read(s.now(), &routed);
        }
        let mut rest = routed.as_slice();
        while let Some(&(peer_id, _)) = rest.first() {
            let run_len = rest.iter().take_while(|(p, _)| *p == peer_id).count();
            let (run, later) = rest.split_at(run_len);
            rest = later;
            let planned = {
                let mut refs = [&[][..]; TUN_BATCH];
                let packets = packet_refs(
                    &mut refs,
                    run.iter()
                        .filter_map(|&(_, i)| packet_at(&bufs, i, *sizes.get(i)?)),
                );
                if packets.len() != run.len() {
                    wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                    continue;
                }
                let now = s.now();
                let mut endpoint = s.endpoint();
                let planned =
                    endpoint.prepare_send_with_tx(now, unix_now, peer_id, packets, &mut OsRng);
                if planned.is_ok() {
                    s.timer.schedule_data(&endpoint, now, peer_id);
                }
                planned
            };
            match planned {
                Ok(prepared) => seal_and_send(s, prepared, run, &mut bufs, &sizes, &mut writer),
                Err(actions) => {
                    // The slow path has already copied any queued packets.
                    wipe_tun_slots(&mut bufs, run.iter().map(|&(_, i)| i));
                    s.dispatch_with_tx(actions);
                }
            }
        }
    }
}

/// A skipped slot can still contain a plaintext suffix after a shorter read.
fn wipe_tun_slots(bufs: &mut [Vec<u8>], indices: impl IntoIterator<Item = usize>) {
    for i in indices {
        if let Some(buf) = bufs.get_mut(i) {
            // Keep the slot sized for the next read.
            buf.as_mut_slice().zeroize();
        }
    }
}

/// Reads up to [`TUN_BATCH`] packets: waits for the first, then takes what
/// is already queued. Returns 0 once the tunnel is stopping.
fn read_tun_batch<T: BlockingTun>(
    s: &Shared<T>,
    bufs: &mut [Vec<u8>],
    sizes: &mut [usize; TUN_BATCH],
    read_len: usize,
) -> Result<usize, ClientError> {
    let mut count = 0;
    for (buf, size) in bufs.iter_mut().zip(sizes.iter_mut()) {
        buf.resize(read_len, 0);
        let Some(space) = buf.get_mut(SEAL_HEADROOM..) else {
            break;
        };
        loop {
            let read = if count == 0 {
                s.tun.recv(space)
            } else {
                s.tun.try_recv(space)
            };
            match read {
                Ok(len) => {
                    *size = len;
                    count += 1;
                    break;
                }
                Err(_) if s.is_stopping() => {
                    wipe_tun_slots(bufs, 0..=count);
                    return Ok(0);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock && count > 0 => return Ok(count),
                Err(err)
                    if matches!(err.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                // A device that failed once (closed, revoked, removed) keeps
                // failing: end the tunnel instead of spinning on it.
                Err(err) => {
                    wipe_tun_slots(bufs, 0..=count);
                    return Err(format!("TUN device failed: {err}").into());
                }
            }
        }
    }
    Ok(count)
}

/// The IP packet read into buffer `i`: `len` bytes behind the headroom.
fn packet_at(bufs: &[Vec<u8>], i: usize, len: usize) -> Option<&[u8]> {
    let end = SEAL_HEADROOM.checked_add(len)?;
    bufs.get(i)?.get(SEAL_HEADROOM..end)
}

/// A run comes from at most one TUN read. Keep the temporary slice of
/// references on the reader stack instead of allocating it for every peer.
fn packet_refs<'a, 'b>(
    refs: &'a mut [&'b [u8]; TUN_BATCH],
    packets: impl Iterator<Item = &'b [u8]>,
) -> &'a [&'b [u8]] {
    let mut count = 0;
    for (slot, packet) in refs.iter_mut().zip(packets) {
        *slot = packet;
        count += 1;
    }
    &refs[..count]
}

/// Seals the packets of one planned run in their buffers and sends them.
/// A packet that fails to seal is wiped by `seal_in_place` and dropped.
fn seal_and_send<T: BlockingTun>(
    s: &Shared<T>,
    prepared: PreparedSend,
    run: &[(PeerId, usize)],
    bufs: &mut [Vec<u8>],
    sizes: &[usize],
    writer: &mut TunWriter,
) {
    let PreparedSend {
        addr,
        cipher,
        slots,
    } = prepared;
    // `prepare_send` returns one slot per packet; a run whose packets could
    // not all be read again (never expected) is dropped whole, so a padding
    // length never meets another packet.
    if slots.len() != run.len() || run.len() > TUN_BATCH {
        wipe_tun_slots(bufs, run.iter().map(|&(_, i)| i));
        return;
    }
    // Compact both arrays together so a failed seal cannot shift the IP
    // lengths relative to the accepted prefix of an HTTPS batch (§12.7).
    let mut sealed_at = [0; TUN_BATCH];
    let mut ip_sizes = [0; TUN_BATCH];
    let mut count = 0;
    for ((counter, pad), &(_, i)) in slots.into_iter().zip(run) {
        let (Some(buf), Some(&len)) = (bufs.get_mut(i), sizes.get(i)) else {
            wipe_tun_slots(bufs, [i]);
            continue;
        };
        buf.truncate(SEAL_HEADROOM.saturating_add(len));
        if cipher.seal_in_place(counter, buf, pad).is_ok() {
            sealed_at[count] = i;
            ip_sizes[count] = len;
            count += 1;
        }
    }
    let mut refs = [&[][..]; TUN_BATCH];
    let sealed = packet_refs(
        &mut refs,
        sealed_at[..count].iter().map(|&i| bufs[i].as_slice()),
    );
    let ip_sizes = &ip_sizes[..count];
    let accepted = match addr {
        PeerAddr::Udp(dst) => s.send_batched(dst, sealed, ip_sizes),
        PeerAddr::Https(remote) => {
            let sent = s.https.as_ref().map_or(0, |client| {
                client.send_from_tun(remote, sealed.iter().copied(), writer)
            });
            if sent < sealed.len() {
                debug!(%addr, dropped = sealed.len() - sent, "HTTPS send queue full or closed");
            }
            ip_sizes.iter().take(sent).sum()
        }
    };
    s.control.sent_ip(accepted);
}

/// UDP -> TUN: one read at a time, which holds several datagrams of one
/// sender where the kernel joins them (UDP GRO, `batch.rs`). Wakes every
/// [`STOP_POLL`] to notice a stop.
fn udp_reader<T: BlockingTun>(s: &Shared<T>) {
    let mut buf = vec![0u8; MAX_UDP_BUF];
    while !s.is_stopping() {
        match batch::recv_coalesced(&s.udp, &mut buf) {
            Ok((len, src, segment)) => {
                let src = udp_family::canonical(src);
                let Some(read) = buf.get_mut(..len) else {
                    continue;
                };
                // Datagrams the kernel joined (UDP GRO) are opened one by
                // one, each in its place in the read buffer.
                for range in batch::segments(len, segment) {
                    if let Some(message) = read.get_mut(range) {
                        s.receive(PeerAddr::Udp(src), message);
                    }
                }
            }
            // A read cut short by its buffer: dropped whole, like any
            // invalid datagram (`CLAUDE.md` §6.8).
            Err(err) if err.kind() == ErrorKind::InvalidData => {
                debug!(%err, "dropping a cut UDP read");
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            // Windows reports an ICMP "port unreachable" for an earlier
            // send as a failed receive; the socket keeps working.
            Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
            Err(err) => {
                warn!(%err, "UDP receive error");
                thread::sleep(ERROR_BACKOFF);
            }
        }
    }
}

/// UDP -> TUN with UDP GRO: each read holds several datagrams of one
/// sender. They are opened in place here and handed to [`tun_writer`] in
/// one batch with their read buffer; buffers come back for reuse.
fn udp_reader_batched<T: BlockingTun>(
    s: &Shared<T>,
    to_writer: &std::sync::mpsc::SyncSender<RxBatch>,
    free: &std::sync::mpsc::Receiver<RxBatch>,
) {
    let mut read = RxBatch::default();
    while !s.is_stopping() {
        if read.buf.is_empty() {
            read = free.try_recv().unwrap_or_default();
            read.buf.resize(MAX_UDP_BUF, 0);
        }
        let RxBatch { buf, packets } = &mut read;
        match batch::recv_coalesced(&s.udp, buf) {
            Ok((len, src, segment)) => {
                let src = udp_family::canonical(src);
                for range in batch::segments(len.min(buf.len()), segment) {
                    let Some(message) = buf.get_mut(range.clone()) else {
                        continue;
                    };
                    if let Some((peer_id, ip)) = s.open(PeerAddr::Udp(src), message) {
                        let start = range.start.saturating_add(ip.start);
                        let end = range.start.saturating_add(ip.end);
                        packets.push((peer_id, start..end));
                    }
                }
                if packets.is_empty() {
                    continue;
                }
                // The writer is gone only when the tunnel stops.
                if to_writer.send(std::mem::take(&mut read)).is_err() {
                    return;
                }
            }
            Err(err) if err.kind() == ErrorKind::InvalidData => {
                debug!(%err, "dropping a cut UDP read");
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(err) => {
                warn!(%err, "UDP receive error");
                thread::sleep(ERROR_BACKOFF);
            }
        }
    }
}

/// Writes the packets of each [`RxBatch`] to TUN, wipes them and sends the
/// buffer back to the reader.
fn tun_writer<T: BlockingTun>(
    s: &Shared<T>,
    batches: &std::sync::mpsc::Receiver<RxBatch>,
    recycle: &std::sync::mpsc::SyncSender<RxBatch>,
) {
    loop {
        match batches.recv_timeout(STOP_POLL) {
            Ok(batch) => {
                for (peer_id, range) in &batch.packets {
                    if let Some(packet) = batch.buf.get(range.clone()) {
                        s.deliver(*peer_id, packet);
                    }
                }
                batch.recycle(recycle);
            }
            Err(RecvTimeoutError::Timeout) if !s.is_stopping() => {}
            Err(_) => return,
        }
    }
}

/// HTTPS -> TUN: the same as [`udp_reader`] for the messages the HTTPS
/// transport received (`SPEC.md` §12.4: each one is parsed like a UDP
/// datagram).
fn https_reader<T: BlockingTun>(s: &Shared<T>, inbound: &HttpsInbound) {
    while !s.is_stopping() {
        match inbound.recv_timeout(STOP_POLL) {
            Ok((src, mut message)) => s.receive(PeerAddr::Https(src), &mut message),
            Err(RecvTimeoutError::Timeout) => {}
            // The HTTPS client is gone; UDP keeps working.
            Err(RecvTimeoutError::Disconnected) => thread::sleep(STOP_POLL),
        }
    }
}

#[cfg(test)]
mod tests;
