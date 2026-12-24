//! Tunnels started by the app (`ROADMAP.md` T-16, `docs/android.md`).
//!
//! `VpnService.Builder.establish()` gives the app a file descriptor that
//! carries raw IP packets, one per read or write, with no header. The app
//! detaches it and hands it over with the profile; from then on this module
//! owns it and closes it on every path: a start that fails, a stop, and a
//! tunnel that ends on its own.
//!
//! Each tunnel runs [`alpha_cli::client::run_threaded`] from its own thread
//! and tokio runtime: packets move on the loop's own threads, the runtime
//! keeps the timers and the HTTPS client. Java never sees a pointer: a tunnel is named by an `i64` handle,
//! counted from 1 and never reused, in a process-wide registry. The
//! [`TunnelEvent`]s of a tunnel go into a bounded queue that the app drains
//! with [`next_event`]; the last event is always `stopped`.
//!
//! Event and counter JSON never holds keys or packet contents
//! (`CLAUDE.md` §6.6): the client's messages are free of them by contract.

#[cfg(unix)]
mod probe;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};

use alpha_cli::client::{
    self, BlockingTun, ClientError, Control, Transport, TunnelEvent, TunnelSetup, TunnelStats,
};
use alpha_cli::journal::TunnelJournal;
use serde_json::json;
use tokio::runtime::Runtime;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::broadcast::Receiver;

use crate::profile::ProfileError;
#[cfg(unix)]
use crate::profile::{Profile, ProfileView};

/// Most events waiting for the app. When the queue is full the oldest event
/// is dropped; the final `stopped` always gets in.
pub const EVENT_QUEUE_CAP: usize = 64;

/// Worker threads of a tunnel's runtime. Packets move on the loop's own
/// threads; the workers carry the timers and the HTTPS transport client.
const RUNTIME_WORKERS: usize = 2;

/// How long an ending tunnel waits for the tasks left on its runtime (the
/// HTTPS client) before it drops them.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(2);

/// Error of a tunnel whose thread panicked. The panic message is not shown:
/// unlike error messages, it is not checked for secrets.
const INTERNAL_ERROR: &str = "internal error";

/// Why a tunnel did not start. Messages never hold key material.
#[derive(Debug)]
pub enum StartError {
    /// The profile or a key was rejected.
    Profile(ProfileError),
    /// The file descriptor number is negative.
    InvalidFd,
    /// The tunnel could not be set up: the descriptor, the runtime, the
    /// thread or the name of the HTTPS server.
    Setup(String),
    /// This target has no file descriptors to run a tunnel on.
    Unsupported,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(err) => err.fmt(f),
            Self::InvalidFd => f.write_str("invalid file descriptor"),
            Self::Setup(msg) => write!(f, "cannot start the tunnel: {msg}"),
            Self::Unsupported => f.write_str("tunnels run on Android only"),
        }
    }
}

impl std::error::Error for StartError {}

impl From<ProfileError> for StartError {
    fn from(err: ProfileError) -> Self {
        Self::Profile(err)
    }
}

fn setup_error(what: &str, err: impl fmt::Display) -> StartError {
    StartError::Setup(format!("{what}: {err}"))
}

/// A TUN device given as a file descriptor: the one from
/// `VpnService.Builder.establish()`, one raw IP packet per read or write.
///
/// The packet threads of [`alpha_cli::client::run_threaded`] read and write
/// it with blocking calls: the descriptor is non-blocking, and a call that
/// would block waits in `poll` on the descriptor and on a wake-up socket
/// that [`BlockingTun::close`] writes to when the tunnel stops.
#[cfg(unix)]
pub struct FdTun {
    file: std::fs::File,
    wake_rx: std::os::unix::net::UnixDatagram,
    wake_tx: std::os::unix::net::UnixDatagram,
    probe: Option<Arc<probe::Probe>>,
}

#[cfg(unix)]
impl FdTun {
    /// Takes `fd` and makes it non-blocking. The descriptor is closed on
    /// error and when the device is dropped.
    pub fn new(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        use std::os::unix::fs::FileTypeExt;

        let file = std::fs::File::from(fd);
        // The VpnService descriptor is a character device; tests use a
        // socket pair. A regular file or a directory would read as the end
        // of the device at once: refuse it before the tunnel starts.
        let kind = file.metadata()?.file_type();
        if !(kind.is_char_device() || kind.is_socket()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a TUN device",
            ));
        }
        let fd = std::os::fd::OwnedFd::from(file);
        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        let (wake_rx, wake_tx) = std::os::unix::net::UnixDatagram::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;
        Ok(Self {
            file: std::fs::File::from(fd),
            wake_rx,
            wake_tx,
            probe: None,
        })
    }

    /// Waits until the descriptor is ready for `events`. Fails once the
    /// tunnel is stopping, so that no thread stays blocked in here.
    fn wait(&self, events: nix::poll::PollFlags) -> io::Result<()> {
        use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
        use std::os::fd::AsFd;

        let extra = self.probe.as_ref().filter(|_| events == PollFlags::POLLIN);
        loop {
            let mut fds = [
                PollFd::new(self.file.as_fd(), events),
                PollFd::new(self.wake_rx.as_fd(), PollFlags::POLLIN),
                PollFd::new(
                    extra.map_or(self.wake_rx.as_fd(), |p| p.packets.as_fd()),
                    PollFlags::POLLIN,
                ),
            ];
            let count = if extra.is_some() { 3 } else { 2 };
            match poll(&mut fds[..count], PollTimeout::NONE) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
            let [device, wake, probe] = fds;
            if wake.any().unwrap_or(false) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN device closed",
                ));
            }
            // Ready, or an error or hang-up that the next call reports.
            if device.any().unwrap_or(true) || probe.any().unwrap_or(false) {
                return Ok(());
            }
        }
    }

    /// One non-blocking read. No IP packet is empty: a read of nothing is
    /// the end of the device, and an error keeps the reader from spinning.
    fn read_once(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;

        if let Some(n) = self.probe.as_ref().and_then(|p| p.read(buf)) {
            return Ok(n);
        }
        match (&self.file).read(buf) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN descriptor closed",
            )),
            other => other,
        }
    }
}

#[cfg(unix)]
impl BlockingTun for FdTun {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.read_once(buf) {
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    self.wait(nix::poll::PollFlags::POLLIN)?;
                }
                other => return other,
            }
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_once(buf)
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        use std::io::Write;

        if self.probe.as_ref().is_some_and(|p| p.capture(packet)) {
            return Ok(packet.len());
        }
        loop {
            match (&self.file).write(packet) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(nix::poll::PollFlags::POLLOUT)?;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    /// Wakes every waiting call for good: the wake-up socket is never
    /// drained, so every later wait fails at once too.
    fn close(&self) {
        if let Some(probe) = &self.probe {
            probe.stop();
        }
        // The socket buffer always has room for one byte here: only this
        // call writes to it, once.
        let _ = self.wake_tx.send(&[1]);
    }
}

/// Starts a tunnel for a checked profile on the descriptor of the TUN
/// device and returns its handle. `fd` is closed if the start fails.
///
/// With the device's ML-KEM seed and the server's ML-KEM public key in the
/// profile the handshake is the post-quantum v0.2 and never falls back to
/// v0.1; without the server's key it is v0.1 (`SPEC.md` §4.7.4).
///
/// Builds the client setup first, which resolves the name of the HTTPS
/// server once (`alpha_cli::client::https_client_settings`): call it from a
/// background thread.
#[cfg(unix)]
pub fn start_tunnel(fd: std::os::fd::OwnedFd, profile: &Profile) -> Result<i64, StartError> {
    start_resolved(fd, profile, None).map(|(handle, _)| handle)
}

/// Report a server IP for the packet tunnel's network settings without a
/// second DNS lookup. The authenticated endpoint is reported in the stats.
/// The tunnel writes down in `journal` how the connection goes.
#[cfg(unix)]
pub(crate) fn start_resolved(
    fd: std::os::fd::OwnedFd,
    profile: &Profile,
    journal: Option<TunnelJournal>,
) -> Result<(i64, std::net::IpAddr), StartError> {
    use alpha_cli::transport::select::TransportMode;
    let config = profile.to_config()?;
    let setup = TunnelSetup::from_config_with_pq(
        &config,
        profile.static_key(),
        profile.pq_static_key(),
        vec![profile.psk()],
    )
    .map_err(|e| StartError::Setup(e.to_string()))?;
    let remote = config
        .peers
        .first()
        .filter(|peer| peer.effective_transport() != TransportMode::Https)
        .and_then(|peer| peer.endpoint)
        .map(|addr| addr.ip())
        .or_else(|| setup.server_addrs().first().copied())
        .ok_or_else(|| StartError::Setup("missing server address".into()))?;
    let probe = probe::Probe::new(profile.view()).map(Arc::new);
    let handle = launch(setup, journal, || {
        let mut tun = FdTun::new(fd)?;
        tun.probe = probe.clone();
        Ok(tun)
    })?;
    if let Some(entry) = tunnels().get_mut(&handle) {
        entry.probe = probe;
    }
    Ok((handle, remote))
}

/// [`start_tunnel`] from the parts `NativeBridge.startTunnel` receives:
/// the JSON view of the profile and the raw keys (`pq_private_key` is the
/// device's 64-byte ML-KEM seed). `fd` is closed if the start fails.
#[cfg(unix)]
pub fn start_tunnel_from_parts(
    fd: std::os::fd::OwnedFd,
    profile_json: &str,
    private_key: &[u8],
    psk: Option<&[u8]>,
    pq_private_key: Option<&[u8]>,
    journal: Option<TunnelJournal>,
) -> Result<i64, StartError> {
    let view = ProfileView::from_json(profile_json)?;
    let profile = Profile::new(view, private_key, psk, pq_private_key)?;
    start_resolved(fd, &profile, journal).map(|(handle, _)| handle)
}

/// A running (or ended, not yet stopped) tunnel in the registry.
struct Tunnel {
    control: Arc<Control>,
    events: Arc<EventQueue>,
    #[cfg(unix)]
    probe: Option<Arc<probe::Probe>>,
    thread: JoinHandle<()>,
}

/// Tunnels by handle. Locked only to insert, look up or remove an entry:
/// never while waiting for events or joining a thread.
static TUNNELS: Mutex<BTreeMap<i64, Tunnel>> = Mutex::new(BTreeMap::new());

/// Next handle to hand out; handles are never reused.
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn tunnels() -> MutexGuard<'static, BTreeMap<i64, Tunnel>> {
    // Every critical section is a single map operation, so the map is
    // consistent even if a holder panicked.
    TUNNELS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts [`alpha_cli::client::run_threaded`] for `setup` on a new thread
/// and returns the tunnel's handle (1 and up).
///
/// `open_tun` runs inside the tunnel's tokio runtime; everything it owns is
/// dropped if the start fails. Every step that can fail runs before the
/// thread starts.
pub fn launch<T, F>(
    setup: TunnelSetup,
    journal: Option<TunnelJournal>,
    open_tun: F,
) -> Result<i64, StartError>
where
    T: BlockingTun,
    F: FnOnce() -> io::Result<T>,
{
    let handle = NEXT_HANDLE
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |h| h.checked_add(1))
        .map_err(|_| StartError::Setup("no tunnel handle left".into()))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(RUNTIME_WORKERS)
        .thread_name("alpha-tunnel-rt")
        .enable_all()
        .build()
        .map_err(|e| setup_error("runtime", e))?;
    let tun = {
        let _entered = runtime.enter();
        open_tun().map_err(|e| setup_error("TUN descriptor", e))?
    };
    let control = journal.map_or_else(Control::new, Control::with_journal);
    let events = Arc::new(EventQueue::new());
    // Subscribed before the loop starts, so its first event is not missed.
    let rx = control.subscribe();
    let thread = std::thread::Builder::new()
        .name(format!("alpha-tunnel-{handle}"))
        .spawn({
            let control = Arc::clone(&control);
            let events = Arc::clone(&events);
            move || run_tunnel(runtime, tun, setup, &control, &events, rx)
        })
        .map_err(|e| setup_error("thread", e))?;
    tunnels().insert(
        handle,
        Tunnel {
            control,
            #[cfg(unix)]
            probe: None,
            events,
            thread,
        },
    );
    Ok(handle)
}

/// Stops the tunnel and waits until its thread has ended and its descriptor
/// is closed. Does nothing for an unknown handle, including one that is
/// already stopped or that another call is stopping.
pub fn stop_tunnel(handle: i64) {
    // The registry lock is released at the end of this statement, before
    // the join below.
    let removed = tunnels().remove(&handle);
    let Some(tunnel) = removed else {
        return;
    };
    tunnel.control.stop();
    if tunnel.thread.join().is_err() {
        // `run_tunnel` catches panics; this is the last line of defence
        // for anyone still waiting in `next_event`.
        tunnel.events.finish(Some(INTERNAL_ERROR.to_owned()));
    }
}

/// A single, explicit exit check for a running tunnel, on a blocking worker.
/// A family missing from the tunnel's addresses or allowed routes fails locally.
/// Neither the registry lock nor the endpoint lock is held while waiting.
#[cfg(unix)]
pub fn check_exit(handle: i64, v6: bool) -> Option<String> {
    let probe = tunnels().get(&handle)?.probe.clone()?;
    let result = probe.run(v6)?;
    tunnels().get(&handle)?;
    serde_json::to_string(&result).ok()
}

/// Counters of the tunnel as JSON (`docs/android.md`), or `None` for an
/// unknown handle. A tunnel that ended on its own keeps its last counters
/// until [`stop_tunnel`].
#[must_use]
pub fn tunnel_stats(handle: i64) -> Option<String> {
    let control = tunnels().get(&handle).map(|t| Arc::clone(&t.control))?;
    Some(stats_json(&control.stats()))
}

/// Waits up to `timeout` for the next event of the tunnel and returns it as
/// JSON (`docs/android.md`). `None` on timeout, for an unknown handle, and
/// at once after the final `stopped` was taken.
#[must_use]
pub fn next_event(handle: i64, timeout: Duration) -> Option<String> {
    let events = tunnels().get(&handle).map(|t| Arc::clone(&t.events))?;
    events.pop(timeout)
}

/// Body of a tunnel thread: runs the client loop, forwards its events and
/// ends with `stopped`, whatever happened.
fn run_tunnel<T: BlockingTun>(
    runtime: Runtime,
    tun: T,
    setup: TunnelSetup,
    control: &Arc<Control>,
    events: &EventQueue,
    rx: Receiver<TunnelEvent>,
) {
    let tun = Arc::new(tun);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(drive(setup, Arc::clone(&tun), control, events, rx))
    }));
    // The loop has joined its packet threads, so this is the last reference:
    // close the TUN descriptor before the app hears `stopped`, then give the
    // HTTPS client a moment to close its connection.
    drop(tun);
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    events.finish(match outcome {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err.to_string()),
        Err(_panic) => Some(INTERNAL_ERROR.to_owned()),
    });
}

/// Runs the client loop and moves its events into the queue meanwhile.
async fn drive<T: BlockingTun>(
    setup: TunnelSetup,
    tun: Arc<T>,
    control: &Arc<Control>,
    events: &EventQueue,
    mut rx: Receiver<TunnelEvent>,
) -> Result<(), ClientError> {
    let mut run = std::pin::pin!(client::run_threaded(setup, tun, control));
    let result = loop {
        tokio::select! {
            result = &mut run => break result,
            event = rx.recv() => match event {
                Ok(event) => events.push_event(&event),
                // The skipped events are lost, as when the queue is full.
                Err(RecvError::Lagged(_)) => {}
                // Cannot happen while `control` lives; just finish the loop.
                Err(RecvError::Closed) => break run.await,
            },
        }
    };
    // Events the loop sent just before it returned.
    loop {
        match rx.try_recv() {
            Ok(event) => events.push_event(&event),
            Err(TryRecvError::Lagged(_)) => {}
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
    result
}

/// Events of one tunnel waiting for the app, as JSON.
struct EventQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

#[derive(Default)]
struct QueueState {
    events: VecDeque<String>,
    /// `stopped` is in the queue; nothing comes after it.
    finished: bool,
}

impl EventQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            ready: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, QueueState> {
        // Each critical section leaves the queue consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues an event of the client loop. Its own `Stopped` is skipped:
    /// [`EventQueue::finish`] reports the end, including a panic.
    fn push_event(&self, event: &TunnelEvent) {
        if !matches!(event, TunnelEvent::Stopped { .. }) {
            self.push(event_json(event), false);
        }
    }

    /// Queues the final `stopped` event; later calls do nothing.
    fn finish(&self, error: Option<String>) {
        self.push(event_json(&TunnelEvent::Stopped { error }), true);
    }

    fn push(&self, json: String, last: bool) {
        let mut state = self.lock();
        if state.finished {
            return;
        }
        if state.events.len() >= EVENT_QUEUE_CAP {
            state.events.pop_front();
        }
        state.events.push_back(json);
        state.finished = last;
        drop(state);
        self.ready.notify_all();
    }

    /// Next event, waiting up to `timeout`; `None` on timeout or once the
    /// queue is finished and empty.
    fn pop(&self, timeout: Duration) -> Option<String> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = self.lock();
        loop {
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.finished {
                return None;
            }
            let wait = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                // Too far to name an instant: as good as forever.
                None => timeout,
            };
            if wait.is_zero() {
                return None;
            }
            state = self
                .ready
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "udp",
        Transport::Https => "https",
    }
}

/// An event as the app reads it (`docs/android.md`).
fn event_json(event: &TunnelEvent) -> String {
    let value = match event {
        TunnelEvent::Connecting => json!({ "type": "connecting" }),
        TunnelEvent::Up { transport } => json!({
            "type": "up",
            "transport": transport_name(*transport),
        }),
        TunnelEvent::TransportChanged { from, to } => json!({
            "type": "transport_changed",
            "from": transport_name(*from),
            "to": transport_name(*to),
        }),
        TunnelEvent::HandshakeRetry { attempt } => json!({
            "type": "handshake_retry",
            "attempt": attempt,
        }),
        TunnelEvent::Stopped { error } => json!({
            "type": "stopped",
            "error": error,
        }),
    };
    value.to_string()
}

/// Counters as the app reads them (`docs/android.md`).
fn stats_json(stats: &TunnelStats) -> String {
    let last_handshake_ms = stats
        .last_handshake
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    json!({
        "rx_bytes": stats.rx_bytes,
        "tx_bytes": stats.tx_bytes,
        "last_handshake_ms": last_handshake_ms,
        "transport": stats.transport.map(transport_name),
        "endpoint": stats.endpoint,
    })
    .to_string()
}

#[cfg(test)]
mod tests;
