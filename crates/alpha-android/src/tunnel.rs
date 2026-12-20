//! Tunnels started by the app (`ROADMAP.md` T-16, `docs/android.md`).
//!
//! `VpnService.Builder.establish()` gives the app a file descriptor that
//! carries raw IP packets, one per read or write, with no header. The app
//! detaches it and hands it over with the profile; from then on this module
//! owns it and closes it on every path: a start that fails, a stop, and a
//! tunnel that ends on its own.
//!
//! Each tunnel runs [`alpha_cli::client::run`] on its own thread and tokio
//! runtime. Java never sees a pointer: a tunnel is named by an `i64` handle,
//! counted from 1 and never reused, in a process-wide registry. The
//! [`TunnelEvent`]s of a tunnel go into a bounded queue that the app drains
//! with [`next_event`]; the last event is always `stopped`.
//!
//! Event and counter JSON never holds keys or packet contents
//! (`CLAUDE.md` §6.6): the client's messages are free of them by contract.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};

use alpha_cli::client::{
    self, ClientError, Control, Transport, TunIo, TunnelEvent, TunnelSetup, TunnelStats,
};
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

/// Worker threads of a tunnel's runtime. The packet loop runs on the tunnel
/// thread itself; the workers only carry the HTTPS transport client.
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
#[cfg(unix)]
pub struct FdTun {
    fd: tokio::io::unix::AsyncFd<std::fs::File>,
}

#[cfg(unix)]
impl FdTun {
    /// Takes `fd`, makes it non-blocking and registers it with the current
    /// tokio runtime, so it must be called inside one (see [`launch`]). The
    /// descriptor is closed on error and when the device is dropped.
    pub fn new(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};

        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        let file = std::fs::File::from(fd);
        // SAFETY: `file` owns its descriptor, which stays open and the same
        // until the `AsyncFd` that holds `file` is dropped; nothing else
        // reaches `file` to replace or close it.
        let fd = unsafe { tokio::io::unix::AsyncFd::register(file) }?;
        Ok(Self { fd })
    }
}

#[cfg(unix)]
impl TunIo for FdTun {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;

        loop {
            let mut ready = self.fd.readable().await?;
            match ready.try_io(|fd| {
                let mut file = fd.get_ref();
                file.read(buf)
            }) {
                // No IP packet is empty: a read of nothing is the end of the
                // device, and returning an error keeps the loop from
                // spinning on it.
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN descriptor closed",
                    ))
                }
                Ok(result) => return result,
                Err(_would_block) => {}
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        use std::io::Write;

        loop {
            let mut ready = self.fd.writable().await?;
            match ready.try_io(|fd| {
                let mut file = fd.get_ref();
                file.write(packet)
            }) {
                Ok(result) => return result,
                Err(_would_block) => {}
            }
        }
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
    let config = profile.to_config()?;
    let setup = TunnelSetup::from_config_with_pq(
        &config,
        profile.static_key(),
        profile.pq_static_key(),
        vec![profile.psk()],
    )
    .map_err(|e| StartError::Setup(e.to_string()))?;
    launch(setup, move || FdTun::new(fd))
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
) -> Result<i64, StartError> {
    let view = ProfileView::from_json(profile_json)?;
    let profile = Profile::new(view, private_key, psk, pq_private_key)?;
    start_tunnel(fd, &profile)
}

/// A running (or ended, not yet stopped) tunnel in the registry.
struct Tunnel {
    control: Arc<Control>,
    events: Arc<EventQueue>,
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

/// Starts [`alpha_cli::client::run`] for `setup` on a new thread and
/// returns the tunnel's handle (1 and up).
///
/// `open_tun` runs inside the tunnel's tokio runtime, so a device can
/// register with its reactor; everything it owns is dropped if the start
/// fails. Every step that can fail runs before the thread starts.
pub fn launch<T, F>(setup: TunnelSetup, open_tun: F) -> Result<i64, StartError>
where
    T: TunIo + 'static,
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
    let control = Control::new();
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
fn run_tunnel<T: TunIo>(
    runtime: Runtime,
    tun: T,
    setup: TunnelSetup,
    control: &Arc<Control>,
    events: &EventQueue,
    rx: Receiver<TunnelEvent>,
) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(drive(setup, &tun, control, events, rx))
    }));
    // Close the TUN descriptor before the app hears `stopped`, then give
    // the HTTPS client a moment to close its connection.
    drop(tun);
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    events.finish(match outcome {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err.to_string()),
        Err(_panic) => Some(INTERNAL_ERROR.to_owned()),
    });
}

/// Runs the client loop and moves its events into the queue meanwhile.
async fn drive<T: TunIo>(
    setup: TunnelSetup,
    tun: &T,
    control: &Arc<Control>,
    events: &EventQueue,
    mut rx: Receiver<TunnelEvent>,
) -> Result<(), ClientError> {
    let mut run = std::pin::pin!(client::run(setup, tun, control));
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
