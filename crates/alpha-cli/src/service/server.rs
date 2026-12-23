//! The service state and one client connection (`ROADMAP.md` T-20.4).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use super::codec;
use super::protocol::{
    encode_b64, error_line, ok_line, parse_request, state_event_line, Request, State, Stats,
    TransportName, MAX_LINE, PROTOCOL_VERSION,
};
use super::store::ProfileStore;
use crate::client::{ClientError, Control, TunnelStats};

/// Most clients connected at once; more wait for a free slot.
pub const MAX_CLIENTS: usize = 16;

/// How long `up` and `down` wait for the previous tunnel to clean up
/// (routes, TUN device) before they give up.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// How often the state of a running tunnel is refreshed from its counters.
const STATE_POLL: Duration = Duration::from_millis(500);

/// Most answers and events queued for one client before the service stops
/// reading its requests.
const OUTBOX_DEPTH: usize = 64;

/// A running tunnel as the service sees it. [`Control`] is the real one.
pub trait Tunnel: Send + Sync + 'static {
    /// Asks the tunnel to stop; its runner returns after cleaning up.
    fn stop(&self);
    /// Current counters.
    fn stats(&self) -> TunnelStats;
    /// False when the system does not use the DNS servers of the profile.
    fn dns_applied(&self) -> bool;
}

impl Tunnel for Control {
    fn stop(&self) {
        Control::stop(self);
    }

    fn stats(&self) -> TunnelStats {
        Control::stats(self)
    }

    fn dns_applied(&self) -> bool {
        Control::dns_applied(self)
    }
}

/// Brings tunnels up on this platform.
pub trait TunnelRunner: Send + Sync + 'static {
    /// The control block of one tunnel.
    type Tunnel: Tunnel;

    /// Undoes what the tunnel of a killed service left in the system. Called
    /// once, before the first tunnel.
    fn recover(&self) {}

    /// A control block for a tunnel about to start.
    fn prepare(&self) -> Arc<Self::Tunnel>;

    /// Parses `profile`, creates the TUN device and routes and runs the
    /// tunnel until [`Tunnel::stop`] or a fatal error. Blocking: the service
    /// calls it on a thread of its own. The profile holds keys: drop it as
    /// soon as it is parsed. Errors are shown to the user, so they must not
    /// hold key material (`CLAUDE.md` §6.6).
    fn run(
        &self,
        profile: Zeroizing<Vec<u8>>,
        tunnel: &Arc<Self::Tunnel>,
    ) -> Result<(), ClientError>;
}

/// The control service: at most one tunnel, the profile store and the state
/// every client sees.
pub struct Service<R: TunnelRunner> {
    runner: Arc<R>,
    store: ProfileStore,
    slot: Mutex<Option<Active<R::Tunnel>>>,
    state: watch::Sender<State>,
    clients: Arc<Semaphore>,
    stop_timeout: Duration,
    /// Set by [`Service::shutdown`]; `up` refuses to start a tunnel after it.
    closing: AtomicBool,
}

struct Active<T> {
    tunnel: Arc<T>,
    task: JoinHandle<()>,
}

impl<R: TunnelRunner> Service<R> {
    /// A service with no tunnel running. Blocks for
    /// [`TunnelRunner::recover`].
    pub fn new(runner: R, store: ProfileStore) -> Arc<Self> {
        runner.recover();
        Arc::new(Self {
            runner: Arc::new(runner),
            store,
            slot: Mutex::new(None),
            state: watch::channel(State::Down).0,
            clients: Arc::new(Semaphore::new(MAX_CLIENTS)),
            stop_timeout: STOP_TIMEOUT,
            closing: AtomicBool::new(false),
        })
    }

    /// Like [`Service::new`] with another limit than [`STOP_TIMEOUT`] for a
    /// tunnel to stop.
    pub fn with_stop_timeout(runner: R, store: ProfileStore, stop_timeout: Duration) -> Arc<Self> {
        let mut service = Self::new(runner, store);
        if let Some(s) = Arc::get_mut(&mut service) {
            s.stop_timeout = stop_timeout;
        }
        service
    }

    /// Current tunnel state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state.borrow().clone()
    }

    /// State changes from now on.
    #[must_use]
    pub fn watch_state(&self) -> watch::Receiver<State> {
        self.state.subscribe()
    }

    /// Starts the tunnel `name` from `profile`, stopping a running one first.
    pub async fn up(&self, name: String, profile: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let mut slot = self.slot.lock().await;
        // Read under the slot lock that `shutdown` holds while it sets the
        // flag: a connection accepted before the shutdown cannot start a
        // tunnel that nobody stops before the process ends.
        if self.closing.load(Ordering::Acquire) {
            return Err("the service is stopping".into());
        }
        stop_active(&mut slot, self.stop_timeout).await?;
        let tunnel = self.runner.prepare();
        self.state
            .send_replace(State::Connecting { name: name.clone() });
        let task = tokio::spawn(supervise(
            Arc::clone(&self.runner),
            Arc::clone(&tunnel),
            profile,
            name,
            self.state.clone(),
        ));
        *slot = Some(Active { tunnel, task });
        Ok(())
    }

    /// Stops the running tunnel, if any, and waits until it cleaned up.
    pub async fn down(&self) -> Result<(), String> {
        let mut slot = self.slot.lock().await;
        stop_active(&mut slot, self.stop_timeout).await?;
        // A tunnel that failed on its own leaves its error in the state; an
        // explicit `down` clears it. No event when it is already down.
        self.state.send_if_modified(|current| {
            let changed = *current != State::Down;
            *current = State::Down;
            changed
        });
        Ok(())
    }

    /// Current counters, zeros without a running tunnel.
    pub async fn stats(&self) -> Stats {
        // `up` and `down` hold the slot while a tunnel stops, up to the stop
        // timeout; a status request must not wait for that. No tunnel is up
        // during such a change, so the counters are zero.
        let Ok(slot) = self.slot.try_lock() else {
            return Stats::default();
        };
        match slot.as_ref() {
            Some(active) if !active.task.is_finished() => Stats::from(&active.tunnel.stats()),
            _ => Stats::default(),
        }
    }

    /// Stops the tunnel when the service itself shuts down.
    /// Connections still open afterwards may ask for status, but `up` is
    /// refused from now on.
    pub async fn shutdown(&self) {
        let mut slot = self.slot.lock().await;
        self.closing.store(true, Ordering::Release);
        if let Err(err) = stop_active(&mut slot, self.stop_timeout).await {
            warn!(%err, "tunnel did not stop cleanly on shutdown");
            return;
        }
        self.state.send_if_modified(|current| {
            let changed = *current != State::Down;
            *current = State::Down;
            changed
        });
    }
}

/// Stops the tunnel in `slot` and waits for its supervisor to finish.
async fn stop_active<T: Tunnel>(
    slot: &mut Option<Active<T>>,
    timeout: Duration,
) -> Result<(), String> {
    let Some(active) = slot.take() else {
        return Ok(());
    };
    active.tunnel.stop();
    let mut task = active.task;
    match tokio::time::timeout(timeout, &mut task).await {
        Ok(_) => Ok(()),
        Err(_) => {
            // Keep it in the slot: the next `up` or `down` waits again
            // instead of starting a second tunnel next to a stuck one.
            *slot = Some(Active {
                tunnel: active.tunnel,
                task,
            });
            Err("the running tunnel did not stop in time".into())
        }
    }
}

/// Runs one tunnel and keeps the shared state in step with it.
async fn supervise<R: TunnelRunner>(
    runner: Arc<R>,
    tunnel: Arc<R::Tunnel>,
    profile: Zeroizing<Vec<u8>>,
    name: String,
    state: watch::Sender<State>,
) {
    let run_tunnel = Arc::clone(&tunnel);
    let mut run = tokio::task::spawn_blocking(move || runner.run(profile, &run_tunnel));
    let mut poll = tokio::time::interval(STATE_POLL);
    let result = loop {
        tokio::select! {
            res = &mut run => break res,
            _ = poll.tick() => {
                let next = match tunnel.stats().transport {
                    Some(t) => State::Up {
                        name: name.clone(),
                        transport: TransportName::from(t),
                        dns_applied: tunnel.dns_applied(),
                    },
                    None => State::Connecting { name: name.clone() },
                };
                state.send_if_modified(|current| {
                    if *current == next {
                        false
                    } else {
                        *current = next;
                        true
                    }
                });
            }
        }
    };
    let next = match result {
        Ok(Ok(())) => {
            info!(%name, "tunnel stopped");
            State::Down
        }
        Ok(Err(err)) => {
            warn!(%name, %err, "tunnel failed");
            State::Error {
                name,
                message: err.to_string(),
            }
        }
        Err(join) => {
            warn!(%name, %join, "tunnel thread panicked");
            State::Error {
                name,
                message: "the tunnel stopped unexpectedly".into(),
            }
        }
    };
    state.send_replace(next);
}

/// Serves one client until it disconnects, sends a line longer than
/// [`crate::service::protocol::MAX_LINE`] or the service shuts down. Waits
/// for a free slot first when [`MAX_CLIENTS`] are connected.
pub async fn serve_connection<R, S>(service: Arc<Service<R>>, stream: S)
where
    R: TunnelRunner,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let Ok(_permit) = Arc::clone(&service.clients).acquire_owned().await else {
        return;
    };
    let (reader, mut writer) = tokio::io::split(stream);
    let (outbox, mut queued) = mpsc::channel::<Zeroizing<Vec<u8>>>(OUTBOX_DEPTH);
    let writer_task = tokio::spawn(async move {
        while let Some(line) = queued.recv().await {
            if writer.write_all(&line).await.is_err() {
                break;
            }
            // `line` is zeroized on drop.
        }
        let _ = writer.shutdown().await;
    });

    let mut lines = LineReader::new(reader);
    let mut events: Option<JoinHandle<()>> = None;
    loop {
        let len = match lines.next_line().await {
            Ok(Some(len)) => len,
            Ok(None) => break,
            Err(LineError::TooLong) => {
                let _ = outbox.send(error_line(None, "line too long")).await;
                break;
            }
            Err(LineError::Io(err)) => {
                debug!(%err, "control client read error");
                break;
            }
        };
        let answer = match parse_request(lines.line(len)) {
            Ok((id, Request::Subscribe)) => {
                if events.is_none() {
                    events = Some(spawn_events(service.watch_state(), outbox.clone()));
                }
                ok_line(
                    id,
                    &StateResult {
                        state: service.state(),
                    },
                )
            }
            Ok((id, request)) => answer(&service, id, request).await,
            Err(bad) => error_line(bad.id, &bad.message),
        };
        lines.consume(len);
        if outbox.send(answer).await.is_err() {
            break;
        }
    }
    if let Some(events) = events {
        events.abort();
    }
    drop(outbox);
    let _ = writer_task.await;
}

/// Forwards every state change to the client's outbox.
fn spawn_events(
    mut states: watch::Receiver<State>,
    outbox: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> JoinHandle<()> {
    // The current state goes out in the `subscribe` answer; only changes
    // after it are events.
    states.mark_unchanged();
    tokio::spawn(async move {
        while states.changed().await.is_ok() {
            let line = state_event_line(&states.borrow_and_update().clone());
            if outbox.send(line).await.is_err() {
                break;
            }
        }
    })
}

#[derive(serde::Serialize)]
struct StateResult {
    state: State,
}

#[derive(serde::Serialize)]
struct Empty {}

/// Runs one request other than `subscribe` and builds the answer line.
async fn answer<R: TunnelRunner>(
    service: &Service<R>,
    id: u64,
    request: Request,
) -> Zeroizing<Vec<u8>> {
    match request {
        Request::Hello => {
            #[derive(serde::Serialize)]
            struct Hello {
                protocol: u32,
                version: &'static str,
            }
            ok_line(
                id,
                &Hello {
                    protocol: PROTOCOL_VERSION,
                    version: env!("CARGO_PKG_VERSION"),
                },
            )
        }
        Request::Status => {
            #[derive(serde::Serialize)]
            struct Status {
                state: State,
                stats: Stats,
            }
            let stats = service.stats().await;
            ok_line(
                id,
                &Status {
                    state: service.state(),
                    stats,
                },
            )
        }
        Request::Subscribe => ok_line(
            id,
            &StateResult {
                state: service.state(),
            },
        ),
        Request::Up { name, profile } => match service.up(name, profile).await {
            Ok(()) => ok_line(id, &Empty {}),
            Err(err) => error_line(Some(id), &err),
        },
        Request::Down => match service.down().await {
            Ok(()) => ok_line(id, &Empty {}),
            Err(err) => error_line(Some(id), &err),
        },
        Request::StoreList => {
            #[derive(serde::Serialize)]
            struct Ids {
                ids: Vec<String>,
            }
            match service.store.list() {
                Ok(ids) => ok_line(id, &Ids { ids }),
                Err(err) => error_line(Some(id), &err.to_string()),
            }
        }
        Request::StoreGet { id: key } => match service.store.get(&key) {
            Ok(data) => {
                #[derive(serde::Serialize)]
                struct Data<'a> {
                    data_b64: &'a str,
                }
                let b64 = encode_b64(&data);
                ok_line(id, &Data { data_b64: &b64 })
            }
            Err(err) => error_line(Some(id), &err.to_string()),
        },
        Request::StorePut { id: key, data } => match service.store.put(&key, &data) {
            Ok(()) => ok_line(id, &Empty {}),
            Err(err) => error_line(Some(id), &err.to_string()),
        },
        Request::StoreDelete { id: key } => match service.store.delete(&key) {
            Ok(()) => ok_line(id, &Empty {}),
            Err(err) => error_line(Some(id), &err.to_string()),
        },
        // Pure and quick (no I/O; ML-KEM key generation takes well under a
        // millisecond), so it runs on this task.
        Request::Codec(request) => codec::answer(id, request),
    }
}

#[derive(Debug)]
enum LineError {
    TooLong,
    Io(std::io::Error),
}

/// Splits a stream into lines in one fixed buffer of [`MAX_LINE`] bytes.
/// No `BufReader`: its buffer would keep unzeroized pieces of profiles.
struct LineReader<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    filled: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; MAX_LINE]),
            filled: 0,
        }
    }

    /// Waits for a full line and returns its length without the newline;
    /// `None` at the end of the stream (an unfinished last line is dropped).
    async fn next_line(&mut self) -> Result<Option<usize>, LineError> {
        let mut scanned = 0;
        loop {
            let filled = self.buf.get(scanned..self.filled).unwrap_or_default();
            if let Some(pos) = filled.iter().position(|&b| b == b'\n') {
                return Ok(Some(scanned + pos));
            }
            scanned = self.filled;
            let Some(free) = self.buf.get_mut(self.filled..) else {
                return Err(LineError::TooLong);
            };
            if free.is_empty() {
                return Err(LineError::TooLong);
            }
            let n = self.inner.read(free).await.map_err(LineError::Io)?;
            if n == 0 {
                return Ok(None);
            }
            self.filled += n;
        }
    }

    /// The line of length `len` found by [`LineReader::next_line`].
    fn line(&self, len: usize) -> &[u8] {
        let line = self.buf.get(..len).unwrap_or_default();
        line.strip_suffix(b"\r").unwrap_or(line)
    }

    /// Drops the line of length `len` and its newline, zeroizing it.
    fn consume(&mut self, len: usize) {
        let used = (len + 1).min(self.filled);
        self.buf.copy_within(used..self.filled, 0);
        let rest = self.filled - used;
        if let Some(stale) = self.buf.get_mut(rest..self.filled) {
            stale.zeroize();
        }
        self.filled = rest;
    }
}

#[cfg(test)]
mod tests;
