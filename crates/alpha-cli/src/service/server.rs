//! The service state and one client connection (`ROADMAP.md` T-20.4).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use super::codec;
use super::protocol::{
    auto_event_line, encode_b64, error_line, ok_line, parse_request, state_event_line,
    update_event_line, AutoStatus, Request, State, Stats, TransportName, UpdateRequest,
    UpdateStatus, MAX_LINE, PROTOCOL_VERSION,
};
use super::store::ProfileStore;
use super::updates::{Clients, Updates, Usage};
use crate::client::{ClientError, Control, TunnelStats};
use crate::journal::{Event, Journal, TunnelJournal};

mod auto;

use auto::{Auto, NO_AUTO};

pub use auto::NetworkReader;

/// Most clients connected at once; more wait for a free slot.
pub const MAX_CLIENTS: usize = 16;

/// How long `up` and `down` wait for the previous tunnel to clean up
/// (routes, TUN device) before they give up.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// How often the state of a running tunnel is refreshed from its counters.
const STATE_POLL: Duration = Duration::from_millis(500);

/// Pause before a tunnel that failed starts again; it doubles with every
/// failure in a row, up to [`MAX_RETRY_DELAY`].
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Longest pause between two starts of a tunnel.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// File of the connection journal in the directory of the store, which only
/// the service account can read. Not a profile: it has no suffix.
const JOURNAL_FILE: &str = "journal";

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

    /// A control block for a tunnel about to start, which writes to
    /// `journal`.
    fn prepare(&self, journal: TunnelJournal) -> Arc<Self::Tunnel>;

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
    store: Arc<ProfileStore>,
    journal: Arc<Journal>,
    slot: Mutex<Option<Active<R::Tunnel>>>,
    state: watch::Sender<State>,
    updates: OnceLock<Arc<Updates>>,
    /// The rules that switch the tunnel by network.
    auto: OnceLock<Auto>,
    /// A free slot for a client; [`MAX_CLIENTS`] of them.
    slots: Arc<Semaphore>,
    clients: Arc<Clients>,
    stop_timeout: Duration,
    retry_delay: Duration,
    /// Set by [`Service::shutdown`]; `up` refuses to start a tunnel after it.
    closing: AtomicBool,
}

struct Active<T> {
    running: Arc<Running<T>>,
    task: JoinHandle<()>,
}

/// The tunnel of a supervisor. After a failure another one takes its place.
struct Running<T> {
    tunnel: StdMutex<Arc<T>>,
    /// Written with `tunnel` locked, so no tunnel starts after a stop.
    stopping: watch::Sender<bool>,
}

impl<T: Tunnel> Running<T> {
    fn new(tunnel: Arc<T>) -> Self {
        Self {
            tunnel: StdMutex::new(tunnel),
            stopping: watch::Sender::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Arc<T>> {
        self.tunnel.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop(&self) {
        let tunnel = self.lock();
        self.stopping.send_replace(true);
        tunnel.stop();
    }

    /// Puts `next` in place of the failed tunnel; false after a stop.
    fn replace(&self, next: Arc<T>) -> bool {
        let mut tunnel = self.lock();
        *tunnel = next;
        !self.is_stopping()
    }

    fn is_stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Waits for `delay`, or less if the tunnel is to stop.
    async fn pause(&self, delay: Duration) {
        let mut stopping = self.stopping.subscribe();
        let _ = tokio::time::timeout(delay, stopping.wait_for(|stop| *stop)).await;
    }
}

impl<R: TunnelRunner> Service<R> {
    /// A service with no tunnel running. Blocks for
    /// [`TunnelRunner::recover`].
    pub fn new(runner: R, store: ProfileStore) -> Arc<Self> {
        runner.recover();
        let journal = Journal::open(store.dir().join(JOURNAL_FILE));
        journal.note(
            None,
            Event::ServiceStarted {
                version: env!("CARGO_PKG_VERSION").into(),
            },
        );
        Arc::new(Self {
            runner: Arc::new(runner),
            store: Arc::new(store),
            journal: Arc::new(journal),
            slot: Mutex::new(None),
            state: watch::channel(State::Down).0,
            updates: OnceLock::new(),
            auto: OnceLock::new(),
            slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
            clients: Arc::default(),
            stop_timeout: STOP_TIMEOUT,
            retry_delay: RETRY_DELAY,
            closing: AtomicBool::new(false),
        })
    }

    /// Like [`Service::new`] with other limits than [`STOP_TIMEOUT`] for a
    /// tunnel to stop and one second before a failed one starts again.
    pub fn with_limits(
        runner: R,
        store: ProfileStore,
        stop_timeout: Duration,
        retry_delay: Duration,
    ) -> Arc<Self> {
        let mut service = Self::new(runner, store);
        if let Some(s) = Arc::get_mut(&mut service) {
            s.stop_timeout = stop_timeout;
            s.retry_delay = retry_delay;
        }
        service
    }

    /// The same service with `updates`, which run with
    /// [`Service::resume`]. Without them it refuses the `update_*`
    /// calls. The first call counts.
    #[must_use]
    pub fn with_updates(self: Arc<Self>, updates: Updates) -> Arc<Self> {
        let _ = self.updates.set(Arc::new(updates));
        self
    }

    /// Brings back the tunnel of before ([`Service::restore`]), then looks for
    /// new versions of the client and installs them ([`Updates`]) until the
    /// future is dropped.
    ///
    /// Windows Installer starts the service before it is done. If it fails
    /// after that, it stops the service, puts the old one back and starts it
    /// only if this one has ended by then. A tunnel that is just being made
    /// would take too long for that, so it waits for the installer.
    ///
    /// From then on the rules may switch the tunnel by network
    /// ([`Service::with_networks`]).
    pub async fn resume(self: Arc<Self>) {
        let (restored, ready) = tokio::sync::oneshot::channel::<()>();
        let restore = async {
            self.restore().await;
            let _ = restored.send(());
        };
        let follow = async {
            // The tunnel of before comes first.
            let _ = ready.await;
            Arc::clone(&self).follow_network().await;
        };
        let update = async {
            match self.updates.get() {
                Some(updates) => Arc::clone(updates).run(self.usage(), restore).await,
                None => restore.await,
            }
        };
        tokio::join!(update, follow);
    }

    fn usage(&self) -> Usage {
        Usage {
            state: self.state.subscribe(),
            clients: Arc::clone(&self.clients),
        }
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

    /// Starts the tunnel `name` from `profile` for the user, stopping a
    /// running one first. The rules by network wait for another one.
    pub async fn up(&self, name: String, profile: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let rules = self.hold_rules().await;
        let result = self.start_tunnel(name.clone(), profile, false).await;
        self.note_manual(rules, result.is_ok().then_some(name));
        result
    }

    /// `persistent`: see `restored` of [`Supervisor::run`].
    async fn start_tunnel(
        &self,
        name: String,
        profile: Zeroizing<Vec<u8>>,
        persistent: bool,
    ) -> Result<(), String> {
        let mut slot = self.slot.lock().await;
        // Read under the slot lock that `shutdown` holds while it sets the
        // flag: a connection accepted before the shutdown cannot start a
        // tunnel that nobody stops before the process ends.
        if self.closing.load(Ordering::Acquire) {
            return Err("the service is stopping".into());
        }
        stop_active(&mut slot, self.stop_timeout).await?;
        if let Err(err) = self.store.remember(&name, &profile) {
            warn!(%name, %err, "the tunnel will not come back after a restart");
        }
        *slot = Some(self.start(name, profile, persistent));
        Ok(())
    }

    /// Brings back the tunnel that ran when the service, or the computer,
    /// went down. Called once clients are served.
    pub async fn restore(&self) {
        let mut slot = self.slot.lock().await;
        // A client may have been faster.
        if slot.is_some() || self.closing.load(Ordering::Acquire) {
            return;
        }
        match self.store.remembered() {
            Ok(Some((name, profile))) => {
                info!(%name, "bringing the tunnel back");
                *slot = Some(self.start(name, profile, true));
            }
            Ok(None) => {}
            Err(err) => warn!(%err, "cannot tell which tunnel was running"),
        }
    }

    fn start(
        &self,
        name: String,
        profile: Zeroizing<Vec<u8>>,
        restored: bool,
    ) -> Active<R::Tunnel> {
        let journal = TunnelJournal::new(Arc::clone(&self.journal), &name);
        journal.note(Event::Start { restored });
        let running = Arc::new(Running::new(self.runner.prepare(journal.clone())));
        self.state
            .send_replace(State::Connecting { name: name.clone() });
        let supervisor = Supervisor {
            runner: Arc::clone(&self.runner),
            store: Arc::clone(&self.store),
            running: Arc::clone(&running),
            profile,
            name,
            journal,
            state: self.state.clone(),
            retry_delay: self.retry_delay,
        };
        let task = tokio::spawn(supervisor.run(restored));
        Active { running, task }
    }

    /// Notes that the user wants no tunnel.
    fn forget(&self) {
        if let Err(err) = self.store.forget() {
            warn!(%err, "the stopped tunnel may come back after a restart");
        }
    }

    /// Stops the running tunnel, if any, for the user and waits until it
    /// cleaned up. The rules by network wait for another one.
    pub async fn down(&self) -> Result<(), String> {
        let rules = self.hold_rules().await;
        let result = self.stop_tunnel(false).await;
        self.note_manual(rules, None);
        result
    }

    async fn stop_tunnel(&self, by_rules: bool) -> Result<(), String> {
        let mut slot = self.slot.lock().await;
        // Only the user may still change what the next service brings back.
        if by_rules && self.closing.load(Ordering::Acquire) {
            return Err("the service is stopping".into());
        }
        self.forget();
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
            Some(active) if !active.task.is_finished() => {
                Stats::from(&active.running.lock().stats())
            }
            _ => Stats::default(),
        }
    }

    /// Stops the tunnel when the service itself shuts down. The next
    /// service brings it back ([`Service::restore`]).
    /// Connections still open afterwards may ask for status, but `up` is
    /// refused from now on.
    pub async fn shutdown(&self) {
        let mut slot = self.slot.lock().await;
        self.closing.store(true, Ordering::Release);
        let stopped = stop_active(&mut slot, self.stop_timeout).await;
        self.journal.note(None, Event::ServiceStopped);
        if let Err(err) = stopped {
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
    active.running.stop();
    let mut task = active.task;
    match tokio::time::timeout(timeout, &mut task).await {
        Ok(_) => Ok(()),
        Err(_) => {
            // Keep it in the slot: the next `up` or `down` waits again
            // instead of starting a second tunnel next to a stuck one.
            *slot = Some(Active {
                running: active.running,
                task,
            });
            Err("the running tunnel did not stop in time".into())
        }
    }
}

/// Runs one tunnel and keeps the shared state in step with it.
struct Supervisor<R: TunnelRunner> {
    runner: Arc<R>,
    store: Arc<ProfileStore>,
    running: Arc<Running<R::Tunnel>>,
    profile: Zeroizing<Vec<u8>>,
    name: String,
    journal: TunnelJournal,
    state: watch::Sender<State>,
    retry_delay: Duration,
}

impl<R: TunnelRunner> Supervisor<R> {
    /// Runs the tunnel until it is stopped. One that has worked, or was
    /// `restored` after a restart, starts again when it fails: the computer
    /// may just have no network yet, and without the tunnel its traffic
    /// would go out unprotected. One that fails on its first start ends in
    /// [`State::Error`], for the user to correct.
    async fn run(self, restored: bool) {
        let name = &self.name;
        let mut worked = restored;
        let mut delay = self.retry_delay;
        loop {
            let tunnel = Arc::clone(&self.running.lock());
            let (result, was_up) = self.run_once(tunnel).await;
            if was_up {
                worked = true;
                delay = self.retry_delay;
            }
            let Err(message) = result else {
                break;
            };
            warn!(%name, err = %message, "tunnel failed");
            self.journal.note(Event::Failed {
                error: message.clone(),
            });
            if self.running.is_stopping() {
                break;
            }
            if !worked {
                if let Err(err) = self.store.forget() {
                    warn!(%err, "the failed tunnel may come back after a restart");
                }
                self.state.send_replace(State::Error {
                    name: self.name,
                    message,
                });
                return;
            }
            self.show(State::Connecting { name: name.clone() });
            self.journal.note(Event::Retry {
                delay_secs: delay.as_secs(),
            });
            self.running.pause(delay).await;
            delay = delay.saturating_mul(2).min(MAX_RETRY_DELAY);
            if !self
                .running
                .replace(self.runner.prepare(self.journal.clone()))
            {
                break;
            }
        }
        info!(%name, "tunnel stopped");
        self.journal.note(Event::Stopped { reason: None });
        self.state.send_replace(State::Down);
    }

    /// Runs `tunnel` to its end. Returns why it failed, and whether it had a
    /// session with the server.
    async fn run_once(&self, tunnel: Arc<R::Tunnel>) -> (Result<(), String>, bool) {
        let runner = Arc::clone(&self.runner);
        let profile = self.profile.clone();
        let run_tunnel = Arc::clone(&tunnel);
        let mut run = tokio::task::spawn_blocking(move || runner.run(profile, &run_tunnel));
        let mut poll = tokio::time::interval(STATE_POLL);
        let mut was_up = false;
        let result = loop {
            tokio::select! {
                res = &mut run => break res,
                _ = poll.tick() => {
                    let name = self.name.clone();
                    self.show(match tunnel.stats().transport {
                        Some(t) => {
                            was_up = true;
                            State::Up {
                                name,
                                transport: TransportName::from(t),
                                dns_applied: tunnel.dns_applied(),
                            }
                        }
                        None => State::Connecting { name },
                    });
                }
            }
        };
        let result = match result {
            Ok(result) => result.map_err(|err| err.to_string()),
            Err(join) => {
                warn!(name = %self.name, %join, "tunnel thread panicked");
                Err("the tunnel stopped unexpectedly".into())
            }
        };
        (result, was_up)
    }

    /// Publishes `next` unless the state is that already.
    fn show(&self, next: State) {
        self.state.send_if_modified(|current| {
            let changed = *current != next;
            *current = next;
            changed
        });
    }
}

/// Serves one client until it disconnects, sends a line longer than
/// [`crate::service::protocol::MAX_LINE`] or the service shuts down. Waits
/// for a free slot first when [`MAX_CLIENTS`] are connected.
pub async fn serve_connection<R, S>(service: Arc<Service<R>>, stream: S)
where
    R: TunnelRunner,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    serve_session(service, stream, None).await;
}

/// [`serve_connection`] for a client in the logon session `session` of
/// Windows: an app that closes for an update is opened there again.
pub async fn serve_session<R, S>(service: Arc<Service<R>>, stream: S, session: Option<u32>)
where
    R: TunnelRunner,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let Ok(_permit) = Arc::clone(&service.slots).acquire_owned().await else {
        return;
    };
    let _client = service.clients.enter(session);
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
                    events = Some(spawn_events(&service, outbox.clone()));
                }
                ok_line(id, &StateResult::of(&service))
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

/// Forwards every change of the tunnel state and of the updates to the
/// client's outbox.
fn spawn_events<R: TunnelRunner>(
    service: &Service<R>,
    outbox: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> JoinHandle<()> {
    // What holds now goes out in the `subscribe` answer; only changes after
    // it are events.
    let mut states = service.watch_state();
    states.mark_unchanged();
    let mut updates = service.updates.get().map(|updates| updates.watch());
    if let Some(updates) = &mut updates {
        updates.mark_unchanged();
    }
    let mut autos = service.auto.get().map(Auto::watch);
    if let Some(autos) = &mut autos {
        autos.mark_unchanged();
    }
    tokio::spawn(async move {
        loop {
            let line = tokio::select! {
                Ok(()) = states.changed() => state_event_line(&states.borrow_and_update().clone()),
                Some(update) = next_change(updates.as_mut()) => update_event_line(&update),
                Some(auto) = next_change(autos.as_mut()) => auto_event_line(&auto),
                else => break,
            };
            if outbox.send(line).await.is_err() {
                break;
            }
        }
    })
}

/// The next change of what `watched` holds; never if there is nothing.
async fn next_change<T: Clone>(watched: Option<&mut watch::Receiver<T>>) -> Option<T> {
    let Some(watched) = watched else {
        return std::future::pending().await;
    };
    watched.changed().await.ok()?;
    Some(watched.borrow_and_update().clone())
}

/// The answer to `subscribe`. An app that does not know one of the optional
/// fields ignores it; a service without the feature leaves it out.
#[derive(serde::Serialize)]
struct StateResult {
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    update: Option<UpdateStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto: Option<AutoStatus>,
}

impl StateResult {
    fn of<R: TunnelRunner>(service: &Service<R>) -> Self {
        Self {
            state: service.state(),
            update: service.updates.get().map(|updates| updates.status()),
            auto: service.auto.get().map(Auto::status),
        }
    }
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
        Request::Subscribe => ok_line(id, &StateResult::of(service)),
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
        Request::Journal { after } => ok_line(id, &service.journal.read(after)),
        Request::JournalClear => {
            service.journal.clear();
            ok_line(id, &Empty {})
        }
        // Pure and quick (no I/O; ML-KEM key generation takes well under a
        // millisecond), so it runs on this task.
        Request::Codec(request) => codec::answer(id, request),
        Request::AutoStatus => answer_auto(id, service.auto.get().map(Auto::status).ok_or(NO_AUTO)),
        Request::AutoSet(config, raw) => answer_auto(id, service.set_auto(*config, raw).await),
        Request::Update(request) => answer_update(service, id, request),
    }
}

fn answer_auto(id: u64, result: Result<AutoStatus, &'static str>) -> Zeroizing<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Auto {
        auto: AutoStatus,
    }
    match result {
        Ok(auto) => ok_line(id, &Auto { auto }),
        Err(err) => error_line(Some(id), err),
    }
}

/// Runs an `update_*` call. A check or an installation goes on after the
/// answer; the client follows it by the events.
fn answer_update<R: TunnelRunner>(
    service: &Service<R>,
    id: u64,
    request: UpdateRequest,
) -> Zeroizing<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Update {
        update: UpdateStatus,
    }
    let Some(updates) = service.updates.get() else {
        return error_line(Some(id), "this service does not look for updates");
    };
    match request {
        UpdateRequest::Status => {}
        UpdateRequest::Check => {
            let updates = Arc::clone(updates);
            tokio::spawn(async move { updates.check().await });
        }
        UpdateRequest::Install => {
            if !updates.status().can_install {
                return error_line(Some(id), "this service cannot install updates");
            }
            let updates = Arc::clone(updates);
            let usage = service.usage();
            tokio::spawn(async move { updates.install(&usage, true).await });
        }
        UpdateRequest::SetAutomatic(automatic) => {
            if let Err(err) = updates.set_automatic(automatic) {
                warn!(%err, "cannot save the setting of the updates");
                return error_line(Some(id), "the setting could not be saved");
            }
        }
    }
    ok_line(
        id,
        &Update {
            update: updates.status(),
        },
    )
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
