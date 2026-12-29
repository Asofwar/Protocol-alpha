//! The tunnel switched by the network (`ROADMAP.md` T-28.2): the rules of
//! [`crate::service::rules`] on the network that a [`NetworkReader`] sees.
//!
//! The rules and the profiles they may start are in one file next to the
//! journal, which only the service account can read: the service must
//! know them without the app.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, Mutex, MutexGuard};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use super::super::protocol::{AutoConfig, AutoNetwork, AutoStatus, State, MAX_LINE};
use super::super::rules::{Action, Engine, Network};
use super::super::store::{read_limited, replace_file, StoreError};
use super::{Service, TunnelRunner};

/// Reads the network the computer uses now, `None` without one. May block
/// for a moment.
pub type NetworkReader = Box<dyn Fn() -> io::Result<Option<Network>> + Send + Sync>;

/// File of the rules in the directory of the store. Not a profile: it has no
/// suffix.
const RULES_FILE: &str = "auto";

/// How often the network is read. A change counts once two readings in a row
/// agree: moving to another Wi-Fi takes several steps.
const PERIOD: Duration = Duration::from_secs(2);

pub(super) struct Auto {
    reader: Arc<NetworkReader>,
    period: Duration,
    file: PathBuf,
    started: Instant,
    /// Locked before the slot of the tunnel and held while the tunnel
    /// changes, so that the rules and the user take turns.
    state: Mutex<AutoState>,
    status: watch::Sender<AutoStatus>,
}

#[derive(Default)]
pub(super) struct AutoState {
    engine: Engine,
    config: AutoConfig,
    /// The last reading, if it was not acted on.
    seen: Option<Option<Network>>,
}

impl Auto {
    pub(super) fn new(reader: NetworkReader, period: Option<Duration>, file: PathBuf) -> Self {
        Self {
            reader: Arc::new(reader),
            period: period.unwrap_or(PERIOD),
            file,
            started: Instant::now(),
            state: Mutex::default(),
            status: watch::Sender::new(AutoStatus::default()),
        }
    }

    pub(super) fn status(&self) -> AutoStatus {
        self.status.borrow().clone()
    }

    pub(super) fn watch(&self) -> watch::Receiver<AutoStatus> {
        self.status.subscribe()
    }

    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    fn publish(&self, state: &AutoState) {
        let (network, ssid) = match state.engine.network() {
            None => (None, None),
            Some(Network::Ethernet) => (Some(AutoNetwork::Ethernet), None),
            Some(Network::Wifi { ssid, .. }) => (Some(AutoNetwork::Wifi), ssid.clone()),
        };
        let next = AutoStatus {
            enabled: state.engine.rules().enabled,
            held: state.engine.is_held(),
            network,
            ssid,
        };
        self.status.send_if_modified(|current| {
            let changed = *current != next;
            *current = next;
            changed
        });
    }

    /// The rules of before a restart.
    async fn load(&self) {
        let raw = match read_limited(&self.file, MAX_LINE) {
            Ok(raw) => raw,
            Err(StoreError::NotFound) => return,
            Err(err) => {
                warn!(%err, "cannot read the rules of the tunnel by network");
                return;
            }
        };
        let mut state = self.state.lock().await;
        // A client may have been faster.
        if state.config != AutoConfig::default() {
            return;
        }
        match AutoConfig::parse(&raw) {
            Ok(config) => {
                // The network is not known yet, so nothing is due.
                let _ = state.engine.rules_changed(self.now(), config.rules.clone());
                state.config = config;
                self.publish(&state);
            }
            Err(err) => warn!(%err, "the rules of the tunnel by network are damaged"),
        }
    }
}

impl<R: TunnelRunner> Service<R> {
    /// The same service with a tunnel that follows the network seen by
    /// `reader`, once [`Service::resume`] runs. Without it the service
    /// refuses the `auto_*` calls. The first call counts.
    #[must_use]
    pub fn with_networks(self: Arc<Self>, reader: NetworkReader) -> Arc<Self> {
        self.with_networks_every(reader, None)
    }

    pub(super) fn with_networks_every(
        self: Arc<Self>,
        reader: NetworkReader,
        period: Option<Duration>,
    ) -> Arc<Self> {
        let file = self.store.dir().join(RULES_FILE);
        let _ = self.auto.set(Auto::new(reader, period, file));
        self
    }

    /// Follows the network until the future is dropped.
    pub(super) async fn follow_network(self: Arc<Self>) {
        let Some(auto) = self.auto.get() else {
            return;
        };
        auto.load().await;
        let mut ticks = tokio::time::interval(auto.period);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let reader = Arc::clone(&auto.reader);
            match tokio::task::spawn_blocking(move || reader()).await {
                Ok(Ok(network)) => {
                    // On a task of its own: a stop that has begun is
                    // finished even if this future is dropped.
                    let service = Arc::clone(&self);
                    let _ = tokio::spawn(async move { service.see(network).await }).await;
                }
                Ok(Err(err)) => debug!(%err, "cannot read the network"),
                Err(err) => warn!(%err, "reading the network panicked"),
            }
        }
    }

    /// Takes one reading of the network and does what the rules want.
    pub(super) async fn see(&self, network: Option<Network>) {
        let Some(auto) = self.auto.get() else {
            return;
        };
        let mut state = auto.state.lock().await;
        state.engine.set_running(match self.state() {
            State::Connecting { name } | State::Up { name, .. } => Some(name),
            State::Down | State::Error { .. } => None,
        });
        let action = if !state.engine.is_news(&network) {
            state.seen = None;
            state.engine.poll(auto.now())
        } else if state.seen.as_ref() == Some(&network) {
            state.seen = None;
            state.engine.network_changed(auto.now(), network)
        } else {
            // A timer or retry still belongs to the previous network.
            state.seen = Some(network);
            return;
        };
        self.obey(&mut state, action).await;
        auto.publish(&state);
    }

    async fn obey(&self, state: &mut AutoState, action: Option<Action>) {
        let result = match action {
            None => return,
            Some(Action::Stop) => {
                info!("the rules stop the tunnel on this network");
                self.stop_tunnel(true).await
            }
            Some(Action::Start(id)) => {
                let Some(tunnel) = state.config.tunnel(&id) else {
                    return;
                };
                let (name, profile) = (tunnel.name.clone(), tunnel.profile.clone());
                info!(%name, "the rules start the tunnel on this network");
                // Like one of before a restart, it tries again when it
                // fails: a network that has just appeared may not work yet.
                self.start_tunnel(name, profile, true).await
            }
        };
        if let Err(err) = result {
            warn!(%err, "the rules could not switch the tunnel");
            state.engine.failed();
        }
    }

    /// Locks the rules out while the user starts or stops a tunnel.
    pub(super) async fn hold_rules(&self) -> Option<MutexGuard<'_, AutoState>> {
        match self.auto.get() {
            Some(auto) => Some(auto.state.lock().await),
            None => None,
        }
    }

    /// The user started `running` by hand, or stopped the tunnel.
    pub(super) fn note_manual(
        &self,
        state: Option<MutexGuard<'_, AutoState>>,
        running: Option<String>,
    ) {
        if let (Some(auto), Some(mut state)) = (self.auto.get(), state) {
            state.engine.manual(running);
            auto.publish(&state);
        }
    }

    /// Puts new rules in force, keeps them in `raw` for the next start and
    /// acts on them.
    pub(super) async fn set_auto(
        &self,
        config: AutoConfig,
        raw: Zeroizing<Vec<u8>>,
    ) -> Result<AutoStatus, &'static str> {
        let auto = self.auto.get().ok_or(NO_AUTO)?;
        let mut state = auto.state.lock().await;
        if let Err(err) = replace_file(&auto.file, &raw) {
            warn!(%err, "cannot save the rules of the tunnel by network");
            return Err("the settings could not be saved");
        }
        let action = state.engine.rules_changed(auto.now(), config.rules.clone());
        state.config = config;
        if state.seen.is_some() {
            // The engine assumes its action succeeded. Recheck against the
            // actual tunnel once the network settles, even after further edits.
            state.engine.failed();
        } else {
            self.obey(&mut state, action).await;
        }
        auto.publish(&state);
        Ok(auto.status())
    }
}

/// The answer to `auto_*` where the service cannot tell the networks apart.
pub(super) const NO_AUTO: &str = "this service does not follow the network";
