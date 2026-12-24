//! New versions of the client, found and installed by the service
//! (`ROADMAP.md` T-26.2, `docs/updates.md`).
//!
//! The service has the rights an installer needs, so on Windows it downloads
//! the MSI and installs it ([`Installer`]). By itself it does so only while
//! no tunnel runs and no app is open; otherwise the user presses a button in
//! the app (`update_install`). Where the service did not come with an
//! installer it only tells the app that there is a new version.
//!
//! The installer stops this service and starts the new one, or the old one
//! again after a failure. So a note in the folder of the updates says which
//! version is being installed, and the next service finds out how it went
//! ([`Updates::run`]). A version that failed is not installed by itself
//! again, unless the computer went off in the middle of it.
//!
//! Nothing here is trusted because of where it lies: a package is compared
//! with the signed SHA-256 right before the installer gets it, and the
//! folder belongs to the service alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, Instant};
use tracing::{info, warn};

use super::protocol::{State, UpdatePhase, UpdateProblem, UpdateStatus};
use super::store::replace_file;
use crate::update::fetch::{FetchError, Fetcher, PackageCheck};
use crate::update::manifest::{Manifest, Package, UpdateKey, Version, MAX_MANIFEST_LEN};
use crate::update::{self, UpdateError, UPDATE_KEYS, UPDATE_URL};

/// The note of the service about updates, in their folder.
const STATE_FILE: &str = "state.json";

/// Longest [`STATE_FILE`] that is read.
const MAX_STATE_LEN: u64 = 64 * 1024;

/// What the installer wrote about the last installation.
const LOG_FILE: &str = "install.log";

/// Folder of the downloaded packages, in the one of the updates. They keep the
/// names of the release: Windows Installer remembers the name, and a repair
/// with the same package under another one would fail (error 1316).
const PACKAGE_DIR: &str = "packages";

/// A package that is not complete yet. Not a name that a release can use
/// ([`Package::file_name`]).
const PARTIAL_FILE: &str = ".part";

/// Name of the update file in a [`Source::folder`].
const FOLDER_MANIFEST: &str = "clients-v1";

/// How often a condition that has no event is looked at again.
const POLL: Duration = Duration::from_millis(500);

/// A look at the computer that comes this many times later than it should:
/// the computer was asleep.
const SLEPT_TICKS: u32 = 10;

/// Installs packages on this computer. Every call blocks.
pub trait Installer: Send + Sync + 'static {
    /// Which package of an update file it installs.
    fn target(&self) -> &'static str;

    /// True if only administrators can change the folder of the app. The
    /// installer has more rights than the user and must not write where a
    /// user can lead it astray.
    fn is_safe(&self) -> bool;

    /// Version of the installed client; an error if none is installed, such
    /// as after an installation that was cut off.
    fn installed(&self) -> io::Result<Version>;

    /// True while the app runs: its files cannot be replaced.
    fn app_is_open(&self) -> bool;

    /// True while the app runs in the logon session `session`.
    fn app_is_open_in(&self, session: u32) -> bool;

    /// True while the system installs something.
    fn is_busy(&self) -> bool;

    /// Installs `package` and writes what happens to `log`. Usually this
    /// process is stopped before it returns.
    fn install(&self, package: &Path, log: &Path) -> Result<(), InstallError>;

    /// Opens the app for the user of the logon session `session`.
    fn open_app(&self, session: u32) -> io::Result<()>;

    /// Time since the system was started.
    fn uptime(&self) -> Duration;
}

/// Why a package was not installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// Another installation runs.
    Busy,
    /// It failed; the text is for the log.
    Failed(String),
}

/// Where new versions come from.
pub struct Source {
    origin: Origin,
    keys: Vec<UpdateKey>,
}

enum Origin {
    Web { fetcher: Fetcher, url: String },
    Folder(PathBuf),
}

impl Source {
    /// The releases of the project ([`UPDATE_URL`], [`UPDATE_KEYS`]).
    #[must_use]
    pub fn releases() -> Self {
        Self {
            origin: Origin::Web {
                fetcher: Fetcher::new(),
                url: UPDATE_URL.to_owned(),
            },
            keys: UPDATE_KEYS.to_vec(),
        }
    }

    /// A local folder with `clients-v1` and the packages, signed with `key`.
    /// For tests of the installed service.
    #[must_use]
    pub fn folder(dir: PathBuf, key: UpdateKey) -> Self {
        Self {
            origin: Origin::Folder(dir),
            keys: vec![key],
        }
    }

    async fn manifest(&self) -> Result<Manifest, UpdateError> {
        match &self.origin {
            Origin::Web { fetcher, url } => update::latest(fetcher, url, &self.keys).await,
            Origin::Folder(dir) => {
                let mut file = Vec::new();
                fs::File::open(dir.join(FOLDER_MANIFEST))
                    .and_then(|f| f.take(MAX_MANIFEST_LEN as u64 + 1).read_to_end(&mut file))
                    .map_err(|_| FetchError::Status(404))?;
                Ok(Manifest::open(&file, &self.keys)?)
            }
        }
    }

    /// Writes `package` to `out`; checked, as [`Fetcher::package`] does.
    async fn package(
        &self,
        package: &Package,
        out: &mut tokio::fs::File,
        progress: impl FnMut(u64),
    ) -> Result<(), FetchError> {
        match &self.origin {
            Origin::Web { fetcher, .. } => fetcher.package(package, out, progress).await,
            Origin::Folder(dir) => {
                let name = package.file_name().ok_or(FetchError::Status(404))?;
                let mut file = tokio::fs::File::open(dir.join(name))
                    .await
                    .map_err(|_| FetchError::Status(404))?;
                tokio::io::copy(&mut file, out)
                    .await
                    .map_err(FetchError::Write)?;
                // The caller checks the finished file again anyway.
                Ok(())
            }
        }
    }

    /// The pace that fits: a test of the installed service cannot wait for
    /// hours.
    fn timing(&self) -> Timing {
        match self.origin {
            Origin::Web { .. } => Timing::NORMAL,
            Origin::Folder(_) => Timing::TEST,
        }
    }
}

/// When the service does what by itself.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// From the start of the service to the first check.
    first_check: Duration,
    /// From a check to the next one.
    check_every: Duration,
    /// From a failed check or download to the next try.
    retry_after: Duration,
    /// How long no tunnel must run and no app be open before the service
    /// installs a version by itself. Somebody who closes the app may be about
    /// to turn the computer off.
    idle_for: Duration,
    /// How long an open app has to close after it is told to.
    close_within: Duration,
    /// How long the installer may take before the service goes on without it.
    install_within: Duration,
    /// How long the tunnel of before waits for the installer that started
    /// this service. Until it is back, traffic goes out unprotected.
    restore_within: Duration,
    /// How long the installer that started this service has to end.
    finish_within: Duration,
    /// How often all of this is looked at.
    tick: Duration,
}

impl Timing {
    const NORMAL: Self = Self {
        first_check: Duration::from_secs(2 * 60),
        check_every: Duration::from_secs(6 * 60 * 60),
        retry_after: Duration::from_secs(30 * 60),
        idle_for: Duration::from_secs(5 * 60),
        close_within: Duration::from_secs(20),
        install_within: Duration::from_secs(15 * 60),
        restore_within: Duration::from_secs(60),
        finish_within: Duration::from_secs(10 * 60),
        tick: Duration::from_secs(20),
    };

    const TEST: Self = Self {
        first_check: Duration::from_secs(1),
        check_every: Duration::from_secs(5),
        retry_after: Duration::from_secs(5),
        idle_for: Duration::from_secs(5),
        close_within: Duration::from_secs(5),
        tick: Duration::from_secs(1),
        ..Self::NORMAL
    };

    /// How long nobody has used the service: it was `idle`, and `passed`
    /// later it still is not in use. The clock goes on while the computer
    /// sleeps, but whoever wakes it is about to use it.
    fn idle_after(&self, idle: Duration, passed: Duration) -> Duration {
        if passed > self.tick * SLEPT_TICKS {
            Duration::ZERO
        } else {
            idle + passed
        }
    }
}

/// The clients connected to the service, with their logon session where
/// the system tells it.
#[derive(Debug, Default)]
pub(super) struct Clients {
    connected: Mutex<(u64, BTreeMap<u64, Option<u32>>)>,
}

impl Clients {
    /// Counts a client until the returned guard is dropped.
    pub(super) fn enter(self: &Arc<Self>, session: Option<u32>) -> ClientGuard {
        let mut connected = self.lock();
        let id = connected.0;
        connected.0 = id.wrapping_add(1);
        connected.1.insert(id, session);
        ClientGuard {
            clients: Arc::clone(self),
            id,
        }
    }

    fn lock(&self) -> MutexGuard<'_, (u64, BTreeMap<u64, Option<u32>>)> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn any(&self) -> bool {
        !self.lock().1.is_empty()
    }

    /// The logon sessions with a client.
    pub(super) fn sessions(&self) -> BTreeSet<u32> {
        self.lock().1.values().copied().flatten().collect()
    }
}

/// One connected client.
#[derive(Debug)]
pub(super) struct ClientGuard {
    clients: Arc<Clients>,
    id: u64,
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.clients.lock().1.remove(&self.id);
    }
}

/// Who uses the service right now.
#[derive(Clone)]
pub(super) struct Usage {
    pub(super) state: watch::Receiver<State>,
    pub(super) clients: Arc<Clients>,
}

impl Usage {
    /// No tunnel and nobody connected.
    fn is_idle(&self) -> bool {
        matches!(*self.state.borrow(), State::Down | State::Error { .. }) && !self.clients.any()
    }
}

/// What must outlive the service: the user's setting and the installation
/// that replaces the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    automatic: bool,
    attempt: Option<Attempt>,
    /// The version whose installation failed.
    failed: Option<String>,
    /// The version whose installation was cut off when the system went down.
    /// That is no fault of the version, but only once.
    interrupted: Option<String>,
}

impl Default for Saved {
    fn default() -> Self {
        Self {
            automatic: true,
            attempt: None,
            failed: None,
            interrupted: None,
        }
    }
}

/// An installation that has started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Attempt {
    version: String,
    /// The logon sessions where the app was open.
    #[serde(default)]
    sessions: BTreeSet<u32>,
    /// [`Installer::uptime`] when it started: a shorter one later means that
    /// the system was started again.
    #[serde(default)]
    uptime_ms: u64,
}

/// The updater of the service.
pub struct Updates {
    source: Source,
    installer: Option<Arc<dyn Installer>>,
    dir: PathBuf,
    timing: Timing,
    saved: Mutex<Saved>,
    /// The newest release, if it is newer than the installed version.
    found: Mutex<Option<Manifest>>,
    status: watch::Sender<UpdateStatus>,
    /// Held by the one check, download or installation at a time.
    working: tokio::sync::Mutex<()>,
    /// The user wants the new version now.
    asked: AtomicBool,
    /// An installer is at work, even if nobody waits for it any more.
    installing: Arc<AtomicBool>,
}

impl Updates {
    /// An updater that keeps its files in `dir`, which must exist and which
    /// only the service may change. Without an `installer` it only looks for
    /// new versions.
    #[must_use]
    pub fn new(source: Source, installer: Option<Box<dyn Installer>>, dir: PathBuf) -> Self {
        let saved = read_saved(&dir.join(STATE_FILE));
        let timing = source.timing();
        let updates = Self {
            source,
            installer: installer.map(Arc::from),
            timing,
            status: watch::Sender::new(UpdateStatus {
                installed: String::new(),
                available: None,
                servers_first: false,
                automatic: saved.automatic,
                can_install: false,
                ready: false,
                phase: UpdatePhase::Idle,
                progress: None,
                checked_ms: None,
                problem: None,
            }),
            saved: Mutex::new(saved),
            found: Mutex::new(None),
            dir,
            working: tokio::sync::Mutex::new(()),
            asked: AtomicBool::new(false),
            installing: Arc::default(),
        };
        let installed = updates.installed().to_string();
        updates.show(|status| {
            status.installed = installed;
            status.can_install = updates.can_install();
        });
        updates
    }

    /// What is known now.
    #[must_use]
    pub fn status(&self) -> UpdateStatus {
        self.status.borrow().clone()
    }

    /// Changes of [`Updates::status`] from now on.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<UpdateStatus> {
        self.status.subscribe()
    }

    /// Turns the checks and installations that nobody asked for on or off.
    ///
    /// # Errors
    ///
    /// The setting could not be saved; it stays as it was.
    pub fn set_automatic(&self, automatic: bool) -> io::Result<()> {
        self.save(|saved| saved.automatic = automatic)?;
        self.show(|status| status.automatic = automatic);
        Ok(())
    }

    /// Looks for a new version, unless something is going on already.
    pub async fn check(&self) -> Result<(), UpdateProblem> {
        let Ok(_working) = self.working.try_lock() else {
            return Ok(());
        };
        let result = self.look().await;
        self.end(result);
        result
    }

    /// Brings back the tunnel of before with `restore` and finds out how the
    /// installation went that started this service. Then looks for new
    /// versions and installs them, for as long as the setting allows it. Runs
    /// until it is dropped.
    pub(super) async fn run(
        self: Arc<Self>,
        usage: Usage,
        restore: impl Future<Output = ()> + Send,
    ) {
        self.finish_attempt(restore).await;
        let start = Instant::now();
        let mut next_check = start + self.timing.first_check;
        let mut next_download = start;
        let mut idle = Duration::ZERO;
        loop {
            let last = Instant::now();
            sleep(self.timing.tick).await;
            let now = Instant::now();
            self.show_can_install();
            if !self.saved().automatic {
                // Turned on again, it looks at once.
                (next_check, next_download, idle) = (now, now, Duration::ZERO);
                continue;
            }
            // The pause begins when a check or a download has ended, however
            // long it took.
            if now >= next_check {
                let pause = match self.check().await {
                    Ok(()) => self.timing.check_every,
                    Err(_) => self.timing.retry_after,
                };
                next_check = Instant::now() + pause;
            }
            let Some((version, package)) = self.wanted_by_itself() else {
                idle = Duration::ZERO;
                continue;
            };
            if !self.status().ready {
                if now >= next_download && self.download(version, &package).await.is_err() {
                    next_download = Instant::now() + self.timing.retry_after;
                }
                continue;
            }
            if !self.is_unused(&usage) {
                idle = Duration::ZERO;
                continue;
            }
            idle = self.timing.idle_after(idle, now.duration_since(last));
            if idle >= self.timing.idle_for {
                self.install(&usage, false).await;
                idle = Duration::ZERO;
            }
        }
    }

    /// Checks once more, downloads what is missing and installs the new
    /// version. `asked`: a user wants it now, so the app is told to close and
    /// the tunnel may be up (the new service brings it back). Otherwise it
    /// happens only while nobody uses the service.
    pub(super) async fn install(&self, usage: &Usage, asked: bool) {
        // A second press of the button is not a second installation.
        if asked && self.asked.swap(true, Ordering::AcqRel) {
            return;
        }
        // The download that runs by itself is what the user waits for.
        let working = self.working.lock().await;
        let result = self.try_install(usage, asked).await;
        if let Err(problem) = result {
            warn!(?problem, "the new version was not installed");
        }
        self.end(result);
        drop(working);
        if asked {
            self.asked.store(false, Ordering::Release);
        }
    }

    async fn try_install(&self, usage: &Usage, asked: bool) -> Result<(), UpdateProblem> {
        let Some(installer) = self.installer.clone() else {
            return Ok(());
        };
        // The release may have been withdrawn since the last check. Without a
        // connection the signature of what is here still holds.
        let looked = self.look().await;
        if !matches!(looked, Ok(()) | Err(UpdateProblem::Network)) {
            return looked;
        }
        let wanted = if asked {
            self.wanted(installer.as_ref())
        } else {
            self.wanted_by_itself()
        };
        let Some((version, package)) = wanted else {
            // Nothing newer, or nothing for this system, as far as is known.
            return looked;
        };
        let path = self.fetch(version, &package).await?;
        if installer.is_busy() || self.installing.load(Ordering::Acquire) {
            return Err(UpdateProblem::Busy);
        }

        if !asked && !self.is_unused(usage) {
            return Ok(());
        }
        let mut sessions = usage.clients.sessions();
        self.show(|status| status.phase = UpdatePhase::Installing);
        let closed = self
            .wait_for_the_app(installer.as_ref(), usage, &mut sessions)
            .await;
        // From here on a restart of the service counts as an installation
        // that ended.
        let ready = closed.and_then(|()| {
            self.save(|saved| {
                saved.attempt = Some(Attempt {
                    version: version.to_string(),
                    sessions: sessions.clone(),
                    uptime_ms: uptime_ms(installer.as_ref()),
                });
            })
            .map_err(|_| UpdateProblem::Disk)
        });
        if let Err(problem) = ready {
            open_apps(installer.as_ref(), &sessions);
            return Err(problem);
        }
        info!(%version, asked, "starting the installer; it restarts this service");
        let result = self.run_installer(&installer, path, usage).await;
        // Still here: the installer did not get to the service.
        let problem = match &result {
            Ok(()) => None,
            Err(InstallError::Busy) => Some(UpdateProblem::Busy),
            Err(InstallError::Failed(reason)) => {
                warn!(%version, %reason, "the installer failed");
                Some(UpdateProblem::Install)
            }
        };
        self.conclude(problem)
    }

    /// Runs the installer on a thread of its own: a runtime that is shut
    /// down waits for its blocking threads, and the installer waits for this
    /// service to stop.
    ///
    /// An installer that does not end is left alone; as long as it is there,
    /// no other one is started.
    async fn run_installer(
        &self,
        installer: &Arc<dyn Installer>,
        package: PathBuf,
        usage: &Usage,
    ) -> Result<(), InstallError> {
        let (done, mut result) = oneshot::channel();
        let installer = Arc::clone(installer);
        let log = self.dir.join(LOG_FILE);
        let installing = Arc::clone(&self.installing);
        installing.store(true, Ordering::Release);
        let thread = std::thread::Builder::new()
            .name("alpha-update".into())
            .spawn(move || {
                let result = installer.install(&package, &log);
                installing.store(false, Ordering::Release);
                let _ = done.send(result);
            });
        if let Err(err) = thread {
            self.installing.store(false, Ordering::Release);
            return Err(InstallError::Failed(err.to_string()));
        }
        let deadline = Instant::now() + self.timing.install_within;
        loop {
            tokio::select! {
                result = &mut result => {
                    return result
                        .unwrap_or_else(|_| Err(InstallError::Failed("its thread ended".into())));
                }
                () = sleep(POLL) => {}
            }
            // An app that is opened only now closes as well.
            self.note_sessions(usage);
            if Instant::now() >= deadline {
                return Err(InstallError::Failed("it does not come to an end".into()));
            }
        }
    }

    /// Adds the logon sessions of the clients connected now to those where
    /// the app is opened after the installation.
    fn note_sessions(&self, usage: &Usage) {
        let open = usage.clients.sessions();
        let noted = self.saved().attempt;
        if noted.is_none_or(|attempt| open.is_subset(&attempt.sessions)) {
            return;
        }
        let saved = self.save(|saved| {
            if let Some(attempt) = &mut saved.attempt {
                attempt.sessions.extend(open);
            }
        });
        if let Err(err) = saved {
            warn!(%err, "cannot note where the app is open");
        }
    }

    /// Waits until the installer that started this service, if one did, has
    /// ended. Then runs `restore` and notes what became of the installation.
    async fn finish_attempt(&self, restore: impl Future<Output = ()>) {
        if self.saved().attempt.is_none() {
            // Somebody may have started the installer by hand.
            self.installer_ends(self.timing.restore_within).await;
            restore.await;
            self.show_installed();
            return;
        }
        let _working = self.working.lock().await;
        self.show(|status| status.phase = UpdatePhase::Finishing);
        self.installer_ends(self.timing.restore_within).await;
        restore.await;
        self.installer_ends(self.timing.finish_within).await;
        let result = self.conclude(None);
        self.end(result);
    }

    /// Waits until the system installs nothing, but not longer than `limit`.
    async fn installer_ends(&self, limit: Duration) {
        if let Some(installer) = &self.installer {
            let deadline = Instant::now() + limit;
            while installer.is_busy() && Instant::now() < deadline {
                sleep(POLL).await;
            }
        }
    }

    /// The installer has ended: compares the installed version with the one
    /// that was to be installed and opens the apps that it closed.
    /// `problem` is what the installer said, if this service heard it.
    fn conclude(&self, problem: Option<UpdateProblem>) -> Result<(), UpdateProblem> {
        let Some(attempt) = self.saved().attempt else {
            return Ok(());
        };
        let wanted = attempt.version.parse::<Version>().ok();
        // No version at all is no success: the old one may be gone already.
        let listed = self.listed();
        let done = matches!((&listed, wanted), (Ok(listed), Some(wanted)) if *listed >= wanted);
        self.show_installed();
        let restarted = self
            .installer
            .as_ref()
            .is_some_and(|i| uptime_ms(i.as_ref()) < attempt.uptime_ms);
        let interrupted = restarted && self.saved().interrupted.as_ref() != Some(&attempt.version);
        let result = if done {
            info!(version = %attempt.version, "the new version is installed");
            if wanted.is_some_and(|wanted| Version::current() < wanted) {
                warn!("this service is still the old one: Windows replaces it when it restarts");
            }
            Ok(())
        } else {
            let problem = problem.unwrap_or(UpdateProblem::Install);
            warn!(
                version = %attempt.version, ?listed, ?problem, interrupted,
                "the new version is not installed; {LOG_FILE} has the details"
            );
            Err(problem)
        };
        let saved = self.save(|saved| {
            saved.attempt = None;
            match result {
                Ok(()) => (saved.failed, saved.interrupted) = (None, None),
                // Tried again as soon as the other installation is over.
                Err(UpdateProblem::Busy) => {}
                Err(_) if interrupted => saved.interrupted = Some(attempt.version.clone()),
                Err(_) => saved.failed = Some(attempt.version.clone()),
            }
        });
        if let Err(err) = saved {
            warn!(%err, "cannot note how the installation went");
        }
        if done {
            self.forget();
            self.clean(None);
        } else {
            // This service may not have looked for new versions yet.
            self.show_can_install();
            self.show(|status| {
                status.available.get_or_insert(attempt.version);
            });
        }
        // After a restart of the system other people may be logged on.
        if let Some(installer) = self.installer.as_ref().filter(|_| !restarted) {
            open_apps(installer.as_ref(), &attempt.sessions);
        }
        result
    }

    /// Waits until the app is closed, so that its files can be replaced.
    /// Adds the logon sessions where it was open to `sessions`.
    async fn wait_for_the_app(
        &self,
        installer: &dyn Installer,
        usage: &Usage,
        sessions: &mut BTreeSet<u32>,
    ) -> Result<(), UpdateProblem> {
        let deadline = Instant::now() + self.timing.close_within;
        loop {
            let open = installer.app_is_open();
            sessions.extend(usage.clients.sessions());
            if !open && !usage.clients.any() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                // Another program that is connected is no obstacle.
                return if open {
                    Err(UpdateProblem::AppOpen)
                } else {
                    Ok(())
                };
            }
            sleep(POLL).await;
        }
    }

    /// Asks for the newest version and notes it.
    async fn look(&self) -> Result<(), UpdateProblem> {
        self.show(|status| {
            status.phase = UpdatePhase::Checking;
            status.problem = None;
        });
        match self.source.manifest().await {
            Ok(manifest) => {
                let installed = self.show_installed();
                let newer = Some(manifest).filter(|m| m.version > installed);
                self.note(newer);
                self.show(|status| status.checked_ms = now_ms());
                Ok(())
            }
            Err(err) => {
                let problem = problem_of(&err);
                info!(%err, "cannot check for a new version");
                if problem != UpdateProblem::Network {
                    // Withdrawn, or not what the developers signed.
                    self.forget();
                }
                Err(problem)
            }
        }
    }

    /// Keeps `newer` as the version to install and drops the packages of
    /// other versions.
    fn note(&self, newer: Option<Manifest>) {
        let version = newer.as_ref().map(|m| m.version);
        let servers_first = newer.as_ref().is_some_and(|m| !m.automatic);
        let package = match (&self.installer, &newer) {
            (Some(installer), Some(m)) => m.packages.get(installer.target()),
            _ => None,
        };
        let can_install = self.can_install() && (newer.is_none() || package.is_some());
        let keep = package.and_then(Package::file_name).map(str::to_owned);
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        // A release may be signed again with other packages.
        let same = *found == newer;
        *found = newer;
        drop(found);
        self.show(|status| {
            status.available = version.map(|v| v.to_string());
            status.servers_first = servers_first;
            status.can_install = can_install;
            status.ready &= same;
        });
        self.clean(keep.as_deref());
    }

    /// Forgets the version that the last check found.
    fn forget(&self) {
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let can_install = self.can_install();
        self.show(|status| {
            status.available = None;
            status.servers_first = false;
            status.can_install = can_install;
            status.ready = false;
        });
    }

    /// This service may install versions, not only tell about them. Asked
    /// anew every time: a service that starts in the course of an
    /// installation cannot tell yet where the app is.
    fn can_install(&self) -> bool {
        self.installer.as_ref().is_some_and(|i| i.is_safe())
    }

    /// Shows [`Updates::can_install`] until a version is found; then
    /// [`Updates::note`] knows more.
    fn show_can_install(&self) {
        let can_install = self.can_install();
        self.show(|status| {
            if status.available.is_none() {
                status.can_install = can_install;
            }
        });
    }

    /// The new version and its package for `installer`, if it may install it.
    fn wanted(&self, installer: &dyn Installer) -> Option<(Version, Package)> {
        if !installer.is_safe() {
            return None;
        }
        let found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        let manifest = found.as_ref()?;
        let package = manifest.update_for(installer.target(), self.installed())?;
        Some((manifest.version, package.clone()))
    }

    /// [`Updates::wanted`] if the service may install it without being
    /// asked: the setting and the release allow it, and it has not failed.
    fn wanted_by_itself(&self) -> Option<(Version, Package)> {
        let (version, package) = self.wanted(self.installer.as_deref()?)?;
        let allowed = self
            .found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|m| m.automatic);
        let saved = self.saved();
        let failed = saved.failed.is_some_and(|v| v == version.to_string());
        (allowed && saved.automatic && !failed).then_some((version, package))
    }

    /// Nobody would notice an installation.
    fn is_unused(&self, usage: &Usage) -> bool {
        usage.is_idle() && !self.installer.as_ref().is_some_and(|i| i.app_is_open())
    }

    async fn download(&self, version: Version, package: &Package) -> Result<(), UpdateProblem> {
        let Ok(_working) = self.working.try_lock() else {
            return Ok(());
        };
        let result = self.fetch(version, package).await.map(|_| ());
        self.end(result);
        result
    }

    /// Path of the package on the disk, complete and checked; downloads it
    /// if it is not there.
    async fn fetch(&self, version: Version, package: &Package) -> Result<PathBuf, UpdateProblem> {
        let dir = self.dir.join(PACKAGE_DIR);
        let name = package.file_name().ok_or(UpdateProblem::Refused)?;
        // With the rights of the folder above it.
        fs::create_dir_all(&dir).map_err(|_| UpdateProblem::Disk)?;
        let path = dir.join(name);
        if check_file(&path, package).await.is_ok() {
            self.show(|status| status.ready = true);
            return Ok(path);
        }
        self.show(|status| {
            status.phase = UpdatePhase::Downloading;
            status.progress = Some(0);
            status.ready = false;
        });
        let partial = dir.join(PARTIAL_FILE);
        let result = self.save_package(package, &partial).await;
        let result = match result {
            Ok(()) => check_file(&partial, package)
                .await
                .and_then(|()| fs::rename(&partial, &path).map_err(FetchError::Write)),
            failed => failed,
        };
        self.show(|status| status.progress = None);
        match result {
            Ok(()) => {
                info!(%version, "the new version is downloaded");
                self.show(|status| status.ready = true);
                Ok(path)
            }
            Err(err) => {
                warn!(%version, %err, "cannot download the new version");
                let _ = fs::remove_file(&partial);
                Err(problem_of_fetch(&err))
            }
        }
    }

    async fn save_package(&self, package: &Package, to: &Path) -> Result<(), FetchError> {
        let mut file = tokio::fs::File::create(to)
            .await
            .map_err(FetchError::Write)?;
        let size = package.size.max(1);
        self.source
            .package(package, &mut file, |done| {
                let percent = u8::try_from(done.saturating_mul(100) / size).unwrap_or(100);
                self.show(|status| status.progress = Some(percent.min(100)));
            })
            .await?;
        file.sync_all().await.map_err(FetchError::Write)
    }

    /// Deletes downloaded packages, except the one named `keep`.
    fn clean(&self, keep: Option<&str>) {
        let Ok(entries) = fs::read_dir(self.dir.join(PACKAGE_DIR)) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            if keep.is_none_or(|keep| entry.file_name() != keep) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Version of the installed client, as the system lists it.
    fn listed(&self) -> io::Result<Version> {
        self.installer
            .as_ref()
            .map_or_else(|| Ok(Version::current()), |i| i.installed())
    }

    /// [`Updates::listed`], or the version of this service, which came with
    /// the client.
    fn installed(&self) -> Version {
        self.listed().unwrap_or_else(|err| {
            warn!(%err, "cannot tell the installed version, taking the one of the service");
            Version::current()
        })
    }

    fn show_installed(&self) -> Version {
        let installed = self.installed();
        self.show(|status| status.installed = installed.to_string());
        installed
    }

    /// The step is over. As long as the version that failed is the newest
    /// one, the app keeps saying so.
    fn end(&self, result: Result<(), UpdateProblem>) {
        let failed = self.saved().failed;
        self.show(|status| {
            status.phase = UpdatePhase::Idle;
            status.progress = None;
            status.problem = result.err().or_else(|| {
                (failed.is_some() && failed == status.available).then_some(UpdateProblem::Install)
            });
        });
    }

    /// Changes the status and tells those who watch it, if it is another one.
    fn show(&self, change: impl FnOnce(&mut UpdateStatus)) {
        self.status.send_if_modified(|status| {
            let before = status.clone();
            change(status);
            *status != before
        });
    }

    fn saved(&self) -> Saved {
        self.saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes what is saved, on the disk first.
    fn save(&self, change: impl FnOnce(&mut Saved)) -> io::Result<()> {
        let mut saved = self.saved.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = saved.clone();
        change(&mut next);
        replace_file(&self.dir.join(STATE_FILE), &serde_json::to_vec(&next)?)?;
        *saved = next;
        Ok(())
    }
}

fn uptime_ms(installer: &dyn Installer) -> u64 {
    u64::try_from(installer.uptime().as_millis()).unwrap_or(u64::MAX)
}

/// Opens the app again in those of `sessions` where it does not run now. A
/// client of the service says nothing about that: it may be another program.
fn open_apps(installer: &dyn Installer, sessions: &BTreeSet<u32>) {
    for &session in sessions {
        if installer.app_is_open_in(session) {
            continue;
        }
        if let Err(err) = installer.open_app(session) {
            warn!(session, %err, "cannot open the app again");
        }
    }
}

/// Reads [`STATE_FILE`]; the defaults if there is none or it is damaged.
fn read_saved(path: &Path) -> Saved {
    let mut text = Vec::new();
    let read = fs::File::open(path).and_then(|f| f.take(MAX_STATE_LEN).read_to_end(&mut text));
    match read {
        Ok(_) => serde_json::from_slice(&text).unwrap_or_else(|err| {
            warn!(%err, "the note about updates is damaged, starting over");
            Saved::default()
        }),
        Err(_) => Saved::default(),
    }
}

/// Compares the file at `path` with the signed length and SHA-256.
async fn check_file(path: &Path, package: &Package) -> Result<(), FetchError> {
    let (path, package) = (path.to_owned(), package.clone());
    tokio::task::spawn_blocking(move || {
        let mut file = fs::File::open(path).map_err(FetchError::Write)?;
        let mut check = PackageCheck::new(&package);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let len = file.read(&mut buf).map_err(FetchError::Write)?;
            if len == 0 {
                return check.finish();
            }
            check.update(buf.get(..len).unwrap_or_default())?;
        }
    })
    .await
    .unwrap_or_else(|err| Err(FetchError::Write(io::Error::other(err))))
}

/// What the user hears about `err`; also for the Android app.
#[must_use]
pub fn problem_of(err: &UpdateError) -> UpdateProblem {
    match err {
        UpdateError::Fetch(err) => problem_of_fetch(err),
        UpdateError::Manifest(_) => UpdateProblem::Refused,
    }
}

fn problem_of_fetch(err: &FetchError) -> UpdateProblem {
    match err {
        FetchError::Network(_) => UpdateProblem::Network,
        FetchError::Status(404 | 410) => UpdateProblem::Missing,
        // Such as 503: the server has trouble, the release is still there.
        FetchError::Status(_) => UpdateProblem::Network,
        FetchError::Length | FetchError::Hash => UpdateProblem::Refused,
        FetchError::Write(_) => UpdateProblem::Disk,
    }
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

#[cfg(test)]
mod tests;
