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
//! again.
//!
//! Nothing here is trusted because of where it lies: a package is compared
//! with the signed SHA-256 right before the installer gets it, and the
//! folder belongs to the service alone.

use std::collections::BTreeMap;
use std::fs;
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

/// Start of the names of downloaded packages.
const PACKAGE_PREFIX: &str = "update-";

/// A package that is not complete yet.
const PARTIAL_FILE: &str = "update.part";

/// Name of the update file in a [`Source::folder`].
const FOLDER_MANIFEST: &str = "clients-v1";

/// How often a condition that has no event is looked at again.
const POLL: Duration = Duration::from_millis(500);

/// Installs packages on this computer. Every call blocks.
pub trait Installer: Send + Sync + 'static {
    /// Which package of an update file it installs.
    fn target(&self) -> &'static str;

    /// End of a package's file name, with the dot.
    fn suffix(&self) -> &'static str;

    /// Version of the installed client.
    fn installed(&self) -> io::Result<Version>;

    /// True while the app runs: its files cannot be replaced.
    fn app_is_open(&self) -> bool;

    /// True while the system installs something.
    fn is_busy(&self) -> bool;

    /// Installs `package` and writes what happens to `log`. Usually this
    /// process is stopped before it returns.
    fn install(&self, package: &Path, log: &Path) -> Result<(), InstallError>;

    /// Opens the app for the user of the logon session `session`.
    fn open_app(&self, session: u32) -> io::Result<()>;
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

    /// The logon sessions with a client, each once.
    pub(super) fn sessions(&self) -> Vec<u32> {
        let mut sessions: Vec<u32> = self.lock().1.values().copied().flatten().collect();
        sessions.sort_unstable();
        sessions.dedup();
        sessions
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
}

impl Default for Saved {
    fn default() -> Self {
        Self {
            automatic: true,
            attempt: None,
            failed: None,
        }
    }
}

/// An installation that has started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Attempt {
    version: String,
    /// The logon sessions where the app was open.
    #[serde(default)]
    sessions: Vec<u32>,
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
        };
        let installed = updates.installed().to_string();
        updates.show(|status| {
            status.installed = installed;
            status.can_install = updates.installer.is_some();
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

    /// Finds out how the installation went that started this service, then
    /// looks for new versions and installs them, for as long as the setting
    /// allows it. Runs until it is dropped.
    pub(super) async fn run(self: Arc<Self>, usage: Usage) {
        self.finish_attempt().await;
        let start = Instant::now();
        let mut next_check = start + self.timing.first_check;
        let mut next_download = start;
        let mut idle_since = None;
        loop {
            sleep(self.timing.tick).await;
            let now = Instant::now();
            if !self.saved().automatic {
                // Turned on again, it looks at once.
                (next_check, next_download, idle_since) = (now, now, None);
                continue;
            }
            if now >= next_check {
                next_check = match self.check().await {
                    Ok(()) => now + self.timing.check_every,
                    Err(_) => now + self.timing.retry_after,
                };
            }
            let Some((version, package)) = self.wanted_by_itself() else {
                idle_since = None;
                continue;
            };
            if !self.status().ready {
                if now >= next_download && self.download(version, &package).await.is_err() {
                    next_download = now + self.timing.retry_after;
                }
                continue;
            }
            if !self.is_unused(&usage) {
                idle_since = None;
                continue;
            }
            if now.duration_since(*idle_since.get_or_insert(now)) >= self.timing.idle_for {
                self.install(&usage, false).await;
                idle_since = None;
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
        match self.look().await {
            Err(UpdateProblem::Network) | Ok(()) => {}
            Err(problem) => return Err(problem),
        }
        let wanted = if asked {
            self.wanted(installer.as_ref())
        } else {
            self.wanted_by_itself()
        };
        let Some((version, package)) = wanted else {
            // Nothing newer, or nothing for this system.
            return Ok(());
        };
        let path = self.fetch(version, &package).await?;
        if installer.is_busy() {
            return Err(UpdateProblem::Busy);
        }

        if !asked && !self.is_unused(usage) {
            return Ok(());
        }
        let sessions = usage.clients.sessions();
        self.show(|status| status.phase = UpdatePhase::Installing);
        let ready = match self.wait_for_the_app(installer.as_ref(), usage).await {
            // From here on a restart of the service counts as an
            // installation that ended.
            Ok(()) => self
                .save(|saved| {
                    saved.attempt = Some(Attempt {
                        version: version.to_string(),
                        sessions: sessions.clone(),
                    });
                })
                .map_err(|_| UpdateProblem::Disk),
            Err(problem) => Err(problem),
        };
        if let Err(problem) = ready {
            let open = usage.clients.sessions();
            let closed: Vec<u32> = sessions.into_iter().filter(|s| !open.contains(s)).collect();
            open_apps(installer.as_ref(), &closed);
            return Err(problem);
        }
        info!(%version, asked, "starting the installer; it restarts this service");
        let result = self.run_installer(&installer, path).await;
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
    async fn run_installer(
        &self,
        installer: &Arc<dyn Installer>,
        package: PathBuf,
    ) -> Result<(), InstallError> {
        let (done, result) = oneshot::channel();
        let installer = Arc::clone(installer);
        let log = self.dir.join(LOG_FILE);
        std::thread::Builder::new()
            .name("alpha-update".into())
            .spawn(move || {
                let _ = done.send(installer.install(&package, &log));
            })
            .map_err(|err| InstallError::Failed(err.to_string()))?;
        result
            .await
            .unwrap_or_else(|_| Err(InstallError::Failed("its thread ended".into())))
    }

    /// Waits until the installer that started this service, if one did, has
    /// ended, and notes what became of it.
    async fn finish_attempt(&self) {
        let _working = self.working.lock().await;
        if self.saved().attempt.is_none() {
            self.show_installed();
            return;
        }
        self.show(|status| status.phase = UpdatePhase::Finishing);
        if let Some(installer) = &self.installer {
            let deadline = Instant::now() + self.timing.finish_within;
            while installer.is_busy() && Instant::now() < deadline {
                sleep(POLL).await;
            }
        }
        let result = self.conclude(None);
        self.end(result);
    }

    /// The installer has ended: compares the installed version with the one
    /// that was to be installed and opens the apps that it closed.
    /// `problem` is what the installer said, if this service heard it.
    fn conclude(&self, problem: Option<UpdateProblem>) -> Result<(), UpdateProblem> {
        let Some(attempt) = self.saved().attempt else {
            return Ok(());
        };
        let installed = self.show_installed();
        let done = attempt
            .version
            .parse::<Version>()
            .is_ok_and(|wanted| installed >= wanted);
        let result = if done {
            info!(%installed, "the new version is installed");
            Ok(())
        } else {
            let problem = problem.unwrap_or(UpdateProblem::Install);
            warn!(
                version = %attempt.version, %installed, ?problem,
                "the new version is not installed; {LOG_FILE} has the details"
            );
            Err(problem)
        };
        let saved = self.save(|saved| {
            saved.attempt = None;
            saved.failed = match result {
                Ok(()) => None,
                // Tried again as soon as the other installation is over.
                Err(UpdateProblem::Busy) => saved.failed.take(),
                Err(_) => Some(attempt.version.clone()),
            };
        });
        if let Err(err) = saved {
            warn!(%err, "cannot note how the installation went");
        }
        if done {
            self.forget();
            self.clean(None);
        }
        if let Some(installer) = &self.installer {
            open_apps(installer.as_ref(), &attempt.sessions);
        }
        result
    }

    /// Waits until the app is closed, so that its files can be replaced.
    async fn wait_for_the_app(
        &self,
        installer: &dyn Installer,
        usage: &Usage,
    ) -> Result<(), UpdateProblem> {
        let deadline = Instant::now() + self.timing.close_within;
        loop {
            let open = installer.app_is_open();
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
        let can_install = match (&self.installer, &newer) {
            (Some(installer), Some(m)) => m.packages.contains_key(installer.target()),
            (installer, _) => installer.is_some(),
        };
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        // A release may be signed again with other packages.
        let same = *found == newer;
        *found = newer;
        drop(found);
        self.show(|status| {
            status.available = version.map(|v| v.to_string());
            status.can_install = can_install;
            status.ready &= same;
        });
        self.clean(version);
    }

    /// Forgets the version that the last check found.
    fn forget(&self) {
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let can_install = self.installer.is_some();
        self.show(|status| {
            status.available = None;
            status.can_install = can_install;
            status.ready = false;
        });
    }

    /// The new version and its package for `installer`.
    fn wanted(&self, installer: &dyn Installer) -> Option<(Version, Package)> {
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
        let suffix = self.installer.as_ref().map_or("", |i| i.suffix());
        let path = self.dir.join(format!("{PACKAGE_PREFIX}{version}{suffix}"));
        if check_file(&path, package).await.is_ok() {
            self.show(|status| status.ready = true);
            return Ok(path);
        }
        self.show(|status| {
            status.phase = UpdatePhase::Downloading;
            status.progress = Some(0);
            status.ready = false;
        });
        let partial = self.dir.join(PARTIAL_FILE);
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

    /// Deletes downloaded packages, except the one of version `keep`.
    fn clean(&self, keep: Option<Version>) {
        let suffix = self.installer.as_ref().map_or("", |i| i.suffix());
        let keep = keep.map(|v| format!("{PACKAGE_PREFIX}{v}{suffix}"));
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let package = name == PARTIAL_FILE || name.starts_with(PACKAGE_PREFIX);
            if package && keep.as_deref() != Some(name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Version of the installed client.
    fn installed(&self) -> Version {
        match self.installer.as_ref().map(|i| i.installed()) {
            Some(Ok(version)) => version,
            Some(Err(err)) => {
                warn!(%err, "cannot tell the installed version, taking the one of the service");
                Version::current()
            }
            None => Version::current(),
        }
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

/// Opens the app again in the logon sessions where it was open.
fn open_apps(installer: &dyn Installer, sessions: &[u32]) {
    for &session in sessions {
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

fn problem_of(err: &UpdateError) -> UpdateProblem {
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
