use std::future::ready;
use std::sync::atomic::AtomicUsize;

use rand_core::{OsRng, RngCore};
use ring::digest;

use super::*;
use crate::update::manifest::tests::{sign, TEST_KEY};
use crate::update::manifest::WINDOWS_X64_MSI;

/// Fast enough for a test, slow enough to tell "waits" from "does it".
const FAST: Timing = Timing {
    first_check: Duration::ZERO,
    check_every: Duration::from_millis(40),
    retry_after: Duration::from_millis(40),
    idle_for: Duration::from_millis(60),
    close_within: Duration::from_millis(300),
    install_within: Duration::from_secs(5),
    restore_within: Duration::from_millis(300),
    finish_within: Duration::from_secs(5),
    tick: Duration::from_millis(10),
};

/// Long enough for everything that the service does by itself.
const LONG: Duration = Duration::from_millis(600);

/// An installer that does what the test says.
struct FakeInstaller {
    installed: Mutex<Option<Version>>,
    /// Others than administrators can change the folder of the app.
    exposed: AtomicBool,
    uptime: Mutex<Duration>,
    /// The logon sessions where the app runs.
    app_open: Mutex<BTreeSet<u32>>,
    busy: AtomicBool,
    fails: Mutex<Option<InstallError>>,
    /// Blocks the installer, as the real one waits for the service to stop.
    blocked: AtomicBool,
    /// Contents of the packages it was given.
    packages: Mutex<Vec<String>>,
    opened: Mutex<Vec<u32>>,
    runs: AtomicUsize,
}

impl FakeInstaller {
    fn new(installed: &str) -> Arc<Self> {
        Arc::new(Self {
            installed: Mutex::new(Some(version(installed))),
            exposed: AtomicBool::new(false),
            uptime: Mutex::new(Duration::from_secs(3600)),
            app_open: Mutex::default(),
            busy: AtomicBool::new(false),
            fails: Mutex::new(None),
            blocked: AtomicBool::new(false),
            packages: Mutex::default(),
            opened: Mutex::default(),
            runs: AtomicUsize::new(0),
        })
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }

    fn opened(&self) -> Vec<u32> {
        self.opened.lock().expect("lock").clone()
    }

    fn set_app_open<const N: usize>(&self, sessions: [u32; N]) {
        *self.app_open.lock().expect("lock") = sessions.into();
    }

    fn fail(&self, error: Option<InstallError>) {
        *self.fails.lock().expect("lock") = error;
    }

    fn set_installed(&self, installed: Option<&str>) {
        *self.installed.lock().expect("lock") = installed.map(version);
    }
}

/// The updater owns its installer; the test keeps the other handle.
struct Shared(Arc<FakeInstaller>);

impl Installer for Shared {
    fn target(&self) -> &'static str {
        WINDOWS_X64_MSI
    }

    fn is_safe(&self) -> bool {
        !self.0.exposed.load(Ordering::SeqCst)
    }

    fn installed(&self) -> io::Result<Version> {
        let installed = *self.0.installed.lock().expect("lock");
        installed.ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn app_is_open(&self) -> bool {
        !self.0.app_open.lock().expect("lock").is_empty()
    }

    fn app_is_open_in(&self, session: u32) -> bool {
        self.0.app_open.lock().expect("lock").contains(&session)
    }

    fn is_busy(&self) -> bool {
        self.0.busy.load(Ordering::SeqCst)
    }

    fn install(&self, package: &Path, log: &Path) -> Result<(), InstallError> {
        self.0.runs.fetch_add(1, Ordering::SeqCst);
        while self.0.blocked.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::write(log, "log").expect("log");
        let package = fs::read_to_string(package).expect("package");
        if let Some(error) = self.0.fails.lock().expect("lock").clone() {
            return Err(error);
        }
        // The test packages hold their version.
        self.0.set_installed(Some(&package));
        self.0.packages.lock().expect("lock").push(package);
        Ok(())
    }

    fn open_app(&self, session: u32) -> io::Result<()> {
        self.0.opened.lock().expect("lock").push(session);
        Ok(())
    }

    fn uptime(&self) -> Duration {
        *self.0.uptime.lock().expect("lock")
    }
}

fn version(text: &str) -> Version {
    text.parse().expect("version")
}

/// A folder with releases and the folder of the updater.
struct Rig {
    dir: PathBuf,
    installer: Arc<FakeInstaller>,
    state: watch::Sender<State>,
    clients: Arc<Clients>,
}

impl Rig {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("alpha-updates-{:016x}", OsRng.next_u64()));
        fs::create_dir_all(dir.join("releases")).expect("temp dir");
        fs::create_dir_all(dir.join("updates").join(PACKAGE_DIR)).expect("temp dir");
        Self {
            dir,
            installer: FakeInstaller::new("0.1.0"),
            state: watch::Sender::new(State::Down),
            clients: Arc::default(),
        }
    }

    /// Releases `version`; the package holds `contents`, which should be the
    /// version.
    fn release_with(&self, version: &str, automatic: bool, contents: &str) {
        let name = format!("App-{version}.msi");
        let sha256: String = digest::digest(&digest::SHA256, version.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(self.dir.join("releases").join(&name), contents).expect("package");
        let json = format!(
            r#"{{"format":1,"version":"{version}","automatic":{automatic},"files":{{
            "windows-x64-msi":{{"url":"https://example.com/{name}","size":{},"sha256":"{sha256}"}}}}}}"#,
            version.len(),
        );
        fs::write(self.manifest_path(), sign(&json)).expect("manifest");
    }

    fn release(&self, version: &str) {
        self.release_with(version, true, version);
    }

    fn manifest_path(&self) -> PathBuf {
        self.dir.join("releases").join(FOLDER_MANIFEST)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("updates").join(name)
    }

    /// The downloaded package of `version`, under the name of the release.
    fn package(&self, version: &str) -> PathBuf {
        self.file(PACKAGE_DIR).join(format!("App-{version}.msi"))
    }

    /// Notes an installation of 0.2.0 that has begun after an hour of uptime,
    /// with the app open in the sessions 1 and 2.
    fn note_attempt(&self) {
        self.updates()
            .save(|saved| {
                saved.attempt = Some(Attempt {
                    version: "0.2.0".into(),
                    sessions: [1, 2].into(),
                    uptime_ms: 3_600_000,
                });
            })
            .expect("save");
    }

    /// The updater of a service that has just started.
    fn updates(&self) -> Updates {
        let source = Source::folder(self.dir.join("releases"), TEST_KEY);
        let installer = Shared(Arc::clone(&self.installer));
        let mut updates = Updates::new(source, Some(Box::new(installer)), self.dir.join("updates"));
        updates.timing = FAST;
        updates
    }

    /// The same at work.
    fn start(&self) -> (Arc<Updates>, AbortOnDrop) {
        let updates = Arc::new(self.updates());
        let run = tokio::spawn(Arc::clone(&updates).run(self.usage(), ready(())));
        (updates, AbortOnDrop(run))
    }

    fn usage(&self) -> Usage {
        Usage {
            state: self.state.subscribe(),
            clients: Arc::clone(&self.clients),
        }
    }

    fn saved(&self) -> Saved {
        read_saved(&self.file(STATE_FILE))
    }

    fn set_up(&self, up: bool) {
        self.state.send_replace(if up {
            State::Connecting { name: "t".into() }
        } else {
            State::Down
        });
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.installer.blocked.store(false, Ordering::SeqCst);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn wait_for(what: &str, test: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !test() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_check_finds_a_newer_version_only() {
    let rig = Rig::new();
    let updates = rig.updates();
    let status = updates.status();
    assert_eq!(status.installed, "0.1.0");
    assert!(status.automatic && status.can_install);
    assert_eq!(status.checked_ms, None);

    rig.release("0.2.0");
    assert_eq!(updates.check().await, Ok(()));
    let status = updates.status();
    assert_eq!(status.available.as_deref(), Some("0.2.0"));
    assert_eq!(status.phase, UpdatePhase::Idle);
    assert!(status.checked_ms.is_some() && !status.ready);
    assert_eq!(status.problem, None);

    for same_or_older in ["0.1.0", "0.0.9"] {
        rig.release(same_or_older);
        assert_eq!(updates.check().await, Ok(()));
        assert_eq!(updates.status().available, None, "{same_or_older}");
    }
    assert_eq!(rig.installer.runs(), 0);
}

#[tokio::test]
async fn negative_a_withdrawn_or_forged_release_is_forgotten() {
    let rig = Rig::new();
    let updates = rig.updates();
    for (spoil, problem) in [
        (None, UpdateProblem::Missing),
        (
            Some(b"AAAA\n{\"format\":1}".to_vec()),
            UpdateProblem::Refused,
        ),
    ] {
        rig.release("0.2.0");
        updates.check().await.expect("a release");
        assert!(updates.status().available.is_some());
        match spoil {
            None => fs::remove_file(rig.manifest_path()).expect("remove"),
            Some(file) => fs::write(rig.manifest_path(), file).expect("write"),
        }
        assert_eq!(updates.check().await, Err(problem));
        let status = updates.status();
        assert_eq!((status.available, status.problem), (None, Some(problem)));

        updates.install(&rig.usage(), true).await;
        assert_eq!(updates.status().problem, Some(problem));
    }
    assert_eq!(rig.installer.runs(), 0);
}

#[tokio::test]
async fn without_a_connection_the_last_answer_stays() {
    let rig = Rig::new();
    let mut updates = rig.updates();
    rig.release("0.2.0");
    updates.check().await.expect("a release");
    // Nothing listens on port 1.
    updates.source.origin = Origin::Web {
        fetcher: Fetcher::new(),
        url: "https://127.0.0.1:1/clients-v1".into(),
    };
    assert_eq!(updates.check().await, Err(UpdateProblem::Network));
    let status = updates.status();
    assert_eq!(status.available.as_deref(), Some("0.2.0"));
    assert_eq!(status.problem, Some(UpdateProblem::Network));

    // Before the first answer there is nothing to install, and the button
    // does not keep silent about it.
    updates.forget();
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Network));
}

#[test]
fn problems_of_the_server() {
    let status = |code| problem_of_fetch(&FetchError::Status(code));
    assert_eq!(status(404), UpdateProblem::Missing);
    assert_eq!(status(410), UpdateProblem::Missing);
    assert_eq!(status(503), UpdateProblem::Network);
    assert_eq!(status(403), UpdateProblem::Network);
}

#[tokio::test]
async fn the_button_closes_the_app_installs_and_opens_it_again() {
    let rig = Rig::new();
    rig.release_with("0.2.0", false, "0.2.0");
    let updates = Arc::new(rig.updates());
    // The app has two connections; somebody else has theirs open too.
    let apps = [Some(1), Some(1), Some(3), None].map(|session| rig.clients.enter(session));
    rig.installer.set_app_open([1, 3]);
    rig.set_up(true);

    let mut seen = updates.watch();
    let install = {
        let (updates, usage) = (Arc::clone(&updates), rig.usage());
        tokio::spawn(async move { updates.install(&usage, true).await })
    };
    seen.wait_for(|status| status.phase == UpdatePhase::Installing)
        .await
        .expect("it tells the app to close");
    assert_eq!(rig.installer.runs(), 0, "not while the app is open");
    drop(apps);
    rig.installer.set_app_open([]);
    install.await.expect("install");

    assert_eq!(rig.installer.packages.lock().expect("lock")[..], ["0.2.0"]);
    assert_eq!(rig.installer.opened(), [1, 3], "each session once");
    let status = updates.status();
    assert_eq!(status.installed, "0.2.0");
    assert_eq!((status.available, status.problem), (None, None));
    assert_eq!(status.phase, UpdatePhase::Idle);
    assert_eq!(rig.saved(), Saved::default());
    assert!(!rig.package("0.2.0").exists(), "no longer needed");
    assert!(rig.file(LOG_FILE).exists());
}

#[tokio::test]
async fn negative_an_app_that_stays_open_is_not_replaced() {
    let rig = Rig::new();
    rig.release("0.2.0");
    let updates = Arc::new(rig.updates());
    let _stays = rig.clients.enter(Some(1));
    let closes = rig.clients.enter(Some(2));
    rig.installer.set_app_open([1, 2]);

    let mut seen = updates.watch();
    let install = {
        let (updates, usage) = (Arc::clone(&updates), rig.usage());
        tokio::spawn(async move { updates.install(&usage, true).await })
    };
    seen.wait_for(|status| status.phase == UpdatePhase::Installing)
        .await
        .expect("status");
    drop(closes);
    rig.installer.set_app_open([1]);
    install.await.expect("install");
    assert_eq!(updates.status().problem, Some(UpdateProblem::AppOpen));
    assert_eq!(rig.installer.runs(), 0);
    assert_eq!(rig.installer.opened(), [2], "the one that did close");
    assert_eq!(rig.saved().attempt, None);
    assert_eq!(rig.saved().failed, None, "it was not even tried");
}

#[tokio::test]
async fn by_itself_only_while_nobody_uses_it() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.set_up(true);
    let client = rig.clients.enter(Some(1));
    rig.installer.set_app_open([1]);
    let (updates, _run) = rig.start();
    wait_for("the download", || updates.status().ready).await;

    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 0, "a tunnel is up");
    rig.set_up(false);
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 0, "a client is connected");
    drop(client);
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 0, "the app is open");
    rig.installer.set_app_open([]);
    wait_for("the installation", || updates.status().installed == "0.2.0").await;
    assert_eq!(rig.installer.runs(), 1);
    assert_eq!(rig.installer.opened(), [] as [u32; 0], "nobody had it open");
}

#[tokio::test]
async fn negative_by_itself_not_what_is_only_offered() {
    let rig = Rig::new();
    rig.release_with("0.2.0", false, "0.2.0");
    let (updates, _run) = rig.start();
    wait_for("the check", || updates.status().available.is_some()).await;
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 0);
    assert!(!updates.status().ready, "not even downloaded");
    assert!(updates.status().servers_first, "the app warns the user");
    // Signed again once the servers are ready, or replaced.
    rig.release_with("0.2.0", true, "0.2.0");
    updates.check().await.expect("a release");
    assert!(!updates.status().servers_first);
    rig.release_with("0.3.0", false, "0.3.0");
    updates.check().await.expect("a release");
    assert!(updates.status().servers_first);
    fs::remove_file(rig.manifest_path()).expect("withdrawn");
    updates.check().await.expect_err("nothing there");
    assert!(!updates.status().servers_first);
}

#[tokio::test]
async fn negative_turned_off_it_does_nothing_by_itself() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.updates().set_automatic(false).expect("save");
    // The setting outlives the service.
    let (updates, _run) = rig.start();
    assert!(!updates.status().automatic);
    sleep(LONG).await;
    assert_eq!(updates.status().checked_ms, None);
    assert_eq!(rig.installer.runs(), 0);

    // The button works all the same.
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().installed, "0.2.0");
    assert!(!updates.status().automatic);

    rig.release("0.3.0");
    updates.set_automatic(true).expect("save");
    wait_for("the next version", || updates.status().installed == "0.3.0").await;
}

#[tokio::test]
async fn negative_a_failed_version_is_not_tried_again_by_itself() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer
        .fail(Some(InstallError::Failed("exit code 1603".into())));
    let (updates, _run) = rig.start();
    wait_for("the failure", || {
        updates.status().problem == Some(UpdateProblem::Install)
    })
    .await;
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 1);
    let status = updates.status();
    assert_eq!(status.installed, "0.1.0");
    assert_eq!(status.available.as_deref(), Some("0.2.0"));
    // Later checks went well, but the version is still the one that failed.
    assert_eq!(status.problem, Some(UpdateProblem::Install));

    // A restart does not make it forget.
    drop(_run);
    let (updates, _run) = rig.start();
    wait_for("the check", || updates.status().available.is_some()).await;
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 1);

    // The user may try, and a fixed version is another version.
    updates.install(&rig.usage(), true).await;
    assert_eq!(rig.installer.runs(), 2);
    rig.installer.fail(None);
    rig.release("0.2.1");
    wait_for("the fixed version", || {
        updates.status().installed == "0.2.1"
    })
    .await;
    assert_eq!(updates.status().problem, None);
    assert_eq!(rig.saved(), Saved::default());
}

#[tokio::test]
async fn another_installation_only_delays_it() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer.busy.store(true, Ordering::SeqCst);
    let updates = rig.updates();
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Busy));
    assert_eq!(rig.installer.runs(), 0);

    // It began after the look at it.
    rig.installer.busy.store(false, Ordering::SeqCst);
    rig.installer.fail(Some(InstallError::Busy));
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Busy));
    assert_eq!(rig.installer.runs(), 1);
    assert_eq!(rig.saved(), Saved::default(), "not a failed version");

    rig.installer.fail(None);
    let (updates, _run) = rig.start();
    wait_for("the installation", || updates.status().installed == "0.2.0").await;
}

#[tokio::test]
async fn negative_a_package_that_was_not_signed_is_not_installed() {
    let rig = Rig::new();
    // Another program of the same length, and a longer one.
    for contents in ["0.6.6", "0.2.0 and more", "", "0"] {
        rig.release_with("0.2.0", true, contents);
        let updates = rig.updates();
        updates.install(&rig.usage(), true).await;
        assert_eq!(updates.status().problem, Some(UpdateProblem::Refused));
        let kept = fs::read_dir(rig.file(PACKAGE_DIR)).expect("folder");
        assert_eq!(kept.count(), 0);
    }
    fs::remove_file(rig.dir.join("releases/App-0.2.0.msi")).expect("remove");
    let updates = rig.updates();
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Missing));
    assert_eq!(rig.installer.runs(), 0);
}

#[tokio::test]
async fn a_downloaded_package_is_checked_again_before_it_is_installed() {
    let rig = Rig::new();
    rig.release("0.2.0");
    fs::write(rig.package("0.2.0"), "0.6.6").expect("a damaged download");
    fs::write(rig.package("0.1.5"), "0.1.5").expect("an old download");
    let updates = rig.updates();
    updates.check().await.expect("a release");
    assert!(!rig.package("0.1.5").exists(), "of no use any more");
    updates.install(&rig.usage(), true).await;
    assert_eq!(rig.installer.packages.lock().expect("lock")[..], ["0.2.0"]);
}

#[tokio::test]
async fn the_next_service_finds_out_how_it_went() {
    for (installed, failed) in [("0.2.0", None), ("0.1.0", Some("0.2.0"))] {
        let rig = Rig::new();
        rig.release("0.2.0");
        rig.note_attempt();
        // The installer starts the service before it is done.
        rig.installer.busy.store(true, Ordering::SeqCst);
        // Another program of that user than the app.
        let _script = rig.clients.enter(Some(1));
        let (updates, _run) = rig.start();
        wait_for("the end of the installer", || {
            updates.status().phase == UpdatePhase::Finishing
        })
        .await;
        sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.installer.opened(), [] as [u32; 0]);
        rig.installer.set_installed(Some(installed));
        rig.installer.busy.store(false, Ordering::SeqCst);

        wait_for("the app", || rig.installer.opened() == [1, 2]).await;
        wait_for("a check", || updates.status().checked_ms.is_some()).await;
        let status = updates.status();
        assert_eq!(status.installed, installed);
        assert_eq!(
            status.problem,
            failed.map(|_| UpdateProblem::Install),
            "{installed}"
        );
        sleep(LONG).await;
        assert_eq!(rig.installer.runs(), 0, "nothing is installed twice");
        let saved = rig.saved();
        assert_eq!(saved.attempt, None);
        assert_eq!(saved.failed.as_deref(), failed);
    }
}

/// The installer may still fail and stop this service. It starts the old one
/// again only if this one has ended by then; one that is just making a tunnel
/// takes too long.
#[tokio::test]
async fn the_tunnel_comes_back_once_the_installer_has_ended() {
    // Also after an installation by hand, which nobody noted.
    for noted in [true, false] {
        let rig = Rig::new();
        if noted {
            rig.note_attempt();
        }
        rig.installer.busy.store(true, Ordering::SeqCst);
        let updates = Arc::new(rig.updates());
        let restored = Arc::new(Mutex::new(None));
        let restore = {
            let (updates, restored) = (Arc::clone(&updates), Arc::clone(&restored));
            async move {
                *restored.lock().expect("lock") = Some(updates.status().phase);
            }
        };
        let run = Arc::clone(&updates).run(rig.usage(), restore);
        let _run = AbortOnDrop(tokio::spawn(run));
        sleep(FAST.restore_within / 3).await;
        assert_eq!(*restored.lock().expect("lock"), None, "noted: {noted}");
        rig.installer.busy.store(false, Ordering::SeqCst);
        wait_for("the tunnel", || restored.lock().expect("lock").is_some()).await;
        if noted {
            // Before the app hears that it is over, and before it is opened.
            let phase = *restored.lock().expect("lock");
            assert_eq!(phase, Some(UpdatePhase::Finishing));
            wait_for("the app", || rig.installer.opened() == [1, 2]).await;
        }
    }
}

#[tokio::test]
async fn negative_the_tunnel_does_not_wait_for_an_installer_that_never_ends() {
    let rig = Rig::new();
    rig.note_attempt();
    rig.installer.busy.store(true, Ordering::SeqCst);
    let updates = Arc::new(rig.updates());
    let (back, restored) = oneshot::channel();
    let start = Instant::now();
    let run = Arc::clone(&updates).run(rig.usage(), async {
        let _ = back.send(());
    });
    let _run = AbortOnDrop(tokio::spawn(run));
    restored.await.expect("the tunnel");
    assert!(start.elapsed() >= FAST.restore_within);
    assert_eq!(updates.status().phase, UpdatePhase::Finishing);
    assert_eq!(rig.installer.opened(), [] as [u32; 0]);
}

#[tokio::test]
async fn negative_what_failed_is_known_before_the_first_check() {
    let rig = Rig::new();
    rig.note_attempt();
    let updates = rig.updates();
    updates.finish_attempt(ready(())).await;
    let status = updates.status();
    assert_eq!(status.checked_ms, None);
    assert_eq!(status.available.as_deref(), Some("0.2.0"));
    assert_eq!(status.problem, Some(UpdateProblem::Install));
    assert!(status.can_install);

    // There is no release to install: the button says so.
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Missing));
}

#[tokio::test]
async fn negative_an_installation_that_left_nothing_is_no_success() {
    let rig = Rig::new();
    rig.updates()
        .save(|saved| {
            saved.attempt = Some(Attempt {
                // The version that this service would take for the installed one.
                version: Version::current().to_string(),
                sessions: [].into(),
                uptime_ms: 0,
            });
        })
        .expect("save");
    fs::write(rig.package("0.2.0"), "0.2.0").expect("package");
    rig.installer.set_installed(None);
    let updates = rig.updates();
    updates.finish_attempt(ready(())).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Install));
    assert_eq!(rig.saved().failed, Some(Version::current().to_string()));
    assert!(rig.package("0.2.0").exists());
}

#[tokio::test]
async fn a_restart_of_the_computer_is_forgiven_once() {
    let rig = Rig::new();
    rig.release("0.2.0");
    // The computer was turned off in the middle of the installation.
    *rig.installer.uptime.lock().expect("lock") = Duration::from_secs(60);
    rig.note_attempt();
    let updates = rig.updates();
    updates.finish_attempt(ready(())).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Install));
    let saved = rig.saved();
    assert_eq!((saved.attempt, saved.failed), (None, None));
    assert_eq!(saved.interrupted.as_deref(), Some("0.2.0"));
    assert_eq!(
        rig.installer.opened(),
        [] as [u32; 0],
        "others may be logged on now"
    );

    // The version may be what brings the computer down.
    rig.note_attempt();
    let updates = rig.updates();
    updates.finish_attempt(ready(())).await;
    assert_eq!(rig.saved().failed.as_deref(), Some("0.2.0"));

    // Without that it is installed by itself.
    rig.updates()
        .save(|saved| saved.failed = None)
        .expect("save");
    let (updates, _run) = rig.start();
    wait_for("the installation", || updates.status().installed == "0.2.0").await;
    assert_eq!(rig.saved(), Saved::default());
}

#[tokio::test]
async fn an_app_opened_during_the_installation_is_opened_again() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer.blocked.store(true, Ordering::SeqCst);
    let updates = Arc::new(rig.updates());
    let install = {
        let (updates, usage) = (Arc::clone(&updates), rig.usage());
        tokio::spawn(async move { updates.install(&usage, true).await })
    };
    wait_for("the installer", || rig.installer.runs() == 1).await;
    let late = [Some(4), None].map(|session| rig.clients.enter(session));
    // The note is what the next service goes by.
    wait_for("the note", || {
        rig.saved()
            .attempt
            .is_some_and(|a| a.sessions == [4].into())
    })
    .await;
    drop(late);
    // This one is here already when the installation is over.
    let _open = rig.clients.enter(Some(5));
    rig.installer.set_app_open([5]);
    wait_for("the note", || {
        rig.saved()
            .attempt
            .is_some_and(|a| a.sessions == [4, 5].into())
    })
    .await;
    rig.installer.blocked.store(false, Ordering::SeqCst);
    install.await.expect("install");
    assert_eq!(rig.installer.opened(), [4]);
}

#[tokio::test]
async fn negative_an_installer_that_never_ends_is_left_alone() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer.blocked.store(true, Ordering::SeqCst);
    let mut updates = rig.updates();
    updates.timing.install_within = Duration::from_millis(50);
    updates.install(&rig.usage(), true).await;
    let status = updates.status();
    assert_eq!(status.phase, UpdatePhase::Idle);
    assert_eq!(status.problem, Some(UpdateProblem::Install));

    // No second one beside it.
    updates.install(&rig.usage(), true).await;
    assert_eq!(updates.status().problem, Some(UpdateProblem::Busy));
    assert_eq!(rig.installer.runs(), 1);

    rig.installer.blocked.store(false, Ordering::SeqCst);
    wait_for("its end", || !updates.installing.load(Ordering::SeqCst)).await;
    assert_eq!(updates.check().await, Ok(()));
    assert_eq!(updates.status().installed, "0.2.0");
}

#[tokio::test]
async fn negative_nothing_is_installed_where_users_can_write() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer.exposed.store(true, Ordering::SeqCst);
    let (updates, _run) = rig.start();
    wait_for("the check", || updates.status().available.is_some()).await;
    updates.install(&rig.usage(), true).await;
    sleep(LONG).await;
    assert_eq!(rig.installer.runs(), 0);
    let status = updates.status();
    assert!(!status.can_install && !status.ready);
    assert_eq!(status.problem, None);

    // A service that starts in the course of an installation learns only
    // later where the app is.
    fs::remove_file(rig.manifest_path()).expect("remove");
    wait_for("no release", || updates.status().available.is_none()).await;
    rig.installer.exposed.store(false, Ordering::SeqCst);
    wait_for("the folder", || updates.status().can_install).await;
}

#[test]
fn the_time_asleep_is_not_idle() {
    let timing = Timing::NORMAL;
    let mut idle = Duration::ZERO;
    for _ in 0..12 {
        idle = timing.idle_after(idle, timing.tick + Duration::from_secs(1));
    }
    assert_eq!(idle, Duration::from_secs(12 * 21));
    assert!(idle < timing.idle_for);
    // The lid was closed for the night.
    idle = timing.idle_after(idle, Duration::from_secs(8 * 60 * 60));
    assert_eq!(idle, Duration::ZERO);
}

/// A download that takes long and then fails.
#[cfg(unix)]
#[tokio::test]
async fn the_pause_begins_after_a_failed_download() {
    const TAKES: Duration = Duration::from_millis(300);
    let rig = Rig::new();
    rig.release("0.2.0");
    // Reading a FIFO ends when its writer is done.
    let package = rig.dir.join("releases/App-0.2.0.msi");
    fs::remove_file(&package).expect("remove");
    let made = std::process::Command::new("mkfifo").arg(&package).status();
    assert!(made.expect("mkfifo").success());
    std::thread::spawn(move || {
        while let Ok(writer) = fs::OpenOptions::new().write(true).open(&package) {
            std::thread::sleep(TAKES);
            drop(writer);
            // Until the reader has seen it.
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let mut updates = rig.updates();
    updates.timing.retry_after = Duration::from_millis(200);
    updates.timing.check_every = Duration::from_secs(60);
    let updates = Arc::new(updates);
    let mut seen = updates.watch();
    let _run = AbortOnDrop(tokio::spawn(
        Arc::clone(&updates).run(rig.usage(), ready(())),
    ));
    let mut turns = Vec::new();
    for phase in [UpdatePhase::Downloading, UpdatePhase::Idle].repeat(2) {
        let turn = tokio::time::timeout(
            Duration::from_secs(10),
            seen.wait_for(|status| status.phase == phase),
        );
        turn.await.expect("in time").expect("status");
        turns.push(Instant::now());
    }
    let [_, failed, again, _] = turns[..] else {
        panic!("four turns");
    };
    assert!(again - failed >= Duration::from_millis(190));
}

#[test]
fn a_service_that_stops_does_not_wait_for_the_installer() {
    // The installer waits for the service to stop: waiting for each other,
    // both would run into the time limit of Windows.
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer.blocked.store(true, Ordering::SeqCst);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let updates = Arc::new(rig.updates());
        let usage = rig.usage();
        tokio::spawn(async move { updates.install(&usage, true).await });
        wait_for("the installer", || rig.installer.runs() == 1).await;
    });
    let start = std::time::Instant::now();
    drop(runtime);
    assert!(start.elapsed() < Duration::from_secs(2));
    // What the next service goes by.
    let attempt = rig.saved().attempt.expect("the attempt is noted");
    assert_eq!(attempt.version, "0.2.0");
}

#[tokio::test]
async fn two_presses_are_one_installation() {
    let rig = Rig::new();
    rig.release("0.2.0");
    rig.installer
        .fail(Some(InstallError::Failed("exit code 1603".into())));
    let updates = rig.updates();
    let usage = rig.usage();
    tokio::join!(
        updates.install(&usage, true),
        updates.install(&usage, true),
        updates.install(&usage, true)
    );
    assert_eq!(rig.installer.runs(), 1);
}

#[tokio::test]
async fn without_an_installer_it_only_tells() {
    let rig = Rig::new();
    rig.release("99.0.0");
    let source = Source::folder(rig.dir.join("releases"), TEST_KEY);
    let mut updates = Updates::new(source, None, rig.dir.join("updates"));
    updates.timing = FAST;
    let updates = Arc::new(updates);
    let _run = AbortOnDrop(tokio::spawn(
        Arc::clone(&updates).run(rig.usage(), ready(())),
    ));
    wait_for("the check", || updates.status().available.is_some()).await;
    updates.install(&rig.usage(), true).await;
    let status = updates.status();
    assert_eq!(status.installed, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.available.as_deref(), Some("99.0.0"));
    assert!(!status.can_install && !status.ready);
    assert_eq!(status.problem, None);
}

#[tokio::test]
async fn a_release_without_a_package_for_this_system_is_only_told() {
    let rig = Rig::new();
    let json = r#"{"format":1,"version":"0.2.0","automatic":true,"files":{}}"#;
    fs::write(rig.manifest_path(), sign(json)).expect("manifest");
    let updates = rig.updates();
    updates.check().await.expect("a release");
    let status = updates.status();
    assert_eq!(status.available.as_deref(), Some("0.2.0"));
    assert!(!status.can_install);
}

#[test]
fn negative_a_damaged_note_starts_over() {
    let rig = Rig::new();
    for damaged in ["", "{", "[]", r#"{"automatic":1}"#, "\0\0\0"] {
        fs::write(rig.file(STATE_FILE), damaged).expect("write");
        assert_eq!(rig.saved(), Saved::default(), "{damaged:?}");
    }
    // Written by a later version.
    fs::write(
        rig.file(STATE_FILE),
        r#"{"automatic":false,"colour":"blue"}"#,
    )
    .expect("write");
    assert!(!rig.saved().automatic);
}

#[test]
fn clients_are_counted_with_their_sessions() {
    let clients = Arc::<Clients>::default();
    assert!(!clients.any());
    let first = clients.enter(Some(2));
    let second = clients.enter(Some(1));
    let third = clients.enter(None);
    let fourth = clients.enter(Some(2));
    assert_eq!(clients.sessions(), [1, 2].into());
    drop((first, second));
    assert_eq!(clients.sessions(), [2].into());
    drop(fourth);
    assert_eq!(clients.sessions(), [].into());
    assert!(clients.any());
    drop(third);
    assert!(!clients.any());
}
