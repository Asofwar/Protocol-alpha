//! `alpha service`: the privileged service that the desktop app controls
//! over a local channel (`ROADMAP.md` T-20.4, `docs/desktop-service.md`).
//!
//! The channel, the profile store and the protocol live in the library
//! (`alpha_cli::service`); this file adds the tunnel runner, which needs
//! the platform code of `alpha up`, and the command line.

use std::error::Error;
use std::sync::Arc;

use alpha_cli::client::{ClientError, Control};
use alpha_cli::journal::TunnelJournal;
use alpha_cli::service::TunnelRunner;
use clap::{Args, Subcommand};
use zeroize::Zeroizing;

/// Subcommands of `alpha service`.
#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Run the service: as systemd or launchd start it on Linux and macOS
    /// (needs root), under the service manager on Windows (see --console).
    Run(RunArgs),
    /// Install the service so that it starts with the system, and start it.
    /// Needs administrator rights.
    Install(InstallArgs),
    /// Stop and remove the installed service. Needs administrator rights.
    Uninstall,
}

/// Options of `alpha service install`.
#[derive(Debug, Args)]
pub struct InstallArgs {
    /// SID of a user or group that may use the service (repeatable;
    /// default: the user running the install).
    #[cfg(target_os = "windows")]
    #[arg(long = "allow-sid", value_name = "SID", value_parser = parse_sid)]
    pub(crate) allow_sid: Vec<alpha_cli::service::access::AllowedSid>,
    /// Group whose members may use the service (default: `admin` on macOS;
    /// `alpha` on Linux, created if missing, with the user who ran sudo).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long, value_name = "NAME")]
    pub(crate) group: Option<String>,
    /// Install even though a user could replace the alpha binary (outside
    /// Program Files on Windows; not owned by root or in a folder others
    /// can change on Linux and macOS). The service runs it as SYSTEM or
    /// root, so such a user would get those rights. Refused without this
    /// flag.
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    #[arg(long)]
    pub(crate) allow_unsafe_binary: bool,
}

/// Options of `alpha service run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Group whose members may use the service (default: `alpha` on Linux,
    /// `admin` on macOS; if the default group does not exist, only root
    /// can).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long, value_name = "NAME")]
    pub(crate) group: Option<String>,
    /// SID of a user or group that may use the service, such as
    /// S-1-5-21-...-1001 (repeatable). Administrators always may, but only
    /// from an elevated process.
    #[cfg(target_os = "windows")]
    #[arg(long = "allow-sid", value_name = "SID", value_parser = parse_sid)]
    pub(crate) allow_sid: Vec<alpha_cli::service::access::AllowedSid>,
    /// Run in the foreground until Ctrl+C instead of under the service
    /// manager, for debugging. Needs an elevated prompt.
    #[cfg(target_os = "windows")]
    #[arg(long)]
    pub(crate) console: bool,
    /// Folder with an update file and its packages, in place of the releases
    /// of the project (scripts/msi-test.ps1).
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    #[arg(long, value_name = "DIR", requires = "update_key", hide = true)]
    pub(crate) update_dir: Option<std::path::PathBuf>,
    /// Public key in base64 that signed the update file in --update-dir.
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    #[arg(long, value_name = "BASE64", requires = "update_dir", hide = true)]
    pub(crate) update_key: Option<alpha_cli::update::manifest::UpdateKey>,
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
impl RunArgs {
    /// Where the service looks for new versions of the client.
    fn update_source(&self) -> alpha_cli::service::updates::Source {
        use alpha_cli::service::updates::Source;
        match (&self.update_dir, self.update_key) {
            (Some(dir), Some(key)) => Source::folder(dir.clone(), key),
            _ => Source::releases(),
        }
    }
}

/// `--allow-sid`: a strictly checked SID that Windows accepts.
#[cfg(target_os = "windows")]
fn parse_sid(text: &str) -> Result<alpha_cli::service::access::AllowedSid, String> {
    alpha_cli::service::windows::check_sid(text).map_err(|e| e.to_string())
}

/// Runs `alpha service <command>`.
pub fn run(command: ServiceCommand) -> Result<(), Box<dyn Error>> {
    match command {
        // Logs to stderr, except under the Windows service manager.
        ServiceCommand::Run(args) => run_service(args),
        ServiceCommand::Install(args) => {
            crate::init_logging();
            install(args)
        }
        ServiceCommand::Uninstall => {
            crate::init_logging();
            uninstall()
        }
    }
}

/// Runs the tunnels of the service with the platform code of `alpha up`.
struct PlatformRunner;

impl TunnelRunner for PlatformRunner {
    type Tunnel = Control;

    fn recover(&self) {
        crate::platform::recover();
    }

    fn prepare(&self, journal: TunnelJournal) -> Arc<Control> {
        Control::with_journal(journal)
    }

    fn run(&self, profile: Zeroizing<Vec<u8>>, tunnel: &Arc<Control>) -> Result<(), ClientError> {
        run_profile(profile, tunnel)
    }
}

/// Error of a tunnel started from the service where it cannot run.
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
const NO_TUNNELS: &str = "tunnels from the service run on Linux, Windows and macOS only";

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn run_profile(profile: Zeroizing<Vec<u8>>, tunnel: &Arc<Control>) -> Result<(), ClientError> {
    use alpha_cli::service::runner::{load_profile, INTERFACE_NAME};
    let loaded = load_profile(&profile)?;
    drop(profile);
    crate::platform::run(
        &loaded.config,
        loaded.setup,
        &loaded.dns,
        INTERFACE_NAME,
        Arc::clone(tunnel),
    )
    // The platform errors are not `Send`; their text is safe to show.
    .map_err(|e| ClientError::from(e.to_string()))
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn run_profile(profile: Zeroizing<Vec<u8>>, _tunnel: &Arc<Control>) -> Result<(), ClientError> {
    drop(profile);
    Err(NO_TUNNELS.into())
}

/// `alpha service run` on Linux and macOS: the Unix socket of
/// [`alpha_cli::service::unix`] until SIGINT or SIGTERM.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_service(args: RunArgs) -> Result<(), Box<dyn Error>> {
    use std::path::Path;

    use alpha_cli::service::store::ProfileStore;
    use alpha_cli::service::updates::Updates;
    use alpha_cli::service::{defaults, unix, Service};
    use tracing::{error, info, warn};

    crate::init_logging();
    let d = defaults::unix_defaults(std::env::consts::OS).ok_or("no defaults for this OS")?;
    let gid = match &args.group {
        Some(name) => {
            Some(unix::group_id(name)?.ok_or_else(|| format!("there is no group {name:?}"))?)
        }
        None => match unix::group_id(d.group)? {
            Some(gid) => Some(gid),
            None => {
                warn!(
                    group = d.group,
                    "the group does not exist: only root can use the service"
                );
                None
            }
        },
    };
    let store = ProfileStore::open(d.store_dir)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let socket = Path::new(d.socket);
        let listener = unix::bind(socket, gid)?;
        info!(
            socket = d.socket,
            store = d.store_dir,
            "alpha service is running"
        );
        let mut service = Service::new(PlatformRunner, store);
        #[cfg(target_os = "linux")]
        {
            let reader = Box::new(alpha_cli::service::network::current);
            service = service.with_networks(reader);
        }
        match unix::private_dir(Path::new(d.updates_dir)) {
            // The packages of Linux and macOS hold only the app, so there is
            // nothing here that the service could install.
            Ok(()) => {
                let updates = Updates::new(args.update_source(), None, d.updates_dir.into());
                service = service.with_updates(updates);
            }
            // The tunnels work without it.
            Err(err) => warn!(%err, "no folder for updates: this service does not look for them"),
        }
        unix::serve_until(service, listener, socket, async {
            if let Err(err) = unix::termination().await {
                error!(%err, "cannot wait for signals");
            }
        })
        .await;
        info!("alpha service stopped");
        Ok(())
    })
}

/// `alpha service run` on Windows: under the service manager
/// ([`alpha_cli::service::scm`]), or with `--console` in the foreground
/// until Ctrl+C. Either way the named pipe and the store of
/// [`alpha_cli::service::windows`].
#[cfg(target_os = "windows")]
fn run_service(args: RunArgs) -> Result<(), Box<dyn Error>> {
    use alpha_cli::service::{scm, windows};

    let source = args.update_source();
    if !args.console {
        scm::run_dispatcher(PlatformRunner, args.allow_sid, source)?;
        return Ok(());
    }
    crate::init_logging();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(windows::serve(
        PlatformRunner,
        &args.allow_sid,
        source,
        || {},
        async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received Ctrl+C, shutting down");
        },
    ))?;
    Ok(())
}

/// `alpha service install` on Windows: a LocalSystem service that starts
/// with Windows, for the users of `--allow-sid` (default: the user running
/// the install).
#[cfg(target_os = "windows")]
fn install(args: InstallArgs) -> Result<(), Box<dyn Error>> {
    use alpha_cli::service::{access, scm, windows};
    use tracing::warn;

    let allowed = if args.allow_sid.is_empty() {
        let me = windows::current_user_sid()?;
        if access::is_privileged_owner(&me) {
            warn!(sid = %me, "installed by a system account: no user may use the service; pass --allow-sid");
            Vec::new()
        } else {
            vec![windows::check_sid(&me)?]
        }
    } else {
        args.allow_sid
    };
    for sid in &allowed {
        if let Some(group) = sid.broad_group() {
            warn!(
                %sid,
                group,
                "every member of this group may start tunnels and read and change \
                 every profile of the service, keys included"
            );
        }
    }
    let exe = std::env::current_exe()?;
    if !windows::exe_in_protected_dir(&exe) {
        let why = "alpha.exe is not under Program Files: a user who can change its folder \
                   could replace it, and the service runs it as SYSTEM";
        if !args.allow_unsafe_binary {
            return Err(format!(
                "{why}. Copy it to C:\\Program Files\\Protocol Alpha (docs/desktop-service.md), \
                 or pass --allow-unsafe-binary"
            )
            .into());
        }
        warn!(exe = %exe.display(), "{why}");
    }
    scm::install(&exe, &allowed)?;
    let who: Vec<&str> = allowed.iter().map(|s| s.as_str()).collect();
    println!(
        "Installed and started the service {}. Allowed users: {}",
        scm::SERVICE_NAME,
        if who.is_empty() {
            "administrators only".to_owned()
        } else {
            who.join(", ")
        }
    );
    Ok(())
}

/// `alpha service uninstall` on Windows.
#[cfg(target_os = "windows")]
fn uninstall() -> Result<(), Box<dyn Error>> {
    alpha_cli::service::scm::uninstall()?;
    println!(
        "Removed the service {}. The profiles stay in {}",
        alpha_cli::service::scm::SERVICE_NAME,
        alpha_cli::service::windows::program_data()
            .join("ProtocolAlpha")
            .display()
    );
    Ok(())
}

/// `alpha service install` on macOS: a launchd daemon that starts at boot
/// and is restarted when it exits.
#[cfg(target_os = "macos")]
fn install(args: InstallArgs) -> Result<(), Box<dyn Error>> {
    use std::path::Path;
    use std::process::Command;

    use alpha_cli::service::{launchd, unix};
    use tracing::warn;

    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let exe_text = exe.to_str().ok_or("the path of alpha is not UTF-8")?;
    if let Some(name) = &args.group {
        unix::group_id(name)?.ok_or_else(|| format!("there is no group {name:?}"))?;
    }
    if unix::writable_by_others(&exe)? {
        let why = "someone other than root could replace alpha or a folder above it, \
                   and launchd runs it as root";
        if !args.allow_unsafe_binary {
            return Err(format!(
                "{why}. Install it as root first (docs/desktop-service.md), \
                 or pass --allow-unsafe-binary"
            )
            .into());
        }
        warn!(exe = %exe.display(), "{why}");
    }
    let plist = Path::new(launchd::PLIST_PATH);
    launchd::write_plist(plist, &launchd::plist(exe_text, args.group.as_deref()))?;
    let status = Command::new(launchd::LAUNCHCTL)
        .args(launchd::bootstrap_args())
        .status()?;
    if !status.success() {
        let _ = std::fs::remove_file(plist);
        return Err(format!("`launchctl bootstrap` exited with {status}").into());
    }
    println!("Installed and started {}", launchd::LABEL);
    Ok(())
}

/// `alpha service uninstall` on macOS: stops the daemon (SIGTERM, so the
/// tunnel cleans up) and removes its property list.
#[cfg(target_os = "macos")]
fn uninstall() -> Result<(), Box<dyn Error>> {
    use std::process::Command;

    use alpha_cli::service::launchd;
    use tracing::warn;

    let status = Command::new(launchd::LAUNCHCTL)
        .args(launchd::bootout_args())
        .status()?;
    if !status.success() {
        warn!(%status, "`launchctl bootout` failed; the daemon may not be loaded");
    }
    match std::fs::remove_file(launchd::PLIST_PATH) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && status.success() => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("the service is not installed".into());
        }
        Err(err) => return Err(err.into()),
    }
    println!(
        "Removed {}. The profiles stay in {}",
        launchd::LABEL,
        alpha_cli::service::defaults::MACOS.store_dir
    );
    Ok(())
}

/// `alpha service install` on Linux: a systemd unit that starts at boot
/// and is restarted when it exits. Without `--group` the users of the
/// service are the group `alpha`, created here if missing, with the user
/// who ran `sudo` added to it.
#[cfg(target_os = "linux")]
fn install(args: InstallArgs) -> Result<(), Box<dyn Error>> {
    use std::path::Path;

    use alpha_cli::service::{defaults, system_file, systemd, unix};
    use tracing::warn;

    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let exe_text = exe.to_str().ok_or("the path of alpha is not UTF-8")?;
    if unix::writable_by_others(&exe)? {
        let why = "someone other than root could replace alpha or a folder above it, \
                   and systemd runs it as root";
        if !args.allow_unsafe_binary {
            return Err(format!(
                "{why}. Install it as root first (docs/desktop-service.md), \
                 or pass --allow-unsafe-binary"
            )
            .into());
        }
        warn!(exe = %exe.display(), "{why}");
    }
    let unit = systemd::unit(exe_text, args.group.as_deref())
        .ok_or("the path of alpha or the group has a control character")?;
    let path = Path::new(systemd::UNIT_PATH);
    // Before any group changes; `write_new` checks again.
    if path.exists() {
        return Err("the service is installed already; run `alpha service uninstall` first".into());
    }
    match &args.group {
        Some(name) => {
            unix::group_id(name)?.ok_or_else(|| format!("there is no group {name:?}"))?;
        }
        None => add_sudo_user_to_the_default_group(defaults::LINUX.group)?,
    }
    system_file::write_new(path, &unit)?;
    let started =
        systemctl(&systemd::reload_args()).and_then(|()| systemctl(&systemd::enable_args()));
    if let Err(err) = started {
        let _ = std::fs::remove_file(path);
        let _ = systemctl(&systemd::reload_args());
        return Err(err);
    }
    println!("Installed and started {}", systemd::UNIT_NAME);
    Ok(())
}

/// Creates `group` if it does not exist and adds the user who ran `sudo`
/// to it, so that the desktop app of that user may use the service.
#[cfg(target_os = "linux")]
fn add_sudo_user_to_the_default_group(group: &str) -> Result<(), Box<dyn Error>> {
    use alpha_cli::service::unix;

    if unix::group_id(group)?.is_none() {
        run_tool("groupadd", &["--system", group])?;
        println!("Created the group {group}");
    }
    match std::env::var("SUDO_USER") {
        Ok(user) if !user.is_empty() && user != "root" => {
            run_tool("usermod", &["--append", "--groups", group, &user])?;
            println!(
                "Added {user} to the group {group}: log out and in again \
                 before the desktop app can use the service"
            );
        }
        _ => println!(
            "Add the users of the desktop app to the group {group}: \
             sudo usermod --append --groups {group} <user>"
        ),
    }
    Ok(())
}

/// `alpha service uninstall` on Linux: stops the service (SIGTERM, so the
/// tunnel cleans up) and removes its unit. The group stays.
#[cfg(target_os = "linux")]
fn uninstall() -> Result<(), Box<dyn Error>> {
    use alpha_cli::service::systemd;
    use tracing::warn;

    let stopped = systemctl(&systemd::disable_args());
    if let Err(err) = &stopped {
        warn!(%err, "the service may not be loaded");
    }
    match std::fs::remove_file(systemd::UNIT_PATH) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && stopped.is_ok() => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("the service is not installed".into());
        }
        Err(err) => return Err(err.into()),
    }
    systemctl(&systemd::reload_args())?;
    println!(
        "Removed {}. The profiles stay in {}",
        systemd::UNIT_NAME,
        alpha_cli::service::defaults::LINUX.store_dir
    );
    Ok(())
}

/// Runs `systemctl args`.
#[cfg(target_os = "linux")]
fn systemctl(args: &[&str]) -> Result<(), Box<dyn Error>> {
    run_tool("systemctl", args)
}

/// Runs a system tool (from the `PATH` that `sudo` resets) and fails if it
/// does.
#[cfg(target_os = "linux")]
fn run_tool(tool: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let status = std::process::Command::new(tool)
        .args(args)
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|err| format!("cannot run {tool}: {err}"))?;
    if !status.success() {
        return Err(format!("`{tool} {}` exited with {status}", args.join(" ")).into());
    }
    Ok(())
}

/// `alpha service install` where it is not done by the command yet.
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn install(_args: InstallArgs) -> Result<(), Box<dyn Error>> {
    Err(NO_INSTALL.into())
}

/// `alpha service uninstall` where it is not done by the command yet.
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn uninstall() -> Result<(), Box<dyn Error>> {
    Err(NO_INSTALL.into())
}

/// Error of `install` and `uninstall` where the command does not do it.
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
const NO_INSTALL: &str = "on this system, set up the service by hand as in \
                          docs/desktop-service.md";

/// `alpha service run` elsewhere.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn run_service(_args: RunArgs) -> Result<(), Box<dyn Error>> {
    Err("`alpha service` runs on Linux, macOS and Windows only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_bad_profile_fails_before_the_tunnel() {
        // Parsing comes first, so this needs no root and changes nothing.
        let profile = Zeroizing::new(b"not a profile".to_vec());
        let journal = TunnelJournal::new(Arc::default(), "test");
        let err = PlatformRunner
            .run(profile, &PlatformRunner.prepare(journal))
            .expect_err("not a profile");
        assert!(!err.to_string().is_empty());
    }
}
