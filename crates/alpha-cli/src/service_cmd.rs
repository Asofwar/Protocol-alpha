//! `alpha service`: the privileged service that the desktop app controls
//! over a local channel (`ROADMAP.md` T-20.4, `docs/desktop-service.md`).
//!
//! The channel, the profile store and the protocol live in the library
//! (`alpha_cli::service`); this file adds the tunnel runner, which needs
//! the platform code of `alpha up`, and the command line.

use std::error::Error;
use std::sync::Arc;

use alpha_cli::client::{ClientError, Control};
use alpha_cli::service::TunnelRunner;
use clap::{Args, Subcommand};
use zeroize::Zeroizing;

/// Subcommands of `alpha service`.
#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Run the service in the foreground, as systemd or launchd start it.
    /// Needs root.
    Run(RunArgs),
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
}

/// `--allow-sid`: a strictly checked SID that Windows accepts.
#[cfg(target_os = "windows")]
fn parse_sid(text: &str) -> Result<alpha_cli::service::access::AllowedSid, String> {
    alpha_cli::service::windows::check_sid(text).map_err(|e| e.to_string())
}

/// Runs `alpha service <command>`.
pub fn run(command: ServiceCommand) -> Result<(), Box<dyn Error>> {
    match command {
        ServiceCommand::Run(args) => run_service(args),
    }
}

/// Runs the tunnels of the service with the platform code of `alpha up`.
struct PlatformRunner;

impl TunnelRunner for PlatformRunner {
    type Tunnel = Control;

    fn prepare(&self) -> Arc<Control> {
        Control::new()
    }

    fn run(&self, profile: Zeroizing<Vec<u8>>, tunnel: &Arc<Control>) -> Result<(), ClientError> {
        run_profile(profile, tunnel)
    }
}

/// Error of a tunnel started from the service where it cannot run yet.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const NO_TUNNELS: &str = "tunnels from the service run on Windows and macOS for now; \
                          on Linux start them with `alpha up`";

#[cfg(any(target_os = "windows", target_os = "macos"))]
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

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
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
    use alpha_cli::service::{defaults, unix, Service};
    use tracing::{error, info, warn};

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
    if cfg!(target_os = "linux") {
        warn!("tunnels from the service are not supported on Linux yet; profiles are");
    }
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
        let service = Service::new(PlatformRunner, store);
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

/// `alpha service run` on Windows, in the foreground until Ctrl+C: the
/// named pipe and the store of [`alpha_cli::service::windows`].
#[cfg(target_os = "windows")]
fn run_service(args: RunArgs) -> Result<(), Box<dyn Error>> {
    use alpha_cli::service::windows;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(windows::serve(
        PlatformRunner,
        &args.allow_sid,
        || {},
        async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received Ctrl+C, shutting down");
        },
    ))?;
    Ok(())
}

/// `alpha service run` elsewhere.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn run_service(_args: RunArgs) -> Result<(), Box<dyn Error>> {
    Err("`alpha service` runs on Linux, macOS and Windows only".into())
}

#[cfg(all(test, not(any(target_os = "windows", target_os = "macos"))))]
mod tests {
    use super::*;

    #[test]
    fn negative_linux_runner_explains_the_limit() {
        let profile = Zeroizing::new(b"anything".to_vec());
        let err = PlatformRunner
            .run(profile, &PlatformRunner.prepare())
            .expect_err("no tunnels from the service here");
        assert!(err.to_string().contains("Windows and macOS"), "{err}");
    }
}
