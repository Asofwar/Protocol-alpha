//! `alpha service` as a Windows service (`ROADMAP.md` T-20.4,
//! `docs/desktop-service.md`): the dispatcher that the service manager
//! (SCM) talks to, and `install` and `uninstall`.
//!
//! The service runs as LocalSystem in its own process and starts with
//! Windows. The SCM starts it as `alpha.exe service run --allow-sid ...`;
//! Stop and Shutdown stop the tunnel (routes removed) before the process
//! ends. With no console, the log goes to
//! `%ProgramData%\ProtocolAlpha\service.log` (SYSTEM and administrators
//! only, like the profiles); it never holds keys (`CLAUDE.md` §6.6).
//!
//! The dispatcher entry point comes from `windows-service`'s
//! `define_windows_service!`, which expands to `unsafe` code; it lives here
//! because the `alpha` binary forbids `unsafe`.

use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{error, info, warn};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_NOT_ACTIVE,
};

use super::access::{self, AllowedSid};
use super::server::{TunnelRunner, STOP_TIMEOUT};
use super::updates::Source;
use super::windows as win;

/// Name of the service in the SCM (`sc query ProtocolAlpha`).
pub const SERVICE_NAME: &str = "ProtocolAlpha";

/// Name shown in `services.msc`.
pub const DISPLAY_NAME: &str = "Protocol Alpha";

/// Description shown in `services.msc`.
pub const DESCRIPTION: &str =
    "Keeps the Protocol Alpha profiles and runs the tunnel the desktop app asks for.";

const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

/// How long the SCM waits for the service to report that it runs.
const START_WAIT: Duration = Duration::from_secs(30);

/// How long the SCM waits for the service to stop: the tunnel's own limit
/// plus room to end the process.
const STOP_WAIT: Duration = Duration::from_secs(STOP_TIMEOUT.as_secs() + 5);

/// How long what is still at work gets once the service has stopped. Then the
/// process ends all the same: an installer waits for that.
const LINGER: Duration = Duration::from_secs(3);

/// How long `uninstall` waits for the service to stop.
const UNINSTALL_WAIT: Duration = Duration::from_secs(STOP_WAIT.as_secs() + 10);

/// Log file size above which it starts over.
const MAX_LOG_LEN: u64 = 1024 * 1024;

/// Name of the log file in `%ProgramData%\ProtocolAlpha`.
const LOG_FILE: &str = "service.log";

/// What the service does once the SCM started it.
type Body = Box<dyn FnOnce(Status, watch::Receiver<bool>) -> io::Result<()> + Send>;

/// The body for `service_main`, which the dispatcher calls without
/// arguments of ours.
static BODY: Mutex<Option<Body>> = Mutex::new(None);

define_windows_service!(ffi_service_main, service_main);

/// Runs the service under the SCM: blocks until it stopped. Fails with
/// `NotConnected` when the process was not started by the SCM (from a
/// console instead).
pub fn run_dispatcher<R: TunnelRunner>(
    runner: R,
    allowed: Vec<AllowedSid>,
    source: Source,
) -> io::Result<()> {
    let body: Body = Box::new(move |status, mut stop| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let ready = status.clone();
        let result = runtime.block_on(win::serve(
            runner,
            &allowed,
            source,
            move || ready.report(ServiceState::Running),
            async move {
                let _ = stop.wait_for(|stopping| *stopping).await;
                info!("stop requested by the service manager");
                status.report(ServiceState::StopPending);
            },
        ));
        runtime.shutdown_timeout(LINGER);
        result
    });
    *BODY.lock().unwrap_or_else(PoisonError::into_inner) = Some(body);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|err| {
        let err = to_io(err);
        if err.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "not started by the service manager: install the service with \
                 `alpha service install`, or run it in the foreground with \
                 `alpha service run --console`",
            )
        } else {
            err
        }
    })
}

/// Entry point the dispatcher calls on a thread of its own.
fn service_main(_arguments: Vec<OsString>) {
    init_file_log();
    let Some(body) = BODY.lock().unwrap_or_else(PoisonError::into_inner).take() else {
        return;
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = match service_control_handler::register(SERVICE_NAME, handler) {
        Ok(handle) => handle,
        Err(err) => {
            error!(err = %to_io(err), "cannot register with the service manager");
            return;
        }
    };
    let status = Status {
        handle,
        checkpoint: std::sync::Arc::new(AtomicU32::new(0)),
    };
    status.report(ServiceState::StartPending);
    let exit = match body(status.clone(), stop_rx) {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(err) => {
            error!(%err, "alpha service failed");
            // A service-specific code: the recovery actions restart it.
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    status.stopped(exit);
}

/// Reports the state of the service to the SCM.
#[derive(Clone)]
struct Status {
    handle: service_control_handler::ServiceStatusHandle,
    checkpoint: std::sync::Arc<AtomicU32>,
}

impl Status {
    fn report(&self, state: ServiceState) {
        let (accepted, wait_hint) = match state {
            ServiceState::Running => (
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                Duration::ZERO,
            ),
            ServiceState::StopPending => (ServiceControlAccept::empty(), STOP_WAIT),
            _ => (ServiceControlAccept::empty(), START_WAIT),
        };
        let checkpoint = match state {
            ServiceState::StartPending | ServiceState::StopPending => {
                self.checkpoint.fetch_add(1, Ordering::SeqCst) + 1
            }
            _ => 0,
        };
        self.set(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: state,
            controls_accepted: accepted,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint,
            wait_hint,
            process_id: None,
        });
    }

    fn stopped(&self, exit_code: ServiceExitCode) {
        self.set(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        });
    }

    fn set(&self, status: ServiceStatus) {
        if let Err(err) = self.handle.set_service_status(status) {
            warn!(err = %to_io(err), "cannot report the service state");
        }
    }
}

/// Sends the log to `%ProgramData%\ProtocolAlpha\service.log`; a service
/// has no console. The file starts over when it grew past
/// [`MAX_LOG_LEN`]. Without it, the service runs without a log.
fn init_file_log() {
    let Ok(dir) = win::service_dir() else {
        return;
    };
    let path = dir.join(LOG_FILE);
    let too_big = std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_LEN);
    let file = OpenOptions::new()
        .create(true)
        .append(!too_big)
        .write(true)
        .truncate(too_big)
        .open(&path);
    let Ok(file) = file else {
        return;
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .try_init();
}

/// Installs the service for `exe` (own process, LocalSystem, starts with
/// Windows, restarts after a failure) and starts it. `allowed` are the
/// users who may use it.
pub fn install(exe: &Path, allowed: &[AllowedSid]) -> io::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(to_io)?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: SERVICE_TYPE,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: access::service_launch_args(allowed)
            .into_iter()
            .map(OsString::from)
            .collect(),
        dependencies: Vec::new(),
        // LocalSystem.
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::START
                | ServiceAccess::QUERY_STATUS
                | ServiceAccess::DELETE,
        )
        .map_err(|err| {
            let err = to_io(err);
            if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "the service is installed already; run `alpha service uninstall` first",
                )
            } else {
                err
            }
        })?;
    let configured = (|| -> windows_service::Result<()> {
        service.set_description(DESCRIPTION)?;
        let restart = |secs| ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(secs),
        };
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(30), restart(60)]),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;
        service.start(&[] as &[&OsStr])
    })();
    if let Err(err) = configured {
        // Half-installed is worse than not installed.
        let _ = service.delete();
        return Err(to_io(err));
    }
    Ok(())
}

/// Stops the service, waits for it to clean up and deletes it.
pub fn uninstall() -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(to_io)?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(|err| {
            let err = to_io(err);
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                io::Error::new(io::ErrorKind::NotFound, "the service is not installed")
            } else {
                err
            }
        })?;
    if let Err(err) = service.stop() {
        let err = to_io(err);
        if err.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            return Err(err);
        }
    }
    let deadline = Instant::now() + UNINSTALL_WAIT;
    loop {
        let state = service.query_status().map_err(to_io)?.current_state;
        if state == ServiceState::Stopped {
            break;
        }
        if Instant::now() >= deadline {
            warn!("the service did not stop in time; it is deleted once it stops");
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    service.delete().map_err(to_io)
}

/// The error of a `windows-service` call, with the system error kept.
fn to_io(err: windows_service::Error) -> io::Error {
    match err {
        windows_service::Error::Winapi(err) => err,
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zeroize::Zeroizing;

    use super::*;
    use crate::client::{ClientError, Control};
    use crate::journal::TunnelJournal;

    struct NoTunnels;

    impl TunnelRunner for NoTunnels {
        type Tunnel = Control;

        fn prepare(&self, _journal: TunnelJournal) -> Arc<Control> {
            Control::new()
        }

        fn run(
            &self,
            _profile: Zeroizing<Vec<u8>>,
            _tunnel: &Arc<Control>,
        ) -> Result<(), ClientError> {
            Err("no tunnels in this test".into())
        }
    }

    #[test]
    fn negative_dispatcher_outside_the_service_manager_explains_itself() {
        // A test process is not started by the SCM: the dispatcher refuses
        // at once, and nothing is installed or started.
        let err = run_dispatcher(NoTunnels, Vec::new(), Source::releases())
            .expect_err("not under the SCM");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected, "{err}");
        assert!(err.to_string().contains("--console"), "{err}");
    }

    #[test]
    fn the_msi_registers_the_same_service() {
        // The installer of the desktop app has its own description of it.
        let wxi = include_str!("../../../../apps/desktop/windows/alpha-service.wxi");
        let service = wxi
            .split_once("<ServiceInstall ")
            .and_then(|(_, rest)| rest.split_once("</ServiceInstall>"))
            .expect("one ServiceInstall")
            .0;
        let user = AllowedSid::parse("S-1-5-21-1-2-3-1001").expect("valid SID");
        let arguments = access::service_launch_args(std::slice::from_ref(&user))
            .join(" ")
            .replace(user.as_str(), "[UserSID]");
        for (attribute, value) in [
            ("Name", SERVICE_NAME),
            ("DisplayName", DISPLAY_NAME),
            ("Description", DESCRIPTION),
            ("Arguments", &arguments),
        ] {
            let expected = format!(" {attribute}=\"{value}\"");
            assert!(service.contains(&expected), "no{expected} in the MSI");
        }
    }

    #[test]
    fn service_waits_cover_the_tunnel_stop() {
        assert!(STOP_WAIT > STOP_TIMEOUT + LINGER);
        assert!(UNINSTALL_WAIT > STOP_WAIT);
        assert!(!SERVICE_NAME.contains([' ', '\\', '/']));
    }
}
