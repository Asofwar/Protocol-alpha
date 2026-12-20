//! macOS client on a utun interface (`ROADMAP.md` T-15).
//!
//! The packet loop is the one on OS threads shared with Windows
//! (`alpha_cli::client::run_threaded`, `ROADMAP.md` T-14.8); this file
//! creates the utun device with `tun-rs`, sets addresses with `ifconfig`
//! and routes with `route`, and removes the routes again on exit. A full tunnel is installed as by `wg-quick`:
//! `0.0.0.0/1` and `128.0.0.0/1` (`::/1`, `8000::/1`) into the tunnel and a
//! host route to each server through the original default route. The
//! choices and the parsing live in `macos_net.rs`, tested on every OS.
//!
//! Needs root (`sudo alpha up`). DNS settings are left alone, as on Linux
//! and Windows. See `docs/macos.md`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use alpha_cli::client::{self, Control, InterruptibleTun, TunnelSetup};
use alpha_core::endpoint::EndpointRole;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{debug, info, warn};
use tun_rs::DeviceBuilder;

use super::macos_net::{self, DefaultRoute, Family, RouteArgs, RoutePlan};
use super::pid_file_path;
use crate::config::Config;

/// `ifconfig`, by absolute path so that `PATH` cannot replace it.
const IFCONFIG: &str = "/sbin/ifconfig";

/// `route`, by absolute path.
const ROUTE: &str = "/sbin/route";

/// `kill`, by absolute path.
const KILL: &str = "/bin/kill";

/// Most characters of a failed command's stderr kept in the error message.
const MAX_STDERR_CHARS: usize = 200;

/// Routes added by this process, removed on drop (in reverse order) so that
/// early errors leave the routing table clean too.
struct InstalledRoutes {
    routes: Vec<Vec<String>>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add(&mut self, route: RouteArgs) -> Result<(), Box<dyn std::error::Error>> {
        run_cmd(ROUTE, &route.add)?;
        self.routes.push(route.delete);
        Ok(())
    }

    fn cleanup(&mut self) {
        for args in self.routes.drain(..).rev() {
            if let Err(err) = run_cmd(ROUTE, &args) {
                warn!(route = %args.join(" "), %err, "failed to remove route");
            }
        }
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// PID file of a running `alpha up`, for `alpha down`. Refuses a second
/// instance with the same `--interface` and is removed on drop.
struct PidFileGuard {
    path: PathBuf,
}

impl PidFileGuard {
    fn create(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| {
                format!(
                    "cannot create {}: {err} (is another `alpha up` with this --interface running?)",
                    path.display()
                )
            })?;
        writeln!(file, "{}", std::process::id())?;
        file.sync_all()?;
        Ok(Self { path })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Brings the tunnel up and runs it until SIGINT, SIGTERM (`alpha down`)
/// or SIGHUP.
pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    let control = Control::new();
    runtime()?.block_on(run_async(config, ifname, &control, true))
}

/// Brings the tunnel up and runs it until `control` is stopped; the caller
/// reads its counters and events through `control` (the desktop service,
/// `ROADMAP.md` T-20). Signals are left to the caller.
pub fn run(
    config: Config,
    ifname: &str,
    control: Arc<Control>,
) -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(run_async(config, ifname, &control, false))
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// Sends SIGTERM to the `alpha up` that runs with this `--interface`.
pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    macos_net::validate_ifname(ifname)?;
    let path = pid_file_path(ifname);
    let text = fs::read_to_string(&path).map_err(|err| {
        format!(
            "cannot read {}: {err} (is `alpha up` with this --interface running?)",
            path.display()
        )
    })?;
    let pid = macos_net::parse_pid(&text).ok_or("invalid PID file contents")?;
    let status = Command::new(KILL)
        .args(["-TERM", &pid.to_string()])
        .status()?;
    if !status.success() {
        return Err(format!("failed to send SIGTERM to pid {pid}").into());
    }
    Ok(())
}

/// Sets the tunnel up, runs the client loop until `control` stops it and
/// undoes the setup. With `on_signals`, SIGINT, SIGTERM and SIGHUP stop it.
async fn run_async(
    config: Config,
    ifname: &str,
    control: &Arc<Control>,
    on_signals: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    macos_net::validate_ifname(ifname)?;
    if config.https.is_some() {
        return Err("the HTTPS transport server ([https]) runs on Linux only".into());
    }
    // Keys, peers and the HTTPS server name (resolved once, before the
    // routes exist) for the portable loop. Nothing on the host has changed
    // yet, so a signal may still end the process here.
    let setup = TunnelSetup::load(&config).map_err(|e| e as Box<dyn std::error::Error>)?;
    let mtu = setup.mtu();

    // From here on a signal only asks the loop to stop, and the guards
    // below undo what was done.
    if on_signals {
        stop_on_signals(control)?;
    }

    let _pid_guard = PidFileGuard::create(pid_file_path(ifname))?;

    let mut builder = DeviceBuilder::new().mtu(mtu);
    if let Some(utun) = macos_net::requested_utun(ifname) {
        builder = builder.name(utun);
    }
    // Blocking reads on their own thread, woken by an event on stop.
    let dev = Arc::new(InterruptibleTun::new(builder.build_sync()?)?);
    let utun = dev.device().name()?;
    if !macos_net::is_utun_name(&utun) {
        return Err("the kernel returned an unexpected utun interface name".into());
    }

    for addr in &config.interface.address {
        run_cmd(IFCONFIG, &macos_net::ifconfig_address_args(&utun, addr))?;
    }

    let plan = macos_net::plan_routes(
        setup.role() == EndpointRole::Initiator,
        &config.interface.address,
        setup.allowed_ips(),
        setup.server_addrs(),
    );
    // Declared after `dev`, so dropped first: the routes go while the
    // interface still exists.
    let mut installed = InstalledRoutes::new();
    install_routes(&utun, &plan, &mut installed)?;

    info!(ifname, interface = %utun, mtu, "macOS utun interface is up");

    let result = client::run_threaded(setup, Arc::clone(&dev), control).await;
    // `installed` and `_pid_guard` clean up on drop, after the loop.
    result.map_err(|e| e as Box<dyn std::error::Error>)
}

/// Turns SIGINT (Ctrl+C), SIGTERM (`alpha down`) and SIGHUP (closed
/// terminal) into [`Control::stop`], so the routes are removed on the way out.
fn stop_on_signals(control: &Arc<Control>) -> std::io::Result<()> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let stopper = Arc::clone(control);
    tokio::spawn(async move {
        tokio::select! {
            _ = sigint.recv() => info!("received SIGINT, shutting down"),
            _ = sigterm.recv() => info!("received SIGTERM, shutting down"),
            _ = sighup.recv() => info!("received SIGHUP, shutting down"),
        }
        stopper.stop();
    });
    Ok(())
}

/// Installs the routes of `plan`: for each full tunnel the host routes to
/// the servers and the split halves, then the other prefixes.
fn install_routes(
    utun: &str,
    plan: &RoutePlan,
    installed: &mut InstalledRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    for full in &plan.full {
        if !full.bypass.is_empty() {
            let default = detect_default_route(full.family)?;
            info!(
                family = full.family.name(),
                gateway = default.gateway.as_deref().unwrap_or("none"),
                interface = %default.interface,
                "routing the server around the tunnel"
            );
            for server in &full.bypass {
                installed.add(macos_net::bypass_route(*server, &default)?)?;
            }
        }
        for half in full.family.split_default() {
            installed.add(macos_net::interface_route(full.family, half, utun))?;
        }
    }
    for prefix in &plan.prefixes {
        // The kernel may already route it into the interface (the prefix of
        // an IPv6 address); adding it again would fail, as in `wg-quick`.
        if routed_into(prefix, utun) {
            debug!(%prefix, "already routed into the tunnel");
            continue;
        }
        let family = Family::of_net(prefix);
        installed.add(macos_net::interface_route(
            family,
            &prefix.to_string(),
            utun,
        ))?;
    }
    Ok(())
}

/// The original default route of `family`, from `route -n get default`.
fn detect_default_route(family: Family) -> Result<DefaultRoute, Box<dyn std::error::Error>> {
    let out = Command::new(ROUTE)
        .args(macos_net::route_get_default_args(family))
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "full {} tunnel requested, but no {} default route found",
            family.name(),
            family.name()
        )
        .into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(macos_net::parse_default_route(&text, family)?)
}

/// True if the host already sends `prefix` into the interface `utun`.
fn routed_into(prefix: &ipnet::IpNet, utun: &str) -> bool {
    let Ok(out) = Command::new(ROUTE)
        .args(macos_net::route_get_args(prefix))
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    out.status.success()
        && macos_net::route_interface(&String::from_utf8_lossy(&out.stdout)) == Some(utun)
}

/// Runs a command with explicit arguments (no shell) and fails on a
/// non-zero exit. Its output is captured; the first part of stderr goes
/// into the error. Arguments and output hold addresses and interface
/// names only, never keys.
fn run_cmd(program: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let reason: String = stderr.trim().chars().take(MAX_STDERR_CHARS).collect();
        return Err(format!(
            "`{program} {}` exited with {}: {reason}",
            args.join(" "),
            out.status
        )
        .into());
    }
    Ok(())
}
