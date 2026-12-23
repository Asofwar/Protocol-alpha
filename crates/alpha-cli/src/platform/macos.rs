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
//! Needs root (`sudo alpha up`). `alpha up` leaves the DNS settings alone,
//! as on Linux and Windows; the desktop service sets those of the profile.
//! See `docs/macos.md`.

use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use alpha_cli::client::{self, Control, InterruptibleTun, TunnelSetup};
use alpha_core::endpoint::EndpointRole;
use ipnet::IpNet;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{debug, info, warn};
use tun_rs::DeviceBuilder;

use super::macos_net::{self, DefaultRoute, Family, RouteArgs, RoutePlan};
use super::pid_file_path;
use super::pidfile::{self, PidFile};
use super::uplink::{Router, Tunnel, Uplink, UplinkWatch};
use crate::config::Config;

/// `ifconfig`, by absolute path so that `PATH` cannot replace it.
const IFCONFIG: &str = "/sbin/ifconfig";

/// `route`, by absolute path.
const ROUTE: &str = "/sbin/route";

/// `netstat`, by absolute path.
const NETSTAT: &str = "/usr/sbin/netstat";

/// `scutil`, by absolute path.
const SCUTIL: &str = "/usr/sbin/scutil";

/// `kill`, by absolute path.
const KILL: &str = "/bin/kill";

/// Most characters of a failed command's stderr kept in the error message.
const MAX_STDERR_CHARS: usize = 200;

/// Routes added by this process, removed on drop (in reverse order) so that
/// early errors leave the routing table clean too.
struct InstalledRoutes {
    routes: Vec<RouteArgs>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add(&mut self, route: RouteArgs) -> Result<(), Box<dyn std::error::Error>> {
        install_route(&route)?;
        self.routes.push(route);
        Ok(())
    }

    fn cleanup(&mut self) {
        for RouteArgs { delete, .. } in self.routes.drain(..).rev() {
            if let Err(err) = run_cmd(ROUTE, &delete) {
                warn!(route = %delete.join(" "), %err, "failed to remove route");
            }
        }
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// The routes to the servers around the tunnel `utun`, for the watch that
/// follows network changes. `installed` is shared with the owner of the
/// tunnel, which removes what is installed at the end.
struct ServerRoutes {
    utun: String,
    installed: Arc<Mutex<InstalledRoutes>>,
}

impl Router for ServerRoutes {
    type Route = RouteArgs;

    fn outside(&self, server: IpAddr) -> Result<Option<RouteArgs>, Box<dyn std::error::Error>> {
        let family = Family::of_addr(&server);
        let out = Command::new(NETSTAT)
            .args(macos_net::netstat_args(family))
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(format!("`netstat -nr` exited with {}", out.status).into());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let default = macos_net::parse_netstat_default(&text, family, &self.utun);
        Ok(default
            .map(|default| macos_net::bypass_route(server, &default))
            .transpose()?)
    }

    fn add(&mut self, route: &RouteArgs) -> Result<(), Box<dyn std::error::Error>> {
        lock_routes(&self.installed).add(route.clone())
    }

    fn replace(
        &mut self,
        old: &RouteArgs,
        new: &RouteArgs,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut installed = lock_routes(&self.installed);
        // Usually gone already with the address of the old network.
        if let Err(err) = run_cmd(ROUTE, &old.delete) {
            debug!(%err, "the old route to the server was not there");
        }
        install_route(new)?;
        info!(route = %new.add.join(" "), "route to the server renewed");
        if let Some(slot) = installed.routes.iter_mut().find(|route| *route == old) {
            slot.clone_from(new);
        }
        Ok(())
    }
}

/// Adds `route`, in place of one that a killed service left behind.
fn install_route(route: &RouteArgs) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(clear) = &route.clear {
        // Fails when there is nothing to delete, the usual case.
        let _ = Command::new(ROUTE)
            .args(clear)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    run_cmd(ROUTE, &route.add)
}

fn lock_routes(routes: &Mutex<InstalledRoutes>) -> MutexGuard<'_, InstalledRoutes> {
    routes.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Brings the tunnel up and runs it until SIGINT, SIGTERM (`alpha down`)
/// or SIGHUP.
pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    // Keys, peers and the HTTPS server name (resolved once, before the
    // routes exist) for the portable loop. Nothing on the host has changed
    // yet, so a signal may still end the process here.
    let setup = TunnelSetup::load(&config).map_err(|e| e as Box<dyn std::error::Error>)?;
    let control = Control::new();
    runtime()?.block_on(run_async(&config, setup, ifname, &control, None))
}

/// Brings the tunnel of `setup` up and runs it until `control` is stopped;
/// the caller reads its counters and events through `control` (the desktop
/// service, `ROADMAP.md` T-20.4). Signals are left to the caller, and no
/// PID file is written: `alpha down` does not reach this tunnel. All names
/// are looked up at the DNS servers `dns` while it runs.
pub fn run(
    config: &Config,
    setup: TunnelSetup,
    dns: &[IpAddr],
    ifname: &str,
    control: Arc<Control>,
) -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(run_async(config, setup, ifname, &control, Some(dns)))
}

/// DNS servers of the tunnel in the dynamic store, taken back on drop.
struct SystemDns;

impl SystemDns {
    fn apply(dns: &[IpAddr]) -> Result<Self, Box<dyn std::error::Error>> {
        // Made first: a failure below also removes what was stored.
        let this = Self;
        let answer = scutil(&macos_net::dns_set_script(dns))?;
        if !macos_net::dns_is_set(&answer, dns) {
            let reason: String = answer.trim().chars().take(MAX_STDERR_CHARS).collect();
            return Err(format!("scutil did not store the DNS servers: {reason}").into());
        }
        info!(servers = dns.len(), "DNS of the tunnel is set");
        Ok(this)
    }
}

impl Drop for SystemDns {
    fn drop(&mut self) {
        reset_dns();
    }
}

/// Removes the DNS settings of the tunnel. Without any it does nothing.
pub fn reset_dns() {
    if let Err(err) = scutil(&macos_net::dns_remove_script()) {
        warn!(%err, "failed to remove the DNS settings of the tunnel");
    }
}

/// Runs `scutil` with `script` on its standard input and returns its answer.
fn scutil(script: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut child = Command::new(SCUTIL)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Taken out of the child, so it is closed before the wait.
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(script.as_bytes()),
        None => Ok(()),
    };
    let out = child.wait_with_output()?;
    written?;
    if !out.status.success() {
        return Err(format!("`{SCUTIL}` exited with {}", out.status).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// Sends SIGTERM to the `alpha up` that runs with this `--interface`.
pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    macos_net::validate_ifname(ifname)?;
    let pid = pidfile::running_pid(&pid_file_path(ifname))?;
    let status = Command::new(KILL)
        .args(["-TERM", &pid.to_string()])
        .status()?;
    if !status.success() {
        return Err(format!("failed to send SIGTERM to pid {pid}").into());
    }
    Ok(())
}

/// Sets the tunnel up, runs the client loop until `control` stops it and
/// undoes the setup. `dns`: the DNS servers for the desktop service, `None`
/// for `alpha up`. That one leaves DNS alone, SIGINT, SIGTERM and SIGHUP
/// stop it, and a PID file lets `alpha down` find it.
async fn run_async(
    config: &Config,
    mut setup: TunnelSetup,
    ifname: &str,
    control: &Arc<Control>,
    dns: Option<&[IpAddr]>,
) -> Result<(), Box<dyn std::error::Error>> {
    macos_net::validate_ifname(ifname)?;
    if config.https.is_some() {
        return Err("the HTTPS transport server ([https]) runs on Linux only".into());
    }
    let mtu = setup.mtu();

    // From here on a signal only asks the loop to stop, and the guards
    // below undo what was done.
    let _pid_guard = if dns.is_none() {
        stop_on_signals(control)?;
        Some(PidFile::acquire(pid_file_path(ifname))?)
    } else {
        None
    };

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
    let installed = Arc::new(Mutex::new(InstalledRoutes::new()));
    install_routes(&utun, &plan, &mut lock_routes(&installed))?;
    let dns = dns.unwrap_or_default();
    let _dns = if dns.is_empty() {
        None
    } else {
        SystemDns::apply(dns)
            .inspect_err(|err| {
                warn!(%err, "the DNS servers of the profile were not applied");
                control.dns_failed();
            })
            .ok()
    };
    // Dropped before the routes, which it may be replacing.
    let late = setup.late_https_addrs();
    let _uplink = UplinkWatch::start(
        ServerRoutes {
            utun: utun.clone(),
            installed: Arc::clone(&installed),
        },
        Tunnel {
            addresses: &config.interface.address,
            allowed: setup.allowed_ips(),
            servers: setup.server_addrs(),
            late,
        },
        &lock_routes(&installed).routes,
        {
            let control = Arc::clone(control);
            move || control.is_stalled()
        },
        {
            let control = Arc::clone(control);
            move |uplink: Uplink| uplink.tell(&control)
        },
    )?;

    info!(ifname, interface = %utun, mtu, "macOS utun interface is up");

    let result = client::run_threaded(setup, Arc::clone(&dev), control).await;
    // `_uplink`, `_dns`, `installed` and `_pid_guard` clean up on drop, after
    // the loop.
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
fn routed_into(prefix: &IpNet, utun: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a tunnel both programs of this macOS version name the same
    /// default route, so the watch recognises the routes of the start.
    #[test]
    fn netstat_and_route_agree_on_the_default_route() {
        for family in [Family::V4, Family::V6] {
            let out = Command::new(NETSTAT)
                .args(macos_net::netstat_args(family))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                macos_net::parse_netstat_default(&text, family, "utun65535"),
                detect_default_route(family).ok(),
                "{text}"
            );
        }
    }
}
