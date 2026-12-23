//! Windows client TUN, UDP, and routing implementation using `tokio`, `tun-rs`
//! (Wintun backend), and Windows `netsh`/`route` commands (`ROADMAP.md` T-08).
//!
//! Requires `wintun.dll` next to `alpha.exe` (or in `System32`) and Administrator
//! privileges. See `docs/windows.md` for installation instructions.
//!
//! The client also speaks the HTTPS transport (`SPEC.md` §12) with the same
//! automatic UDP ↔ HTTPS switch as on Linux (`ROADMAP.md` T-17). The packet
//! loop is the portable one shared with macOS and Android
//! (`alpha_cli::client`, `ROADMAP.md` T-15), in its variant on OS threads
//! (`client::run_threaded`, T-14.7); this file sets up wintun, addresses and
//! routes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use alpha_cli::client::{self, Control, TunnelSetup};
use alpha_core::endpoint::EndpointRole;
use ipnet::IpNet;
use tracing::{debug, info, warn};
use tun_rs::DeviceBuilder;

use super::uplink::{Router, Tunnel, Uplink, UplinkWatch};
use super::windows_net::{self, RouteCommand};
use crate::config::Config;

/// Wintun ring buffer size in bytes (the driver allows 128 KiB to 64 MiB).
const WINTUN_RING_CAPACITY: u32 = 0x80_0000;

/// Tracks routes added on Windows and removes them automatically on drop.
struct InstalledRoutes {
    routes: Vec<RouteCommand>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add_route(&mut self, route: RouteCommand) -> Result<(), Box<dyn std::error::Error>> {
        install_route(&route)?;
        self.routes.push(route);
        Ok(())
    }

    fn cleanup(&mut self) {
        for RouteCommand {
            program, delete, ..
        } in self.routes.drain(..).rev()
        {
            if let Err(err) = run_cmd(program, &delete) {
                warn!(program, route = %delete.join(" "), %err, "failed to remove Windows route");
            }
        }
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// The routes to the servers around the tunnel, for the watch that follows
/// network changes. `installed` is shared with the owner of the tunnel,
/// which removes what is installed at the end.
struct ServerRoutes {
    installed: Arc<Mutex<InstalledRoutes>>,
}

impl Router for ServerRoutes {
    type Route = RouteCommand;

    fn outside(&self, server: IpAddr) -> Result<Option<RouteCommand>, Box<dyn std::error::Error>> {
        // The tunnel has two halves and no default route of its own.
        Ok(windows_net::bypass_route(
            server,
            detect_default_gateway_v4,
            detect_default_gateway_v6,
        ))
    }

    fn add(&mut self, route: &RouteCommand) -> Result<(), Box<dyn std::error::Error>> {
        lock_routes(&self.installed).add_route(route.clone())
    }

    fn replace(
        &mut self,
        old: &RouteCommand,
        new: &RouteCommand,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut installed = lock_routes(&self.installed);
        // Windows may have removed it with the old network.
        if let Err(err) = run_cmd(old.program, &old.delete) {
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
fn install_route(route: &RouteCommand) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(clear) = &route.clear {
        // Fails when there is nothing to delete, the usual case.
        let _ = run_quiet("route", clear);
    }
    run_cmd(route.program, &route.add)
}

fn lock_routes(routes: &Mutex<InstalledRoutes>) -> MutexGuard<'_, InstalledRoutes> {
    routes.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Brings the tunnel up and runs it until Ctrl+C. DNS settings are left
/// alone.
pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    // Keys, peers and the HTTPS server name (resolved once, before the
    // routes exist) for the portable loop (`ROADMAP.md` T-15).
    let setup = TunnelSetup::load(&config).map_err(|e| e as Box<dyn std::error::Error>)?;
    let control = Control::new();
    let stopper = Arc::clone(&control);
    runtime()?.block_on(async move {
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("received Ctrl+C, shutting down");
                stopper.stop();
            }
        });
        run_async(&config, setup, ifname, &control, None).await
    })
}

/// Brings the tunnel of `setup` up with exactly the DNS servers `dns` on
/// the adapter, sends the lookups of all names to them and runs it until
/// `control` is stopped; the caller reads its counters and events through
/// `control` (the desktop service, `ROADMAP.md` T-20.4). Signals are left to
/// the caller.
pub fn run(
    config: &Config,
    setup: TunnelSetup,
    dns: &[IpAddr],
    ifname: &str,
    control: Arc<Control>,
) -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(run_async(config, setup, ifname, &control, Some(dns)))
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

pub fn down(_ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    Err("on Windows, stop the running `alpha up` process with Ctrl+C".into())
}

/// Sets the tunnel up, runs the client loop until `control` stops it and
/// removes the routes. `dns`: the DNS servers of the adapter, `None` to
/// leave them alone (`alpha up`).
async fn run_async(
    config: &Config,
    mut setup: TunnelSetup,
    ifname: &str,
    control: &Arc<Control>,
    dns: Option<&[IpAddr]>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    if config.https.is_some() {
        return Err("the HTTPS transport server ([https]) runs on Linux only".into());
    }
    let mtu = setup.mtu();

    // Packets run on OS threads with blocking Wintun calls
    // (`client::run_threaded`, `ROADMAP.md` T-14.7). An 8 MiB ring, as in
    // wireguard-go, absorbs bursts while a thread is busy sealing.
    let dev = Arc::new(
        DeviceBuilder::new()
            .name(ifname)
            .mtu(mtu)
            .ring_capacity(WINTUN_RING_CAPACITY)
            .build_sync()?,
    );

    for family in ["ipv4", "ipv6"] {
        if let Err(err) = run_cmd("netsh", &no_address_probe_args(ifname, family)) {
            warn!(%err, "the addresses of the tunnel may take a few seconds to work");
        }
    }
    for addr in &config.interface.address {
        match addr {
            IpNet::V4(net) => {
                let ip = net.addr().to_string();
                let mask = net.netmask().to_string();
                run_cmd(
                    "netsh",
                    &[
                        "interface".to_owned(),
                        "ipv4".to_owned(),
                        "add".to_owned(),
                        "address".to_owned(),
                        format!("name={ifname}"),
                        format!("address={ip}"),
                        format!("mask={mask}"),
                    ],
                )?;
            }
            IpNet::V6(net) => {
                // With the prefix length of the config: without it netsh
                // makes the address an on-link /64 (`ROADMAP.md` T-23.7).
                if let Err(err) = run_cmd("netsh", &ipv6_address_args(ifname, net, true)) {
                    warn!(
                        %err,
                        "netsh refused the IPv6 prefix length; adding the address without it"
                    );
                    run_cmd("netsh", &ipv6_address_args(ifname, net, false))?;
                }
            }
        }
    }

    if let Some(dns) = dns {
        set_dns(ifname, dns)?;
    }

    let installed = Arc::new(Mutex::new(InstalledRoutes::new()));
    if setup.role() == EndpointRole::Initiator {
        install_client_routes_windows(
            ifname,
            setup.allowed_ips(),
            setup.server_addrs(),
            &mut lock_routes(&installed),
        )?;
    }
    let _nrpt = match dns {
        Some(dns) if !dns.is_empty() => NrptRule::apply(dns)
            .inspect_err(|err| {
                warn!(%err, "names may still be looked up around the tunnel");
                control.dns_failed();
            })
            .ok(),
        _ => None,
    };
    // Dropped before the routes, which it may be replacing.
    let late = setup.late_https_addrs();
    let _uplink = UplinkWatch::start(
        ServerRoutes {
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

    info!(ifname, mtu, "Windows wintun interface is up");

    let result = client::run_threaded(setup, dev, control).await;
    // `_uplink` stops, `_nrpt` goes and `installed` removes the routes on
    // drop, after the loop has ended.
    result.map_err(|e| e as Box<dyn std::error::Error>)
}

fn install_client_routes_windows(
    ifname: &str,
    allowed_lists: &[Vec<IpNet>],
    server_endpoints: &[IpAddr],
    installed: &mut InstalledRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    let routes = windows_net::plan_client_routes(
        ifname,
        allowed_lists,
        server_endpoints,
        detect_default_gateway_v4,
        detect_default_gateway_v6,
    )?;
    for route in routes {
        installed.add_route(route)?;
    }
    Ok(())
}

/// Gives the adapter exactly the DNS servers `dns` (see
/// [`windows_net::dns_commands`]). The settings go with the adapter when
/// the tunnel stops.
fn set_dns(ifname: &str, dns: &[IpAddr]) -> Result<(), Box<dyn std::error::Error>> {
    for cmd in windows_net::dns_commands(ifname, dns) {
        match run_cmd("netsh", &cmd.args) {
            Ok(()) => {}
            Err(err) if cmd.clears => {
                warn!(%err, "could not clear the DNS servers of a family");
            }
            Err(err) => return Err(err),
        }
    }
    if !dns.is_empty() {
        info!(ifname, servers = dns.len(), "DNS servers set on the tunnel");
    }
    Ok(())
}

/// The rule that sends every lookup to the DNS servers of the tunnel (see
/// [`windows_net::nrpt_add_args`]), removed on drop.
struct NrptRule;

impl NrptRule {
    fn apply(dns: &[IpAddr]) -> Result<Self, Box<dyn std::error::Error>> {
        if run_quiet("reg", &["query", windows_net::NRPT_GROUP_POLICY]).is_ok() {
            return Err(
                "a group policy of this computer decides which DNS servers are used".into(),
            );
        }
        // Made first: a failure below also removes the values written so far.
        let this = Self;
        for args in windows_net::nrpt_add_args(dns) {
            run_quiet("reg", &args)?;
        }
        reload_dns_client()?;
        info!(servers = dns.len(), "all names are looked up in the tunnel");
        Ok(this)
    }
}

impl Drop for NrptRule {
    fn drop(&mut self) {
        reset_dns();
    }
}

/// Removes the rule of [`NrptRule`]. Without one it does nothing.
pub fn reset_dns() {
    // `reg` fails when there is no rule.
    if run_quiet("reg", &windows_net::nrpt_delete_args()).is_ok() {
        if let Err(err) = reload_dns_client() {
            warn!(%err, "Windows may use the DNS servers of the tunnel until it restarts");
        }
    }
}

/// Makes the DNS client of Windows read its rules again and forget the
/// answers it got under the old ones.
fn reload_dns_client() -> Result<(), Box<dyn std::error::Error>> {
    run_quiet("sc", &["control", "dnscache", "paramchange"])?;
    if let Err(err) = run_quiet("ipconfig", &["/flushdns"]) {
        debug!(%err, "the cached DNS answers stay until they expire");
    }
    Ok(())
}

/// Runs a command whose failure the caller explains, without its output.
fn run_quiet<A: AsRef<str>>(program: &str, args: &[A]) -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let status = Command::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("`{program} {}` exited with {status}", args.join(" ")).into());
    }
    Ok(())
}

fn validate_ifname(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    if ifname.is_empty()
        || ifname.len() > 15
        || !ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid interface name".into());
    }
    Ok(())
}

/// `netsh` arguments that turn off the search for a duplicate address on
/// `ifname`. Nobody else is on the tunnel, and an IPv4 address cannot be used
/// for the first seconds, while Windows waits for an answer
/// (`ROADMAP.md` T-24.2).
fn no_address_probe_args(ifname: &str, family: &str) -> Vec<String> {
    vec![
        "interface".to_owned(),
        family.to_owned(),
        "set".to_owned(),
        "interface".to_owned(),
        format!("interface={ifname}"),
        "dadtransmits=0".to_owned(),
        "store=active".to_owned(),
    ]
}

/// `netsh` arguments that add the IPv6 address `net` to `ifname`, as
/// `address=fd77::2/128` with `with_prefix`, else as `address=fd77::2`.
fn ipv6_address_args(ifname: &str, net: &ipnet::Ipv6Net, with_prefix: bool) -> Vec<String> {
    let address = if with_prefix {
        net.to_string()
    } else {
        net.addr().to_string()
    };
    vec![
        "interface".to_owned(),
        "ipv6".to_owned(),
        "add".to_owned(),
        "address".to_owned(),
        format!("interface={ifname}"),
        format!("address={address}"),
    ]
}

fn run_cmd(program: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new(program).args(args).status()?;
    if !status.success() {
        return Err(format!("`{program} {}` exited with {status}", args.join(" ")).into());
    }
    Ok(())
}

/// The gateway of the host's own IPv4 default route.
fn detect_default_gateway_v4() -> Option<Ipv4Addr> {
    let out = Command::new("route")
        .args(["PRINT", "0.0.0.0"])
        .output()
        .ok()?;
    windows_net::parse_default_gateway_v4(&String::from_utf8_lossy(&out.stdout))
}

/// The gateway of the host's own IPv6 default route and the index of the
/// physical interface it goes through.
fn detect_default_gateway_v6() -> Option<(Ipv6Addr, u32)> {
    let out = Command::new("netsh")
        .args(["interface", "ipv6", "show", "route"])
        .output()
        .ok()?;
    windows_net::parse_default_gateway_v6(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_address_keeps_the_prefix_length_of_the_config() {
        let net: ipnet::Ipv6Net = "fd77::2/128".parse().unwrap();
        assert_eq!(
            ipv6_address_args("alpha0", &net, true),
            [
                "interface",
                "ipv6",
                "add",
                "address",
                "interface=alpha0",
                "address=fd77::2/128"
            ]
        );
        // The fallback for a netsh that refuses the prefix length.
        assert_eq!(
            ipv6_address_args("alpha0", &net, false).last().unwrap(),
            "address=fd77::2"
        );
    }
}
