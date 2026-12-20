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

use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;

use alpha_cli::client::{self, Control, TunnelSetup};
use alpha_core::endpoint::EndpointRole;
use ipnet::IpNet;
use tracing::{info, warn};
use tun_rs::DeviceBuilder;

use super::windows_net;
use crate::config::Config;

/// Wintun ring buffer size in bytes (the driver allows 128 KiB to 64 MiB).
const WINTUN_RING_CAPACITY: u32 = 0x80_0000;

/// Tracks routes added on Windows and removes them automatically on drop.
struct InstalledRoutes {
    routes: Vec<(&'static str, Vec<String>)>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add_route(
        &mut self,
        program: &'static str,
        add_args: Vec<String>,
        del_args: Vec<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        run_cmd(program, &add_args)?;
        self.routes.push((program, del_args));
        Ok(())
    }

    fn cleanup(&mut self) {
        for (program, args) in self.routes.drain(..).rev() {
            if let Err(err) = run_cmd(program, &args) {
                warn!(program, route = %args.join(" "), %err, "failed to remove Windows route");
            }
        }
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        self.cleanup();
    }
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
/// the adapter and runs it until `control` is stopped; the caller reads its
/// counters and events through `control` (the desktop service,
/// `ROADMAP.md` T-20.4). Signals are left to the caller.
// Served by the desktop service once its named pipe is in place.
#[allow(dead_code)]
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
    setup: TunnelSetup,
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

    let mut installed = InstalledRoutes::new();
    if setup.role() == EndpointRole::Initiator {
        install_client_routes_windows(
            ifname,
            setup.allowed_ips(),
            setup.server_addrs(),
            &mut installed,
        )?;
    }

    info!(ifname, mtu, "Windows wintun interface is up");

    let result = client::run_threaded(setup, dev, control).await;
    // `installed` removes the routes on drop, after the loop has ended.
    result.map_err(|e| e as Box<dyn std::error::Error>)
}

fn install_client_routes_windows(
    ifname: &str,
    allowed_lists: &[Vec<IpNet>],
    server_endpoints: &[IpAddr],
    installed: &mut InstalledRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    let has_default_v4 = allowed_lists
        .iter()
        .flatten()
        .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V4(_)));
    let has_default_v6 = allowed_lists
        .iter()
        .flatten()
        .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V6(_)));

    if has_default_v4 {
        let gw = detect_default_gateway_v4()
            .ok_or("full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found")?;
        for ip in server_endpoints {
            if let IpAddr::V4(v4) = ip {
                let host = v4.to_string();
                installed.add_route(
                    "route",
                    vec![
                        "ADD".to_owned(),
                        host.clone(),
                        "MASK".to_owned(),
                        "255.255.255.255".to_owned(),
                        gw.clone(),
                    ],
                    vec!["DELETE".to_owned(), host],
                )?;
            }
        }
        // Split /1 routes avoid overwriting the host's default route.
        for dst in ["0.0.0.0/1", "128.0.0.0/1"] {
            installed.add_route(
                "netsh",
                vec![
                    "interface".to_owned(),
                    "ipv4".to_owned(),
                    "add".to_owned(),
                    "route".to_owned(),
                    dst.to_owned(),
                    ifname.to_owned(),
                ],
                vec![
                    "interface".to_owned(),
                    "ipv4".to_owned(),
                    "delete".to_owned(),
                    "route".to_owned(),
                    dst.to_owned(),
                    ifname.to_owned(),
                ],
            )?;
        }
    }

    if has_default_v6 {
        let (gw, if_index) = detect_default_gateway_v6()
            .ok_or("full tunnel ::/0 requested, but no IPv6 default gateway found")?;
        for ip in server_endpoints {
            if let IpAddr::V6(v6) = ip {
                let (add, del) = server_bypass_route_v6(*v6, &gw, if_index);
                installed.add_route("netsh", add, del)?;
            }
        }
        // Split /1 routes avoid overwriting the host's IPv6 default route.
        for dst in ["::/1", "8000::/1"] {
            installed.add_route(
                "netsh",
                vec![
                    "interface".to_owned(),
                    "ipv6".to_owned(),
                    "add".to_owned(),
                    "route".to_owned(),
                    dst.to_owned(),
                    ifname.to_owned(),
                ],
                vec![
                    "interface".to_owned(),
                    "ipv6".to_owned(),
                    "delete".to_owned(),
                    "route".to_owned(),
                    dst.to_owned(),
                    ifname.to_owned(),
                ],
            )?;
        }
    }

    for prefix in allowed_lists.iter().flatten() {
        if prefix.prefix_len() == 0 {
            continue;
        }
        let family = match prefix {
            IpNet::V4(_) => "ipv4",
            IpNet::V6(_) => "ipv6",
        };
        let pfx = prefix.to_string();
        installed.add_route(
            "netsh",
            vec![
                "interface".to_owned(),
                family.to_owned(),
                "add".to_owned(),
                "route".to_owned(),
                pfx.clone(),
                ifname.to_owned(),
            ],
            vec![
                "interface".to_owned(),
                family.to_owned(),
                "delete".to_owned(),
                "route".to_owned(),
                pfx,
                ifname.to_owned(),
            ],
        )?;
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

fn detect_default_gateway_v4() -> Option<String> {
    let out = Command::new("route")
        .args(["PRINT", "0.0.0.0"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            return Some(cols[2].to_owned());
        }
    }
    None
}

/// Finds the IPv6 default route of the host: its gateway and the index of
/// the physical interface it goes through.
fn detect_default_gateway_v6() -> Option<(String, u32)> {
    let out = Command::new("netsh")
        .args(["interface", "ipv6", "show", "route"])
        .output()
        .ok()?;
    parse_default_gateway_v6(&String::from_utf8_lossy(&out.stdout))
}

/// Parses `netsh interface ipv6 show route`:
/// `Publish Type Met Prefix Idx Gateway/Interface Name`. A default route
/// whose last column is an interface name (on-link) has no gateway and is
/// skipped.
fn parse_default_gateway_v6(text: &str) -> Option<(String, u32)> {
    text.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.as_slice() {
            [_, _, _, "::/0", idx, gw, ..] if gw.parse::<std::net::Ipv6Addr>().is_ok() => {
                Some(((*gw).to_owned(), idx.parse().ok()?))
            }
            _ => None,
        }
    })
}

/// `netsh` arguments that add and delete the host route to a server's IPv6
/// address through the physical interface `if_index` and its gateway, so
/// that tunnel packets bypass the tunnel. The interface must be named: the
/// gateway is usually link-local (`fe80::1`), valid only on that interface.
fn server_bypass_route_v6(
    server: std::net::Ipv6Addr,
    gw: &str,
    if_index: u32,
) -> (Vec<String>, Vec<String>) {
    let prefix = format!("prefix={server}/128");
    let interface = format!("interface={if_index}");
    let add = vec![
        "interface".to_owned(),
        "ipv6".to_owned(),
        "add".to_owned(),
        "route".to_owned(),
        prefix.clone(),
        interface.clone(),
        format!("nexthop={gw}"),
    ];
    let del = vec![
        "interface".to_owned(),
        "ipv6".to_owned(),
        "delete".to_owned(),
        "route".to_owned(),
        prefix,
        interface,
        format!("nexthop={gw}"),
    ];
    (add, del)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "\r
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\r
-------  --------  ---  ------------------------  ---  ------------------------\r
No       System    256  ::/0                       21  alpha0\r
No       Manual    256  ::/0                       12  fe80::1\r
No       System    256  ::1/128                     1  Loopback Pseudo-Interface 1\r
";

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

    #[test]
    fn default_gateway_v6_takes_gateway_and_interface_index() {
        assert_eq!(
            parse_default_gateway_v6(ROUTES),
            Some(("fe80::1".to_owned(), 12))
        );
    }

    #[test]
    fn negative_default_gateway_v6_skips_on_link_and_garbage() {
        assert_eq!(parse_default_gateway_v6(""), None);
        assert_eq!(
            parse_default_gateway_v6("No System 256 ::/0 21 alpha0\n"),
            None
        );
        assert_eq!(
            parse_default_gateway_v6("No Manual 256 ::/0 x fe80::1\n"),
            None
        );
        assert_eq!(
            parse_default_gateway_v6("No Manual 256 ::1/128 1 fe80::1\n"),
            None
        );
    }

    #[test]
    fn bypass_route_v6_goes_through_physical_interface() {
        let (add, del) = server_bypass_route_v6("2001:db8::10".parse().unwrap(), "fe80::1", 12);
        assert_eq!(
            add.join(" "),
            "interface ipv6 add route prefix=2001:db8::10/128 interface=12 nexthop=fe80::1"
        );
        assert_eq!(
            del.join(" "),
            "interface ipv6 delete route prefix=2001:db8::10/128 interface=12 nexthop=fe80::1"
        );
        assert!(!add.iter().any(|a| a.contains("alpha0")));
    }
}
