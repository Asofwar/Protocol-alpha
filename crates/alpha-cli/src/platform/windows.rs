//! Windows client TUN, UDP, and routing implementation using `tokio`, `tun-rs`
//! (Wintun backend), and Windows `netsh`/`route` commands (`ROADMAP.md` T-08).
//!
//! Requires `wintun.dll` next to `alpha.exe` (or in `System32`) and Administrator
//! privileges. See `docs/windows.md` for installation instructions.
//!
//! The client also speaks the HTTPS transport (`SPEC.md` §12) with the same
//! automatic UDP ↔ HTTPS switch as on Linux (`ROADMAP.md` T-17): one tokio
//! loop runs the packets, the timers and the transport supervisor.

use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_cli::transport::https_client::{start_client, HttpsClient, HttpsClientSettings};
use alpha_cli::transport::select::{Supervisor, TransportMode};
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::Tai64n;
use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep_until, Instant, MissedTickBehavior};
use tracing::{debug, info, warn};
use tun_rs::DeviceBuilder;

use crate::config::Config;
use crate::keys::{parse_public_key_b64, read_private_key_file, read_psk_file};
use crate::platform::{https_client_settings, HTTPS_INBOUND_DEPTH};
use crate::routing::RoutingTable;

/// How often the transport supervisor runs (`SPEC.md` §12.8), as on Linux.
const SUPERVISOR_PERIOD: Duration = Duration::from_secs(1);

/// Maximum UDP datagram receive buffer size.
const MAX_UDP_BUF: usize = 2048;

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

pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    if config.https.is_some() {
        return Err("the HTTPS transport server ([https]) runs on Linux only".into());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_async(config, ifname))
}

pub fn down(_ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    Err("on Windows, stop the running `alpha up` process with Ctrl+C".into())
}

async fn run_async(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    let local_static = read_private_key_file(&config.interface.private_key_file)?;
    let mtu = config.interface.effective_mtu();
    let role = if config.interface.listen_port.is_some() {
        EndpointRole::Responder
    } else {
        EndpointRole::Initiator
    };

    let mut peer_configs = Vec::with_capacity(config.peers.len());
    let mut allowed_lists = Vec::with_capacity(config.peers.len());
    let mut server_endpoints = Vec::new();
    // The peer reached over HTTPS too (config validation allows one).
    let mut https_peer = None;
    for (idx, peer) in config.peers.iter().enumerate() {
        let public_key = parse_public_key_b64(&peer.public_key)?;
        let psk = match &peer.psk_file {
            Some(path) => Some(read_psk_file(path)?),
            None => None,
        };
        let mode = peer.effective_transport();
        if let Some(ep) = peer.endpoint {
            if mode != TransportMode::Https {
                server_endpoints.push(ep.ip());
            }
        }
        if let Some(settings) = https_client_settings(peer, &public_key)? {
            server_endpoints.extend(settings.addrs.iter().map(SocketAddr::ip));
            https_peer = Some((PeerId(idx), mode, peer.endpoint, settings));
        }
        allowed_lists.push(peer.allowed_ips.clone());
        peer_configs.push(PeerConfig {
            public_key,
            psk,
            // SPEC §12.8: `https` never uses UDP; its address is set by the
            // supervisor once the HTTPS connection is up.
            endpoint: match mode {
                TransportMode::Https => None,
                TransportMode::Udp | TransportMode::Auto => peer.endpoint.map(PeerAddr::Udp),
            },
            keepalive_secs: peer.keepalive,
        });
    }
    server_endpoints.sort_unstable();
    server_endpoints.dedup();

    let mut ep_cfg = EndpointConfig::new(role, local_static);
    ep_cfg.tun_mtu = mtu;
    ep_cfg.padding_mode = config.interface.effective_padding();

    let mut endpoint = Endpoint::new(ep_cfg, peer_configs);
    let routing = RoutingTable::new(allowed_lists.clone());

    let bind_addr: SocketAddr = match config.interface.listen_port {
        Some(port) => SocketAddr::from(([0, 0, 0, 0], port)),
        None => SocketAddr::from(([0, 0, 0, 0], 0)),
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    info!(ifname, bind = %udp.local_addr()?, "UDP socket bound");

    let mut https = match https_peer {
        Some((peer, mode, udp_endpoint, settings)) => {
            let https = ClientHttps::start(peer, mode, udp_endpoint, settings)?;
            info!(?mode, "HTTPS transport client ready");
            Some(https)
        }
        None => None,
    };

    let dev = DeviceBuilder::new().name(ifname).mtu(mtu).build_async()?;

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
                run_cmd(
                    "netsh",
                    &[
                        "interface".to_owned(),
                        "ipv6".to_owned(),
                        "add".to_owned(),
                        "address".to_owned(),
                        format!("interface={ifname}"),
                        format!("address={}", net.addr()),
                    ],
                )?;
            }
        }
    }

    let mut installed = InstalledRoutes::new();
    if role == EndpointRole::Initiator {
        install_client_routes_windows(ifname, &allowed_lists, &server_endpoints, &mut installed)?;
    }

    let start = Instant::now();
    let mut next_tick_at = Instant::now() + Duration::from_secs(1);
    let mut udp_buf = vec![0u8; MAX_UDP_BUF];
    let mut tun_buf = vec![0u8; usize::from(mtu) + 64];
    let mut supervisor_tick = interval(SUPERVISOR_PERIOD);
    supervisor_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    info!(ifname, mtu, "Windows wintun interface is up");

    let client = https.as_ref().map(|h| Arc::clone(&h.client));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down");
                break;
            }
            res = udp.recv_from(&mut udp_buf) => {
                let (len, src) = match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "UDP receive error");
                        continue;
                    }
                };
                let now = start.elapsed();
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    continue;
                };
                let actions = endpoint.handle_datagram(now, unix_now, PeerAddr::Udp(src), &udp_buf[..len], &mut OsRng);
                dispatch_actions(actions, &udp, client.as_deref(), &dev, &routing, start, &mut next_tick_at).await;
            }
            res = dev.recv(&mut tun_buf) => {
                let len = match res {
                    Ok(n) => n,
                    Err(err) => {
                        warn!(%err, "TUN receive error");
                        continue;
                    }
                };
                let pkt = &tun_buf[..len];
                if let Some(peer_id) = routing.lookup_destination(pkt) {
                    let now = start.elapsed();
                    let Ok(unix_now) = current_tai64n() else {
                        warn!("system clock unavailable");
                        continue;
                    };
                    let actions = endpoint.send_ip_packet(now, unix_now, peer_id, pkt, &mut OsRng);
                    dispatch_actions(actions, &udp, client.as_deref(), &dev, &routing, start, &mut next_tick_at).await;
                }
            }
            Some((src, bytes)) = recv_https(&mut https) => {
                let now = start.elapsed();
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    continue;
                };
                // SPEC §12.4: each message is parsed like a UDP datagram.
                let actions = endpoint.handle_datagram(now, unix_now, PeerAddr::Https(src), &bytes, &mut OsRng);
                dispatch_actions(actions, &udp, client.as_deref(), &dev, &routing, start, &mut next_tick_at).await;
            }
            _ = supervisor_tick.tick(), if https.is_some() => {
                let Some(https) = https.as_mut() else { continue };
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    continue;
                };
                let actions = https.step(&mut endpoint, start.elapsed(), unix_now);
                dispatch_actions(actions, &udp, client.as_deref(), &dev, &routing, start, &mut next_tick_at).await;
            }
            _ = sleep_until(next_tick_at) => {
                let now = start.elapsed();
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    next_tick_at = Instant::now() + Duration::from_secs(1);
                    continue;
                };
                let actions = endpoint.tick(now, unix_now, &mut OsRng);
                next_tick_at = Instant::now() + Duration::from_secs(1);
                dispatch_actions(actions, &udp, client.as_deref(), &dev, &routing, start, &mut next_tick_at).await;
            }
        }
    }

    Ok(())
}

/// The HTTPS transport client of a Windows tunnel (`SPEC.md` §12): the
/// connection, the messages it received and the transport supervisor.
struct ClientHttps {
    client: Arc<HttpsClient>,
    inbound: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    peer: PeerId,
    sup: Supervisor,
    was_on_https: Option<bool>,
}

impl ClientHttps {
    /// Starts the client on the current tokio runtime, initially disabled;
    /// the supervisor turns it on.
    fn start(
        peer: PeerId,
        mode: TransportMode,
        udp_endpoint: Option<SocketAddr>,
        settings: HttpsClientSettings,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
        let client = start_client(settings, tx);
        // `start_client` hands messages to a std channel so that the Linux
        // packet threads can block on it; this thread moves them into the
        // tokio loop. It ends when the client or the loop goes away.
        let (fwd, inbound) = mpsc::channel(HTTPS_INBOUND_DEPTH);
        std::thread::Builder::new()
            .name("alpha-https-in".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    if fwd.blocking_send(msg).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            client,
            inbound,
            peer,
            sup: Supervisor::new(mode, udp_endpoint),
            was_on_https: None,
        })
    }

    /// One supervisor step (`SPEC.md` §12.8): turns the HTTPS client on or
    /// off and returns the messages to send.
    fn step(&mut self, endpoint: &mut Endpoint, now: Duration, unix_now: Tai64n) -> Vec<Action> {
        let https_remote = self.client.remote_addr();
        let Some(driven) =
            self.sup
                .drive(endpoint, self.peer, now, unix_now, https_remote, &mut OsRng)
        else {
            return Vec::new();
        };
        for on in driven.https_toggles {
            self.client.set_enabled(on);
        }
        // A successful UDP probe moves the peer inside the endpoint.
        let on_https = driven.peer_addr.map(|a| !a.is_udp());
        if on_https.is_some() && on_https != self.was_on_https {
            if let Some(addr) = driven.peer_addr {
                info!(%addr, "tunnel transport");
            }
            self.was_on_https = on_https;
        }
        driven.actions
    }
}

/// Next message received over HTTPS; never resolves without a client.
async fn recv_https(https: &mut Option<ClientHttps>) -> Option<(SocketAddr, Vec<u8>)> {
    match https {
        Some(h) => h.inbound.recv().await,
        None => std::future::pending().await,
    }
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

async fn dispatch_actions(
    actions: Vec<Action>,
    udp: &UdpSocket,
    https: Option<&HttpsClient>,
    dev: &tun_rs::AsyncDevice,
    routing: &RoutingTable,
    start: Instant,
    next_tick_at: &mut Instant,
) {
    for action in actions {
        match action {
            Action::SendDatagram {
                addr: PeerAddr::Udp(dst),
                bytes,
            } => {
                if let Err(err) = udp.send_to(&bytes, dst).await {
                    warn!(addr = %dst, %err, "failed to send UDP datagram");
                }
            }
            Action::SendDatagram {
                addr: PeerAddr::Https(dst),
                bytes,
            } => {
                // One connection: `dst` is its server address, which the
                // supervisor keeps the peer on (`SPEC.md` §12.5). A message
                // that cannot be queued is dropped like a lost datagram.
                let sent = https.is_some_and(|c| c.remote_addr() == Some(dst) && c.send(&bytes));
                if !sent {
                    debug!(addr = %dst, "HTTPS connection gone or queue full, dropping message");
                }
            }
            Action::DeliverIpPacket { peer_id, bytes } => {
                if routing.is_allowed_source(peer_id, &bytes) {
                    if let Err(err) = dev.send(&bytes).await {
                        warn!(?peer_id, %err, "failed to write IP packet to TUN");
                    }
                }
            }
            Action::ScheduleTick { at } => {
                let candidate = start + at;
                if candidate < *next_tick_at {
                    *next_tick_at = candidate;
                }
            }
        }
    }
}

fn current_tai64n() -> Result<Tai64n, Box<dyn std::error::Error>> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos())?)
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
