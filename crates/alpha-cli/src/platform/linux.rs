//! Linux TUN, UDP, and routing implementation using `tokio` and `tun-rs`
//! (`ROADMAP.md` T-07).
//!
//! `alpha up` runs the Linux data plane (`dataplane.rs`). The desktop
//! service runs a client tunnel on the portable loop instead
//! ([`run`], `ROADMAP.md` T-20.4f), which reports state and counters
//! through `client::Control`, and with the same routes.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use alpha_cli::client::{self, Control, InterruptibleTun, TunnelSetup};
use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId};
use ipnet::IpNet;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{info, warn};
use tun_rs::DeviceBuilder;

use crate::config::{peer_pq_public_keys, Config, HttpsFileConfig};
use crate::keys::{parse_public_key_b64, read_psk_file};
use crate::platform::channels::{Group, Identity, Mode};
use crate::platform::dataplane::{self, HttpsSide, Queue};
use crate::platform::pidfile::{self, PidFile};
use crate::platform::uplink::{Router, Tunnel, Uplink, UplinkWatch};
use crate::platform::{https_client_settings, pid_file_path, HTTPS_INBOUND_DEPTH};
use crate::routing::RoutingTable;
use alpha_cli::transport::https::{
    server_tls_config, start_server, ws_path, HttpsHub, HttpsServerSettings,
};
use alpha_cli::transport::https_client::{start_client, HttpsClient, HttpsClientSettings};
use alpha_cli::transport::select::{Supervisor, TransportMode};

mod observer;

/// Requested UDP socket buffer size. With the kernel default (~208 KiB) the
/// server's receive queue overflowed under one bulk TCP flow (7% of
/// datagrams dropped in `scripts/bench-netns.sh`) and throughput fell.
const UDP_SOCKET_BUFFER: usize = 4 << 20;

/// The mark on every route we add, a protocol number without a name in
/// `/etc/iproute2/rt_protos`: tells the route that a killed client left
/// behind from one of the user.
const ROUTE_PROTO: [&str; 2] = ["proto", "164"];

/// One route that `alpha up` adds with `ip`: its address family and the
/// arguments after `ip route add` (destination, `via`, `dev`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    v6: bool,
    args: Vec<String>,
}

impl Route {
    /// A route to `dest` through the interface `dev`.
    fn dev(dest: IpNet, dev: &str) -> Self {
        Self {
            v6: matches!(dest, IpNet::V6(_)),
            args: vec![dest.to_string(), "dev".to_owned(), dev.to_owned()],
        }
    }

    /// A host route to `dest` through the gateway `gw` on `dev`.
    fn via(dest: IpAddr, gw: &str, dev: &str) -> Self {
        Self {
            v6: dest.is_ipv6(),
            args: vec![
                IpNet::from(dest).to_string(),
                "via".to_owned(),
                gw.to_owned(),
                "dev".to_owned(),
                dev.to_owned(),
                // This is the immediate next hop chosen by the kernel, even
                // on uplinks with a /32 or /128 and no connected subnet.
                "onlink".to_owned(),
            ],
        }
    }

    /// The `ip` arguments for `verb` (`add`, `replace` or `del`), with the
    /// mark [`ROUTE_PROTO`] of our routes unless it deletes any such route.
    /// The family option goes before the object, `ip -6 route add ...`:
    /// after `route add`, iproute2 takes `-6` for the destination and fails.
    fn ip_args(&self, verb: &str) -> Vec<String> {
        let mut argv = Vec::with_capacity(self.args.len() + 3);
        if self.v6 {
            argv.push("-6".to_owned());
        }
        argv.push("route".to_owned());
        argv.push(verb.to_owned());
        argv.extend(self.args.iter().cloned());
        if verb != "del" {
            argv.extend(ROUTE_PROTO.map(str::to_owned));
        }
        argv
    }

    /// Whether it leads to one address: the way to a server.
    fn is_host(&self) -> bool {
        self.args
            .first()
            .and_then(|dest| dest.parse::<IpNet>().ok())
            .is_some_and(|dest| dest.prefix_len() == dest.max_prefix_len())
    }

    /// Deletes this route if a client that was killed left it behind; one
    /// of the user has another protocol and stays.
    fn clear_leftover(&self) {
        let mut argv = self.ip_args("del");
        argv.extend(ROUTE_PROTO.map(str::to_owned));
        // Fails when there is nothing to delete, the usual case.
        let _ = Command::new("ip")
            .args(argv)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Tracks routes added by this process and removes them on drop so even early
/// errors leave the host routing table clean.
struct InstalledRoutes {
    routes: Vec<Route>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add_route(&mut self, route: Route) -> Result<(), Box<dyn std::error::Error>> {
        if route.is_host() {
            route.clear_leftover();
        }
        run_ip_cmd(&route.ip_args("add"), &[])?;
        self.routes.push(route);
        Ok(())
    }

    fn cleanup(&mut self) {
        for route in self.routes.drain(..).rev() {
            if let Err(err) = run_ip_cmd(&route.ip_args("del"), &[]) {
                warn!(route = %route.args.join(" "), %err, "failed to remove route");
            }
        }
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// The routes to the servers around the tunnel `ifname`, for the watch that
/// follows network changes. `installed` is shared with the owner of the
/// tunnel, which removes what is installed at the end.
struct ServerRoutes {
    ifname: String,
    installed: Arc<Mutex<InstalledRoutes>>,
}

impl Router for ServerRoutes {
    type Route = Route;

    fn outside(&self, server: IpAddr) -> Result<Option<Route>, Box<dyn std::error::Error>> {
        let family = if server.is_ipv6() { "-6" } else { "-4" };
        let out = Command::new("ip")
            .args([family, "route", "show", "to", "match"])
            .arg(server.to_string())
            .output()?;
        if !out.status.success() {
            let reason = String::from_utf8_lossy(&out.stderr);
            return Err(format!("`ip route show` failed: {}", reason.trim()).into());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(parse_outside_route(server, &text, &self.ifname))
    }

    fn add(&mut self, route: &Route) -> Result<(), Box<dyn std::error::Error>> {
        lock_routes(&self.installed).add_route(route.clone())
    }

    fn replace(&mut self, old: &Route, new: &Route) -> Result<(), Box<dyn std::error::Error>> {
        let mut installed = lock_routes(&self.installed);
        run_ip_cmd(&new.ip_args("replace"), &[])?;
        info!(route = %new.args.join(" "), "route to the server renewed");
        if let Some(slot) = installed.routes.iter_mut().find(|route| *route == old) {
            slot.clone_from(new);
        }
        Ok(())
    }
}

fn lock_routes(routes: &Mutex<InstalledRoutes>) -> std::sync::MutexGuard<'_, InstalledRoutes> {
    routes.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn up(
    config: Config,
    ifname: &str,
    group: Option<Group>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    run_link(config, ifname, Network::Standalone, group)
}

/// Brings the client tunnel of `setup` up and runs it until `control` is
/// stopped; the caller reads its counters and events through `control`
/// (the desktop service, `ROADMAP.md` T-20.4f). The packet loop is the
/// portable one on OS threads (`client::run_threaded`), as on macOS and
/// Windows; the routes are those of `alpha up`. The DNS servers `dns` go
/// to systemd-resolved for the interface. Signals are left to the caller,
/// and no PID file is written: `alpha down` does not reach this tunnel.
pub fn run(
    config: &Config,
    mut setup: TunnelSetup,
    dns: &[IpAddr],
    ifname: &str,
    control: Arc<Control>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    if config.https.is_some() || setup.role() != EndpointRole::Initiator {
        return Err("the service runs client tunnels only".into());
    }
    let routes = plan_client_routes(
        ifname,
        &config.interface.address,
        setup.allowed_ips(),
        setup.server_addrs(),
        endpoint_route,
    )?;
    let mtu = setup.mtu();
    // Blocking reads on their own thread, woken by an event on stop.
    let dev = Arc::new(InterruptibleTun::new(
        DeviceBuilder::new().name(ifname).mtu(mtu).build_sync()?,
    )?);
    configure_interface(config, ifname)?;
    // Declared after `dev`, so dropped first: the routes and the DNS
    // settings go while the interface still exists.
    let installed = Arc::new(Mutex::new(InstalledRoutes::new()));
    install_client_routes(routes, &mut lock_routes(&installed))?;
    let link_dns = LinkDns::apply(ifname, dns);
    if !dns.is_empty() && !link_dns.complete {
        control.dns_failed();
    }
    // Dropped before the routes, which it may be replacing.
    let late = setup.late_https_addrs();
    let _uplink = UplinkWatch::start(
        ServerRoutes {
            ifname: ifname.to_owned(),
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
            let control = Arc::clone(&control);
            move || control.is_stalled()
        },
        {
            let control = Arc::clone(&control);
            move |uplink: Uplink| uplink.tell(&control)
        },
    )?;
    info!(ifname, mtu, "tunnel interface of the service is up");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(client::run_threaded(setup, Arc::clone(&dev), &control));
    // `_uplink`, `link_dns` and `installed` clean up on drop, after the loop.
    result.map_err(|e| e as Box<dyn std::error::Error>)
}

/// DNS servers of the tunnel interface in systemd-resolved, reverted on
/// drop. The settings belong to the interface, so systemd-resolved also
/// drops them when the interface goes away.
struct LinkDns<'a> {
    ifname: &'a str,
    /// Something was set and is to be reverted.
    applied: bool,
    /// Every name goes to the servers.
    complete: bool,
}

impl<'a> LinkDns<'a> {
    /// Sends every DNS query through the tunnel to `dns`, as
    /// `docs/linux-client.md` suggests after `alpha up`. Without
    /// systemd-resolved the settings stay as they are, with a warning.
    fn apply(ifname: &'a str, dns: &[IpAddr]) -> Self {
        let mut this = Self {
            ifname,
            applied: false,
            complete: false,
        };
        if dns.is_empty() {
            return this;
        }
        for args in resolvectl_args(ifname, dns) {
            if let Err(err) = run_resolvectl(&args) {
                warn!(%err, "the DNS servers of the profile were not applied");
                return this;
            }
            // Set after the first command: if the second one fails, the
            // servers are in place and `revert` on drop removes them.
            this.applied = true;
        }
        this.complete = true;
        info!(ifname, servers = dns.len(), "DNS of the tunnel is set");
        this
    }
}

impl Drop for LinkDns<'_> {
    fn drop(&mut self) {
        if self.applied {
            let args = ["revert".to_owned(), self.ifname.to_owned()];
            if let Err(err) = run_resolvectl(&args) {
                warn!(%err, "failed to revert the DNS settings of the tunnel");
            }
        }
    }
}

/// The `resolvectl` commands that set `dns` on `ifname` and route every
/// domain (`~.`) to them.
fn resolvectl_args(ifname: &str, dns: &[IpAddr]) -> [Vec<String>; 2] {
    let mut servers = vec!["dns".to_owned(), ifname.to_owned()];
    servers.extend(dns.iter().map(IpAddr::to_string));
    let domains = vec!["domain".to_owned(), ifname.to_owned(), "~.".to_owned()];
    [servers, domains]
}

fn run_resolvectl(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("resolvectl")
        .args(args)
        .stdin(Stdio::null())
        .status()
        .map_err(|err| format!("cannot run resolvectl (is systemd-resolved installed?): {err}"))?;
    if !status.success() {
        return Err(format!("`resolvectl {}` exited with {status}", args.join(" ")).into());
    }
    Ok(())
}

pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    let pid = pidfile::running_pid(&pid_file_path(ifname))?.to_string();
    let status = Command::new("kill").args(["-TERM", &pid]).status()?;
    if !status.success() {
        return Err(format!("failed to send SIGTERM to pid {pid}").into());
    }
    Ok(())
}

/// The owner of the interface addresses, routes and process lifetime.
pub(super) enum Network {
    Standalone,
    #[cfg(feature = "routeros")]
    RouterOsClient,
    Managed(super::managed::Pool),
    #[cfg(feature = "keenetic")]
    Keenetic {
        registered: bool,
        monitor: Option<std::path::PathBuf>,
    },
    #[cfg(feature = "openwrt")]
    Netifd(super::openwrt::Link),
}

impl Network {
    // The RouterOS container owns its own routes exactly like a Linux client.
    fn standalone(&self) -> bool {
        #[cfg(feature = "routeros")]
        if matches!(self, Self::RouterOsClient) {
            return true;
        }
        matches!(self, Self::Standalone)
    }

    fn https_addresses(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        #[cfg(feature = "openwrt")]
        if let Self::Netifd(link) = self {
            return link.https_addresses(addrs);
        }
        client::standalone_https_addresses(addrs)
    }
}

pub(super) fn run_up(
    config: Config,
    ifname: &str,
    network: Network,
) -> Result<(), Box<dyn std::error::Error>> {
    run_link(config, ifname, network, None)
}

fn run_link(
    config: Config,
    ifname: &str,
    network: Network,
    group: Option<Group>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (identity, extra, channels) = match group {
        Some(g) => (g.primary, g.extra, g.mode),
        None => (Identity::read(&config)?, Vec::new(), Mode::Standard),
    };
    let Identity {
        key: local_static,
        pq: local_pq,
    } = identity;
    let local_public = local_static.public_bytes();
    let pq_keys = peer_pq_public_keys(&config)?;
    let mtu = alpha_cli::udp_family::tunnel_mtu(&config);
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
    let mut late = None;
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
        if let Some(mut settings) = https_client_settings(peer, &public_key)? {
            settings.addrs = network.https_addresses(settings.addrs);
            server_endpoints.extend(settings.addrs.iter().map(SocketAddr::ip));
            if network.standalone() {
                late = settings.wait_for_addrs();
            }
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

    // Resolve every affected endpoint before assigning even a connected TUN
    // prefix. netifd owns its routes and must not be altered here.
    let follow_network = network.standalone() && role == EndpointRole::Initiator;
    let routes = if follow_network {
        plan_client_routes(
            ifname,
            &config.interface.address,
            &allowed_lists,
            &server_endpoints,
            endpoint_route,
        )?
    } else {
        Vec::new()
    };

    let mut ep_cfg = EndpointConfig::new(role, local_static);
    ep_cfg.tun_mtu = mtu;
    ep_cfg.padding_mode = config.interface.effective_padding();
    ep_cfg.local_pq = local_pq;

    #[cfg(feature = "openwrt")]
    let mut pq_keys = pq_keys;
    #[cfg(feature = "openwrt")]
    let transit = match &network {
        Network::Netifd(link) if link.transit.is_some() => Some(dataplane::transit::Transit::load(
            &config,
            &ep_cfg,
            &mut peer_configs,
            &mut pq_keys,
        )?),
        _ => None,
    };
    let mut endpoint = Endpoint::new(ep_cfg, peer_configs);
    // SPEC §4.7.4: peers with an ML-KEM key always use handshake v0.2.
    let pq_peers = alpha_cli::client::apply_peer_pq_keys(&mut endpoint, pq_keys);
    #[cfg(feature = "openwrt")]
    let pq_peers = pq_peers + usize::from(transit.is_some());
    if pq_peers > 0 {
        info!(peers = pq_peers, "post-quantum handshake v0.2 enabled");
    }
    #[cfg(any(feature = "keenetic", feature = "openwrt"))]
    let router_pool = match (&network, config.interface.address.as_slice()) {
        #[cfg(feature = "openwrt")]
        (Network::Netifd(_), _) if role == EndpointRole::Responder => {
            super::openwrt::pool(ifname, &config)
        }
        #[cfg(feature = "keenetic")]
        (
            Network::Keenetic {
                monitor: Some(_), ..
            },
            [ipnet::IpNet::V4(net)],
        ) => super::managed::Pool::router(&config, net.trunc()),
        _ => None,
    };
    let routing = if let Network::Managed(pool) = &network {
        if !endpoint.replace_responder_peers(pool.slots(&config)?) {
            return Err("invalid managed client registry".into());
        }
        RoutingTable::new(pool.routes())
    } else {
        #[cfg(any(feature = "keenetic", feature = "openwrt"))]
        let allowed_lists = router_pool
            .as_ref()
            .map_or_else(|| allowed_lists.clone(), |pool| pool.routes());
        #[cfg(not(any(feature = "keenetic", feature = "openwrt")))]
        let allowed_lists = allowed_lists.clone();
        RoutingTable::new(allowed_lists)
    };

    #[cfg(feature = "openwrt")]
    let routing = match &network {
        Network::Netifd(link) => link.transit.map_or(routing, RoutingTable::with_return_path),
        _ => routing,
    };

    let bind_addr = alpha_cli::client::udp_bind_addr(&config);
    let udps = match role {
        // The small devices that run Entware share memory with the router OS.
        #[cfg(feature = "keenetic")]
        EndpointRole::Responder if matches!(network, Network::Keenetic { .. }) => {
            bind_udp_group(bind_addr, 1)
        }
        EndpointRole::Initiator => {
            alpha_cli::udp_family::bind_tunnel_udp(bind_addr, role).map(|socket| vec![socket])
        }
        // One TUN reader owns the flow assignments for this entire link.
        EndpointRole::Responder if channels != Mode::Standard => bind_udp_group(bind_addr, 1),
        EndpointRole::Responder => bind_udp_group(bind_addr, pipeline_count(role)),
    }
    .map_err(|err| {
        std::io::Error::new(err.kind(), format!("cannot bind UDP {bind_addr}: {err}"))
    })?;
    for udp in &udps {
        tune_udp_buffers(udp);
    }
    if let Some(udp) = udps.first() {
        info!(ifname, bind = %udp.local_addr()?, sockets = udps.len(), "UDP socket bound");
    }

    // Keep the runtime alive for the whole tunnel: dropping it stops the
    // HTTPS listener or client and their connections. Config validation
    // rules out both at once (`[https]` is server-only, `https_endpoint`
    // client-only).
    let observer = observer::Observer::new(ifname, config.https.is_some() || https_peer.is_some());
    let mut supervisor = None;
    let mut clients = Vec::new();
    let mut runtimes = Vec::new();
    let (_https_rt, https_side, https_inbound) = match (&config.https, https_peer) {
        (Some(https), _) => {
            let (rt, hub, inbound) = start_https(https, &local_public)?;
            (Some(rt), Some(HttpsSide::Server(hub)), Some(inbound))
        }
        (None, Some((peer_id, mode, udp_endpoint, settings))) => {
            let framing = settings.framing;
            // Clone the primary's approved address list (including late DNS
            // updates). No other channel may resolve a path into the TUN.
            for endpoint in extra {
                let (rt, client, inbound) = start_https_client(settings.clone(), channels)?;
                runtimes.push(rt);
                clients.push((endpoint, client, inbound));
            }
            let (rt, client, inbound) = start_https_client(settings, channels)?;
            info!(?mode, ?framing, "HTTPS transport client ready");
            supervisor = Some((peer_id, Supervisor::new(mode, udp_endpoint)));
            (Some(rt), Some(HttpsSide::Client(client)), Some(inbound))
        }
        (None, None) => (None, None, None),
    };

    let devs = match &network {
        #[cfg(feature = "keenetic")]
        Network::Keenetic {
            registered: true, ..
        } => {
            vec![super::keenetic::attach(&config, ifname, mtu)?]
        }
        _ => build_tun_queues(ifname, mtu, udps.len())?,
    };

    let _pid_guard;
    let installed = Arc::new(Mutex::new(InstalledRoutes::new()));
    // netifd configures the link after startup. NDM owns its own policies.
    if network.standalone() || matches!(network, Network::Managed(_)) {
        configure_interface(&config, ifname)?;
        _pid_guard = PidFile::acquire(pid_file_path(ifname))?;
        install_client_routes(routes, &mut lock_routes(&installed))?;
    }
    #[cfg(feature = "keenetic")]
    if matches!(
        network,
        Network::Keenetic {
            registered: false,
            ..
        }
    ) {
        configure_interface(&config, ifname)?;
    }

    let offload = devs.first().is_some_and(|dev| dev.tcp_gso());
    let pipelines = devs.len();
    // A socket without a TUN queue of its own (the device refused more
    // queues) is closed here and leaves the `SO_REUSEPORT` group.
    let queues: Arc<[_]> = devs
        .into_iter()
        .zip(udps)
        .map(|(dev, udp)| Queue::new(dev, udp))
        .collect();
    let mut additional = Vec::new();
    for (endpoint, client, inbound) in clients {
        let lane = Arc::new(dataplane::Shared::new(
            endpoint,
            Arc::clone(&queues),
            Some(HttpsSide::Client(client)),
            RoutingTable::new(allowed_lists.clone()),
            mtu,
            #[cfg(feature = "openwrt")]
            None,
        )?);
        additional.push((lane, inbound));
    }
    let shared = Arc::new(dataplane::Shared::new(
        endpoint,
        queues,
        https_side,
        routing,
        mtu,
        #[cfg(feature = "openwrt")]
        transit,
    )?);
    if let Network::Managed(pool) = &network {
        pool.clone().listen(Arc::clone(&shared))?;
    }
    let others: Vec<_> = additional
        .iter()
        .map(|(lane, _)| Arc::clone(lane))
        .collect();
    let stopped = dataplane::spawn(
        Arc::clone(&shared),
        https_inbound,
        supervisor,
        channels,
        additional,
    )?;
    #[cfg(feature = "keenetic")]
    let parent = if let Network::Keenetic {
        monitor: Some(dir), ..
    } = &network
    {
        Some(super::keenetic::watch(
            ifname,
            Arc::clone(&shared),
            dir.clone(),
            router_pool.clone(),
        )?)
    } else {
        None
    };
    #[cfg(any(feature = "openwrt", feature = "keenetic", feature = "routeros"))]
    let exit_check = super::router_exit::Service::new(&network, &config, ifname, &shared);
    #[cfg(feature = "openwrt")]
    let _status = match network {
        Network::Netifd(link) => Some(link.ready(
            ifname,
            &config,
            &server_endpoints,
            Arc::clone(&shared),
            router_pool,
        )?),
        _ => None,
    };
    // Dropped before the routes, which it may be replacing.
    let _uplink = if follow_network {
        let mut stalled = Vec::with_capacity(1 + others.len());
        stalled.push(Arc::clone(&shared));
        stalled.extend(others.iter().cloned());
        let moved = stalled.clone();
        Some(UplinkWatch::start(
            ServerRoutes {
                ifname: ifname.to_owned(),
                installed: Arc::clone(&installed),
            },
            Tunnel {
                addresses: &config.interface.address,
                allowed: &allowed_lists,
                servers: &server_endpoints,
                late,
            },
            &lock_routes(&installed).routes,
            move || stalled.iter().any(|lane| lane.is_stalled()),
            move |uplink| {
                if uplink == Uplink::Moved {
                    for lane in &moved {
                        lane.network_changed();
                    }
                }
            },
        )?)
    } else {
        None
    };
    info!(ifname, mtu, offload, pipelines, "tunnel interface is up");
    wait_for_shutdown(
        stopped,
        observer,
        #[cfg(any(feature = "openwrt", feature = "keenetic", feature = "routeros"))]
        exit_check,
        #[cfg(feature = "keenetic")]
        parent,
    )?;
    shared.log_pending_drops();
    for lane in others {
        lane.log_pending_drops();
    }

    // `_uplink`, `installed` and `_pid_guard` clean up on return / drop.
    Ok(())
}

/// Starts the HTTPS transport listener (`SPEC.md` §12) on its own small
/// tokio runtime. Returns the runtime, which must outlive the tunnel, the
/// connection hub for sending, and the channel of received messages.
fn start_https(
    https: &HttpsFileConfig,
    server_public: &[u8; 32],
) -> Result<
    (
        tokio::runtime::Runtime,
        Arc<HttpsHub>,
        dataplane::HttpsInbound,
    ),
    Box<dyn std::error::Error>,
> {
    let tls = server_tls_config(&https.cert_file, &https.key_file)?;
    let settings = HttpsServerSettings {
        listen: https.effective_listen(),
        tls,
        ws_path: https.path.clone().unwrap_or_else(|| ws_path(server_public)),
        site_dir: https.site_dir.clone(),
        // SPEC §12.2: ALPN `h2, http/1.1` when on, `http/1.1` when off.
        http2: https.effective_http2(),
        tcp_bbr: https.tcp_bbr,
    };
    // On a single core, handing work between two HTTPS workers competes
    // with the packet threads. Keep the existing two-worker cap elsewhere.
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(2));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("alpha-https")
        .enable_all()
        .build()?;
    let (tx, rx) = std::sync::mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
    let hub = rt.block_on(start_server(settings, tx))?;
    info!(
        listen = %hub.local_addr(),
        http2 = https.effective_http2(),
        "HTTPS transport listening"
    );
    Ok((rt, hub, rx))
}

/// Starts the HTTPS transport client (`SPEC.md` §12) on its own small tokio
/// runtime, initially disabled; the transport supervisor turns it on.
/// Returns the runtime, which must outlive the tunnel, the client handle
/// and the channel of received messages.
fn start_https_client(
    settings: HttpsClientSettings,
    channels: Mode,
) -> Result<
    (
        tokio::runtime::Runtime,
        Arc<HttpsClient>,
        dataplane::HttpsInbound,
    ),
    Box<dyn std::error::Error>,
> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("alpha-https")
        .enable_all()
        .build()?;
    let (tx, rx) = std::sync::mpsc::sync_channel(channels.receive_depth(HTTPS_INBOUND_DEPTH));
    let client = {
        let _guard = rt.enter();
        start_client(settings, tx)
    };
    Ok((rt, client, rx))
}

fn install_client_routes(
    routes: Vec<Route>,
    installed: &mut InstalledRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    let ipv6 = ipv6_available();
    let mut skipped = 0usize;
    for route in routes {
        // A kernel without IPv6 (`ipv6.disable=1`) refuses IPv6 routes and
        // has no IPv6 traffic that could leave outside the tunnel.
        if route.v6 && !ipv6 {
            skipped += 1;
            continue;
        }
        installed.add_route(route)?;
    }
    if skipped > 0 {
        info!(
            routes = skipped,
            "IPv6 is off in this kernel, IPv6 routes skipped"
        );
    }
    Ok(())
}

/// Whether the kernel has IPv6 at all: without it there is no
/// `/proc/net/if_inet6`.
fn ipv6_available() -> bool {
    std::path::Path::new("/proc/net/if_inet6").exists()
}

/// Whether `allowed_lists` has a default prefix of the family (`v6`).
fn wants_full_tunnel(allowed_lists: &[Vec<IpNet>], v6: bool) -> bool {
    allowed_lists
        .iter()
        .flatten()
        .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V6(_)) == v6)
}

/// Protect covered endpoints before installing the prefixes that would
/// otherwise send their transport traffic back into the tunnel.
fn plan_client_routes(
    ifname: &str,
    addresses: &[IpNet],
    allowed_lists: &[Vec<IpNet>],
    server_endpoints: &[IpAddr],
    mut bypass: impl FnMut(IpAddr) -> std::io::Result<Option<Route>>,
) -> std::io::Result<Vec<Route>> {
    let mut routes = Vec::new();
    // Assigning a TUN address already adds its connected prefix. A more
    // specific allowed prefix still needs its own route.
    let mut installed: HashSet<IpNet> = addresses.iter().map(IpNet::trunc).collect();
    for (v6, halves) in [
        (false, ["0.0.0.0/1", "128.0.0.0/1"]),
        (true, ["::/1", "8000::/1"]),
    ] {
        for &ip in server_endpoints.iter().filter(|ip| ip.is_ipv6() == v6) {
            if allowed_lists
                .iter()
                .flatten()
                .chain(addresses)
                .any(|prefix| prefix.contains(&ip))
            {
                if let Some(route) = bypass(ip)? {
                    routes.push(route);
                }
            }
        }
        if wants_full_tunnel(allowed_lists, v6) {
            for half in halves {
                if let Ok(prefix) = half.parse::<IpNet>() {
                    if installed.insert(prefix) {
                        routes.push(Route::dev(prefix, ifname));
                    }
                }
            }
        }
    }
    for prefix in allowed_lists.iter().flatten().map(IpNet::trunc) {
        // A host equal to the transport destination must stay outside.
        if prefix.prefix_len() != 0
            && !server_endpoints.iter().any(|&ip| prefix == IpNet::from(ip))
            && installed.insert(prefix)
        {
            routes.push(Route::dev(prefix, ifname));
        }
    }
    Ok(routes)
}

/// Blocks until SIGINT or SIGTERM arrives, or until a packet thread stops.
///
/// The packet pipeline runs on its own threads; only signal handling uses a
/// small single-threaded tokio runtime. A stopped thread (a panic) is an
/// error: returning lets the guards remove routes and the PID file instead
/// of leaving a full-tunnel host routed into a dead interface.
fn wait_for_shutdown(
    stopped: std::sync::mpsc::Receiver<&'static str>,
    observer: Option<observer::Observer>,
    #[cfg(any(feature = "openwrt", feature = "keenetic", feature = "routeros"))] exit_check: Option<
        super::router_exit::Service,
    >,
    #[cfg(feature = "keenetic")] parent: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let mut sigterm = signal(SignalKind::terminate())?;
        if let Some(observer) = observer {
            tokio::spawn(observer.run());
        }
        #[cfg(any(feature = "openwrt", feature = "keenetic", feature = "routeros"))]
        if let Some(probe) = exit_check {
            tokio::spawn(probe.run());
        }
        let dead = tokio::task::spawn_blocking(move || stopped.recv().ok());
        let detached = async {
            #[cfg(feature = "keenetic")]
            if let Some(closed) = parent {
                let _ = closed.await;
                return;
            }
            std::future::pending::<()>().await
        };
        tokio::select! {
            _ = detached => info!("local controller closed, shutting down"),
            res = tokio::signal::ctrl_c() => {
                res?;
                info!("received Ctrl+C, shutting down");
            }
            _ = sigterm.recv() => info!("received SIGTERM, shutting down"),
            res = dead => {
                let name = res.ok().flatten().unwrap_or("unknown");
                return Err(std::io::Error::other(format!(
                    "packet thread {name} stopped, shutting the tunnel down"
                )));
            }
        }
        Ok::<(), std::io::Error>(())
    });
    // Do not wait for the blocking task that watches the packet threads.
    rt.shutdown_background();
    Ok(result?)
}

/// Enlarges the UDP socket buffers to [`UDP_SOCKET_BUFFER`].
///
/// Tries `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` first (the runner already needs
/// `CAP_NET_ADMIN` for the TUN device), then the plain options, which the
/// kernel caps at `net.core.rmem_max`/`wmem_max`. Failure is only logged.
fn tune_udp_buffers(udp: &UdpSocket) {
    use nix::sys::socket::{getsockopt, setsockopt, sockopt};

    if setsockopt(udp, sockopt::RcvBufForce, &UDP_SOCKET_BUFFER).is_err() {
        let _ = setsockopt(udp, sockopt::RcvBuf, &UDP_SOCKET_BUFFER);
    }
    if setsockopt(udp, sockopt::SndBufForce, &UDP_SOCKET_BUFFER).is_err() {
        let _ = setsockopt(udp, sockopt::SndBuf, &UDP_SOCKET_BUFFER);
    }
    match (
        getsockopt(udp, sockopt::RcvBuf),
        getsockopt(udp, sockopt::SndBuf),
    ) {
        (Ok(rcv), Ok(snd)) => info!(rcv, snd, "UDP socket buffers"),
        _ => warn!("could not read UDP socket buffer sizes"),
    }
}

/// Most packet pipelines a server runs (`ROADMAP.md` T-14.6).
const MAX_PIPELINES: usize = 8;

/// Packet pipelines for this tunnel: a server gets one per core (up to
/// [`MAX_PIPELINES`]), so its clients spread over the cores; a client
/// talks to one server over one socket and runs one.
fn pipeline_count(role: EndpointRole) -> usize {
    match role {
        EndpointRole::Responder => std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(MAX_PIPELINES),
        EndpointRole::Initiator => 1,
    }
}

/// Binds `count` UDP sockets to `addr` in one `SO_REUSEPORT` group: the
/// kernel hands each source address's datagrams to one of them. Falls back
/// to fewer sockets, down to one plain socket, where the option or a bind
/// fails.
///
/// Fails if anything already holds the port. A plain bind is tried first
/// for that: otherwise a second server on the same port would quietly join
/// the group of the first one and take part of its clients. Between closing
/// that socket and binding the group, another program with `SO_REUSEPORT`
/// could still take the port; the window is a few system calls long at
/// start-up, which is enough against a second `alpha up` started by hand.
///
/// `[::]` gives dual-stack sockets, or IPv4 ones on a host without IPv6
/// (`alpha_cli::udp_family`, `ROADMAP.md` T-23.8).
fn bind_udp_group(addr: SocketAddr, count: usize) -> std::io::Result<Vec<UdpSocket>> {
    let plain = alpha_cli::udp_family::bind_udp(addr)?;
    if count <= 1 {
        return Ok(vec![plain]);
    }
    // The family the host gave: `[::]`, or `0.0.0.0` without IPv6.
    let addr = SocketAddr::new(plain.local_addr()?.ip(), addr.port());
    // The port is free; give it to the group.
    drop(plain);
    let mut group = Vec::with_capacity(count);
    while group.len() < count {
        match bind_reuseport(addr) {
            Ok(udp) => group.push(udp),
            Err(err) => {
                warn!(%err, sockets = group.len(), "could not add a SO_REUSEPORT socket");
                break;
            }
        }
    }
    if group.is_empty() {
        group.push(alpha_cli::udp_family::bind_udp(addr)?);
    }
    Ok(group)
}

/// One UDP socket bound to `addr` with `SO_REUSEPORT` set; dual-stack for
/// `[::]`.
fn bind_reuseport(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    use nix::sys::socket::{
        bind, setsockopt, socket, sockopt, AddressFamily, SockFlag, SockType, SockaddrStorage,
    };
    use std::os::fd::AsRawFd;

    let family = if addr.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let fd = socket(family, SockType::Datagram, SockFlag::SOCK_CLOEXEC, None)?;
    setsockopt(&fd, sockopt::ReusePort, &true)?;
    if alpha_cli::udp_family::is_dual_stack(addr) {
        setsockopt(&fd, sockopt::Ipv6V6Only, &false)?;
    }
    bind(fd.as_raw_fd(), &SockaddrStorage::from(addr))?;
    Ok(UdpSocket::from(fd))
}

/// Opens the TUN device with `count` queues (`IFF_MULTI_QUEUE`), or fewer
/// where the kernel refuses more; at least one.
fn build_tun_queues(
    ifname: &str,
    mtu: u16,
    count: usize,
) -> Result<Vec<tun_rs::SyncDevice>, Box<dyn std::error::Error>> {
    let first = build_tun(ifname, mtu, count > 1)?;
    let mut devs = Vec::with_capacity(count);
    while devs.len() + 1 < count {
        match first.try_clone() {
            Ok(dev) => devs.push(dev),
            Err(err) => {
                warn!(%err, queues = devs.len() + 1, "could not open another TUN queue");
                break;
            }
        }
    }
    devs.insert(0, first);
    Ok(devs)
}

/// Creates the TUN device with TSO/GSO offload, falling back to a plain
/// device on kernels that refuse `IFF_VNET_HDR`, and to a single queue
/// where `IFF_MULTI_QUEUE` is refused.
fn build_tun(
    ifname: &str,
    mtu: u16,
    multi_queue: bool,
) -> Result<tun_rs::SyncDevice, Box<dyn std::error::Error>> {
    let build = |offload: bool, multi_queue: bool| {
        DeviceBuilder::new()
            .name(ifname)
            .mtu(mtu)
            .offload(offload)
            .multi_queue(multi_queue)
            .build_sync()
    };
    if multi_queue {
        match build(true, true) {
            Ok(dev) => return Ok(dev),
            Err(err) => warn!(%err, "multi-queue TUN unavailable, using one queue"),
        }
    }
    match build(true, false) {
        Ok(dev) => Ok(dev),
        Err(err) => {
            warn!(%err, "TUN offload unavailable, using plain device");
            Ok(build(false, false)?)
        }
    }
}

fn configure_interface(config: &Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    for addr in &config.interface.address {
        run_ip_cmd(
            &["addr".to_owned(), "add".to_owned()],
            &[addr.to_string(), "dev".to_owned(), ifname.to_owned()],
        )?;
    }
    run_ip_cmd(
        &["link".to_owned(), "set".to_owned()],
        &["dev".to_owned(), ifname.to_owned(), "up".to_owned()],
    )?;
    Ok(())
}

pub(super) fn validate_ifname(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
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

fn run_ip_cmd(prefix: &[String], args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("ip").args(prefix).args(args).status()?;
    if !status.success() {
        return Err(format!(
            "`ip {} {}` exited with {status}",
            prefix.join(" "),
            args.join(" ")
        )
        .into());
    }
    Ok(())
}

/// The route to `ip` outside the tunnel, `None` if nothing is to be added:
/// a host route already present in the main table belongs to the user,
/// unless a killed client of ours left it there.
fn endpoint_route(ip: IpAddr) -> std::io::Result<Option<Route>> {
    if ip.is_ipv6() && !ipv6_available() {
        return Ok(None);
    }
    let family = if ip.is_ipv6() { "-6" } else { "-4" };
    let lookup = |operation: &str, dest: String| -> std::io::Result<String> {
        let out = Command::new("ip")
            .args([family, "route", operation, &dest])
            .output()?;
        if !out.status.success() {
            return Err(std::io::Error::other(format!(
                "cannot resolve outside route to {ip}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let shown = lookup("show", IpNet::from(ip).to_string())?;
    if !shown.trim().is_empty() {
        return Ok(leftover_route(ip, &shown));
    }
    parse_endpoint_route(ip, &lookup("get", ip.to_string())?)
}

/// The route to `ip` that a killed client of ours left behind, from
/// `ip route show <ip>`. `None` if it, or another one, is not ours.
fn leftover_route(ip: IpAddr, shown: &str) -> Option<Route> {
    let mut lines = shown.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next()?;
    let words: Vec<&str> = line.split_whitespace().collect();
    if lines.next().is_some() || !words.windows(2).any(|pair| pair == ROUTE_PROTO) {
        return None;
    }
    parse_endpoint_route(ip, line).ok().flatten()
}

fn parse_endpoint_route(ip: IpAddr, output: &str) -> std::io::Result<Option<Route>> {
    let mut words = output.lines().next().unwrap_or_default().split_whitespace();
    let mut via = None;
    let mut dev = None;
    while let Some(word) = words.next() {
        match word {
            "local" => return Ok(None), // The local table already takes precedence.
            "via" => via = words.next(),
            "dev" => dev = words.next(),
            _ => {}
        }
    }
    let dev = dev.ok_or_else(|| std::io::Error::other(format!("missing interface for {ip}")))?;
    Ok(Some(match via {
        Some(gateway) => Route::via(ip, gateway, dev),
        None => Route::dev(IpNet::from(ip), dev), // On-link and point-to-point uplinks.
    }))
}

/// The route to `server` that the main table would give without the tunnel
/// `tunnel` and without a host route to the server, from
/// `ip route show to match <server>`: the longest prefix, then the lowest
/// metric. Skips routes of a link that is down and lines that are not
/// unicast routes. The first path of a multipath route is taken.
fn parse_outside_route(server: IpAddr, text: &str, tunnel: &str) -> Option<Route> {
    let host = IpNet::from(server);
    let mut best: Option<(u8, std::cmp::Reverse<u32>, Route)> = None;
    // Prefix length and metric of the last route line, for its `nexthop`s.
    let mut last = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or_default();
        if first != "nexthop" {
            let prefix_len = match first {
                "default" => Some(0),
                // A host route is printed without its length.
                dest => dest
                    .parse::<IpNet>()
                    .or_else(|_| dest.parse::<IpAddr>().map(IpNet::from))
                    .ok()
                    .filter(|dest| *dest != host)
                    .map(|dest| dest.prefix_len()),
            };
            last = prefix_len.map(|len| (len, 0));
        }
        let (mut via, mut dev, mut metric, mut up) = (None, None, None, true);
        while let Some(word) = words.next() {
            match word {
                "via" => via = words.next(),
                "dev" => dev = words.next(),
                "metric" => metric = words.next().and_then(|m| m.parse().ok()),
                "linkdown" | "dead" => up = false,
                _ => {}
            }
        }
        let Some((prefix_len, line_metric)) = &mut last else {
            continue;
        };
        if let Some(metric) = metric {
            *line_metric = metric;
        }
        let Some(dev) = dev.filter(|dev| up && *dev != tunnel) else {
            continue;
        };
        let route = match via.map(str::parse::<IpAddr>) {
            Some(Ok(gateway)) => Route::via(server, &gateway.to_string(), dev),
            // A gateway of the other family (`via inet6 ...`).
            Some(Err(_)) => continue,
            None => Route::dev(host, dev),
        };
        let rank = (*prefix_len, std::cmp::Reverse(*line_metric));
        if best.as_ref().is_none_or(|(len, m, _)| rank > (*len, *m)) {
            best = Some((rank.0, rank.1, route));
        }
    }
    best.map(|(_, _, route)| route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A loopback address with a port that was free a moment ago.
    fn free_loopback_addr() -> SocketAddr {
        UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .unwrap()
    }

    #[test]
    fn udp_group_shares_one_port_and_receives_every_source() {
        let addr = free_loopback_addr();
        let group = bind_udp_group(addr, 3).unwrap();
        assert_eq!(group.len(), 3);
        for udp in &group {
            assert_eq!(udp.local_addr().unwrap(), addr);
            udp.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
        }
        // Each source address lands on one socket of the group; together
        // they get every datagram.
        let senders: Vec<UdpSocket> = (0..12)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for (i, tx) in senders.iter().enumerate() {
            tx.send_to(&[u8::try_from(i).unwrap()], addr).unwrap();
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        for udp in &group {
            while let Ok((n, _)) = udp.recv_from(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
        }
        got.sort_unstable();
        assert_eq!(got, (0..12).collect::<Vec<u8>>());
    }

    #[test]
    fn negative_second_group_on_a_taken_port_fails() {
        // A second server on the same listen_port must not join the group
        // of the first one.
        let addr = free_loopback_addr();
        let _first = bind_udp_group(addr, 3).unwrap();
        let err = bind_udp_group(addr, 3).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        let err = bind_udp_group(addr, 1).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[test]
    fn negative_group_on_a_port_held_by_another_program_fails() {
        let addr = free_loopback_addr();
        let _other = bind_reuseport(addr).unwrap();
        assert_eq!(
            bind_udp_group(addr, 3).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
    }

    /// A server group on `[::]` is dual-stack (or IPv4 on a host without
    /// IPv6): every socket is of one family, IPv4 clients reach it, and
    /// the port is still not shared with a second server (T-23.8).
    #[test]
    fn group_on_the_unspecified_ipv6_address_takes_ipv4_clients() {
        let port = free_loopback_addr().port();
        let addr = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        let group = bind_udp_group(addr, 3).unwrap();
        let family_v6 = group[0].local_addr().unwrap().is_ipv6();
        for udp in &group {
            let local = udp.local_addr().unwrap();
            assert_eq!((local.is_ipv6(), local.port()), (family_v6, port));
            udp.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"v4", ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 8];
        let src = (0..50)
            .flat_map(|_| group.iter())
            .find_map(|udp| udp.recv_from(&mut buf).ok())
            .map(|(_, src)| alpha_cli::udp_family::canonical(src));
        assert_eq!(src, Some(tx.local_addr().unwrap()));
        assert_eq!(
            bind_udp_group(addr, 3).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn negative_single_socket_is_not_shared() {
        let addr = free_loopback_addr();
        let group = bind_udp_group(addr, 1).unwrap();
        assert_eq!(group.len(), 1);
        // Without SO_REUSEPORT on the first socket nobody can join its port.
        assert!(bind_reuseport(addr).is_err());
    }

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn argv(words: &str) -> Vec<String> {
        words.split(' ').map(str::to_owned).collect()
    }

    fn commands(routes: &[Route], verb: &str) -> Vec<Vec<String>> {
        routes.iter().map(|r| r.ip_args(verb)).collect()
    }

    #[test]
    fn ipv6_route_puts_the_family_before_the_object() {
        // `ip route add -6 ::/1 ...` fails in iproute2 ("any valid prefix is
        // expected rather than "-6""); `ip -6 route add ::/1 ...` works.
        let route = Route::dev(net("::/1"), "alpha0");
        assert_eq!(
            route.ip_args("add"),
            argv("-6 route add ::/1 dev alpha0 proto 164")
        );
        assert_eq!(route.ip_args("del"), argv("-6 route del ::/1 dev alpha0"));
        let route = Route::dev(net("10.77.0.0/24"), "alpha0");
        assert_eq!(
            route.ip_args("add"),
            argv("route add 10.77.0.0/24 dev alpha0 proto 164")
        );
    }

    fn routes_with_gateways(
        ifname: &str,
        allowed: &[Vec<IpNet>],
        servers: &[IpAddr],
        gateway_v4: Option<&(String, String)>,
        gateway_v6: Option<&(String, String)>,
    ) -> Vec<Route> {
        plan_client_routes(ifname, &[], allowed, servers, |ip| {
            let (via, dev) = if ip.is_ipv6() { gateway_v6 } else { gateway_v4 }
                .expect("unexpected route lookup");
            Ok(Some(Route::via(ip, via, dev)))
        })
        .unwrap()
    }

    #[test]
    fn connected_tun_prefix_cannot_capture_an_outside_endpoint() {
        let v4 = "198.51.100.5".parse().unwrap();
        let v6 = "2001:db8:4::5".parse().unwrap();
        let addresses = [net("198.51.100.2/24"), net("2001:db8:4::2/64")];
        let routes = plan_client_routes(
            "alpha0",
            &addresses,
            &[vec![net("10.0.0.0/8"), net("fd77::/64")]],
            &[v4, v6],
            |ip| Ok(Some(Route::dev(IpNet::from(ip), "wan"))),
        )
        .unwrap();
        assert_eq!(
            commands(&routes, "add"),
            [
                argv("route add 198.51.100.5/32 dev wan proto 164"),
                argv("-6 route add 2001:db8:4::5/128 dev wan proto 164"),
                argv("route add 10.0.0.0/8 dev alpha0 proto 164"),
                argv("-6 route add fd77::/64 dev alpha0 proto 164"),
            ]
        );
    }

    #[test]
    fn connected_tun_prefix_is_not_added_twice() {
        let addresses = [net("10.77.0.2/24"), net("fd77::2/64")];
        let routes = plan_client_routes(
            "alpha0",
            &addresses,
            &[vec![
                net("10.77.0.0/24"),
                net("fd77::/64"),
                net("10.77.0.5/32"),
            ]],
            &[],
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(
            commands(&routes, "add"),
            [argv("route add 10.77.0.5/32 dev alpha0 proto 164")]
        );
    }

    #[test]
    fn keeps_existing_host_routes_and_handles_on_link_and_ipv6_paths() {
        let v4 = "198.51.100.1".parse().unwrap();
        let v6 = "2001:db8::8".parse().unwrap();
        let routes =
            plan_client_routes("alpha0", &[], &[vec![IpNet::from(v4)]], &[v4], |_| Ok(None))
                .unwrap();
        assert!(routes.is_empty());
        assert_eq!(
            parse_endpoint_route(v4, "198.51.100.1 dev ppp0 src 10.0.0.2").unwrap(),
            Some(Route::dev(IpNet::from(v4), "ppp0"))
        );
        assert_eq!(
            parse_endpoint_route(
                v6,
                "2001:db8::8 from :: via fe80::1 dev wan6 src 2001:db8::9 metric 12"
            )
            .unwrap(),
            Some(Route::via(v6, "fe80::1", "wan6"))
        );
        assert!(parse_endpoint_route(v6, "local ::1 dev lo")
            .unwrap()
            .is_none());
        assert!(parse_endpoint_route(v4, "unreachable").is_err());
    }

    /// A killed client leaves its route to the server behind. It must be
    /// told from one of the user, which is left alone.
    #[test]
    fn a_leftover_route_to_the_server_is_ours_again() {
        let v4 = "198.51.100.1".parse().unwrap();
        let v6 = "2001:db8::8".parse().unwrap();
        for (ip, shown, want) in [
            (
                v4,
                "198.51.100.1 via 192.0.2.1 dev eth0 proto 164 onlink \n",
                Some(Route::via(v4, "192.0.2.1", "eth0")),
            ),
            (
                v4,
                "198.51.100.1 dev eth0 proto 164 scope link \n",
                Some(Route::dev(IpNet::from(v4), "eth0")),
            ),
            (
                v6,
                "2001:db8::8 via fe80::1 dev wan6 proto 164 metric 1024 onlink pref medium\n",
                Some(Route::via(v6, "fe80::1", "wan6")),
            ),
            (v4, "198.51.100.1 via 192.0.2.1 dev eth0 \n", None),
            (
                v4,
                "198.51.100.1 via 192.0.2.1 dev eth0 proto static \n",
                None,
            ),
            (
                v4,
                "198.51.100.1 via 192.0.2.1 dev eth0 metric 164 \n",
                None,
            ),
            // Ours next to one of the user.
            (
                v4,
                "198.51.100.1 via 192.0.2.1 dev eth0 proto 164 onlink \n\
                 198.51.100.1 via 192.0.2.7 dev eth0 metric 50 \n",
                None,
            ),
            (v4, "", None),
            (v4, "proto\n", None),
        ] {
            assert_eq!(leftover_route(ip, shown), want, "{shown}");
        }
    }

    #[test]
    fn full_tunnel_routes_for_both_families() {
        let gw4 = ("192.0.2.1".to_owned(), "eth0".to_owned());
        let gw6 = ("fe80::1".to_owned(), "eth0".to_owned());
        let routes = routes_with_gateways(
            "alpha0",
            &[vec![net("0.0.0.0/0"), net("::/0")]],
            &[
                "203.0.113.10".parse().unwrap(),
                "2001:db8::10".parse().unwrap(),
            ],
            Some(&gw4),
            Some(&gw6),
        );
        assert_eq!(
            commands(&routes, "add"),
            vec![
                argv("route add 203.0.113.10/32 via 192.0.2.1 dev eth0 onlink proto 164"),
                argv("route add 0.0.0.0/1 dev alpha0 proto 164"),
                argv("route add 128.0.0.0/1 dev alpha0 proto 164"),
                argv("-6 route add 2001:db8::10/128 via fe80::1 dev eth0 onlink proto 164"),
                argv("-6 route add ::/1 dev alpha0 proto 164"),
                argv("-6 route add 8000::/1 dev alpha0 proto 164"),
            ]
        );
    }

    #[test]
    fn split_tunnel_routes_each_prefix_with_its_family() {
        let routes = routes_with_gateways(
            "alpha0",
            &[vec![net("10.77.0.0/24"), net("fd77::/64")]],
            &["203.0.113.10".parse().unwrap()],
            None,
            None,
        );
        assert_eq!(
            commands(&routes, "add"),
            vec![
                argv("route add 10.77.0.0/24 dev alpha0 proto 164"),
                argv("-6 route add fd77::/64 dev alpha0 proto 164"),
            ]
        );
    }

    #[test]
    fn negative_family_flag_never_follows_route() {
        let gw = ("fe80::1".to_owned(), "eth0".to_owned());
        let routes = routes_with_gateways(
            "alpha0",
            &[vec![net("::/0"), net("fd00::/8"), net("10.0.0.0/8")]],
            &["2001:db8::10".parse().unwrap()],
            None,
            Some(&gw),
        );
        for verb in ["add", "del"] {
            for cmd in commands(&routes, verb) {
                let route_at = cmd.iter().position(|w| w == "route").unwrap();
                assert!(cmd[route_at..].iter().all(|w| w != "-6" && w != "-4"));
            }
        }
        // No IPv4 full tunnel was asked for, so no IPv4 halves.
        assert!(routes.iter().all(|r| r.args[0] != "0.0.0.0/1"));
    }

    #[test]
    fn full_tunnel_without_a_server_of_its_family_needs_no_gateway() {
        // `::/0` on an IPv4-only network: the IPv6 halves go into the
        // tunnel, and only the IPv4 server needs a route around it.
        let allowed = [vec![net("0.0.0.0/0"), net("::/0")]];
        let servers = ["203.0.113.10".parse().unwrap()];
        let gw4 = ("192.0.2.1".to_owned(), "eth0".to_owned());
        let routes = routes_with_gateways("alpha0", &allowed, &servers, Some(&gw4), None);
        assert_eq!(
            commands(&routes, "add"),
            vec![
                argv("route add 203.0.113.10/32 via 192.0.2.1 dev eth0 onlink proto 164"),
                argv("route add 0.0.0.0/1 dev alpha0 proto 164"),
                argv("route add 128.0.0.0/1 dev alpha0 proto 164"),
                argv("-6 route add ::/1 dev alpha0 proto 164"),
                argv("-6 route add 8000::/1 dev alpha0 proto 164"),
            ]
        );
    }

    #[test]
    fn split_tunnel_bypasses_only_covered_endpoints() {
        let gw4 = ("192.0.2.1".into(), "out4".into());
        let gw6 = ("fe80::1".into(), "out6".into());
        let routes = routes_with_gateways(
            "alpha0",
            &[vec![net("198.51.100.0/24"), net("2001:db8:4::/48")]],
            &[
                "198.51.100.5".parse().unwrap(),
                "203.0.113.2".parse().unwrap(),
                "2001:db8:4::5".parse().unwrap(),
            ],
            Some(&gw4),
            Some(&gw6),
        );
        assert_eq!(
            commands(&routes, "add"),
            vec![
                argv("route add 198.51.100.5/32 via 192.0.2.1 dev out4 onlink proto 164"),
                argv("-6 route add 2001:db8:4::5/128 via fe80::1 dev out6 onlink proto 164"),
                argv("route add 198.51.100.0/24 dev alpha0 proto 164"),
                argv("-6 route add 2001:db8:4::/48 dev alpha0 proto 164"),
            ]
        );
    }

    #[test]
    fn disjoint_prefixes_require_no_outside_lookup() {
        let allowed = [vec![net("10.0.0.0/8"), net("fd00::/8")]];
        let servers = [
            "203.0.113.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ];
        assert_eq!(
            routes_with_gateways("alpha0", &allowed, &servers, None, None).len(),
            2
        );
    }

    #[test]
    fn outside_route_ignores_the_tunnel_and_takes_the_best_uplink() {
        let v4: IpAddr = "198.51.100.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let via = |ip, gw, dev| Some(Route::via(ip, gw, dev));
        let cases = [
            // The tunnel's halves, the old host route and two uplinks.
            (
                v4,
                "default via 192.168.1.1 dev wlan0 proto dhcp metric 600 \n\
                 default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.5 metric 100 \n\
                 128.0.0.0/1 dev alpha0 scope link \n\
                 198.51.100.1 via 172.16.0.1 dev wlan0 onlink \n",
                via(v4, "10.0.0.1", "eth0"),
            ),
            // The server is in the local network now.
            (
                v4,
                "default via 10.0.0.1 dev eth0 \n\
                 198.51.100.0/24 dev eth1 proto kernel scope link src 198.51.100.7 \n",
                Some(Route::dev(IpNet::from(v4), "eth1")),
            ),
            // The cable is out: the metric of a dead route does not count.
            (
                v4,
                "default via 10.0.0.1 dev eth0 metric 100 linkdown \n\
                 default via 192.168.1.1 dev wlan0 metric 600 \n",
                via(v4, "192.168.1.1", "wlan0"),
            ),
            (
                v4,
                "default proto static metric 50 \n\
                 \tnexthop via 10.0.0.1 dev eth0 weight 1 dead linkdown \n\
                 \tnexthop via 10.0.1.1 dev eth1 weight 1 \n\
                 default via 192.168.1.1 dev wlan0 metric 600 \n",
                via(v4, "10.0.1.1", "eth1"),
            ),
            (
                v6,
                "8000::/1 dev alpha0 metric 1024 pref medium\n\
                 2001:db8::1 via fe80::9 dev eth0 metric 1024 onlink pref medium\n\
                 default via fe80::1 dev wlan0 proto ra metric 600 pref medium\n",
                via(v6, "fe80::1", "wlan0"),
            ),
        ];
        for (server, text, want) in cases {
            assert_eq!(parse_outside_route(server, text, "alpha0"), want, "{text}");
        }
    }

    #[test]
    fn negative_no_outside_route_without_a_network() {
        let server: IpAddr = "198.51.100.1".parse().unwrap();
        for text in [
            "",
            "128.0.0.0/1 dev alpha0 scope link \n",
            "198.51.100.1 via 192.168.1.1 dev wlan0 onlink \n",
            "unreachable default metric 4278198272 \n",
            "blackhole 198.51.100.0/24 \n",
            "default via inet6 fe80::1 dev wlan0 \n",
            "default via 192.168.1.1 \n",
            "nexthop via 192.168.1.1 dev wlan0 weight 1 \n",
            "dev dev via via metric metric\n\u{0} \u{fffd}\n",
        ] {
            assert_eq!(parse_outside_route(server, text, "alpha0"), None, "{text}");
        }
    }

    #[test]
    fn resolvectl_sends_every_domain_to_the_tunnel_dns() {
        let dns = [
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];
        assert_eq!(
            resolvectl_args("alpha-gui", &dns),
            [
                argv("dns alpha-gui 1.1.1.1 2606:4700:4700::1111"),
                argv("domain alpha-gui ~."),
            ]
        );
    }

    #[test]
    fn server_runs_a_pipeline_per_core_and_client_one() {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        assert_eq!(
            pipeline_count(EndpointRole::Responder),
            cores.min(MAX_PIPELINES)
        );
        assert_eq!(pipeline_count(EndpointRole::Initiator), 1);
    }
}
