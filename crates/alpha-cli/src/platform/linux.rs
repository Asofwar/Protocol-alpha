//! Linux TUN, UDP, and routing implementation using `tokio` and `tun-rs`
//! (`ROADMAP.md` T-07).

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;

use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId};
use ipnet::IpNet;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{info, warn};
use tun_rs::DeviceBuilder;

use crate::config::{peer_pq_public_keys, Config, HttpsFileConfig};
use crate::keys::{
    parse_public_key_b64, read_pq_private_key_file, read_private_key_file, read_psk_file,
};
use crate::platform::dataplane::{self, HttpsSide, Queue};
use crate::platform::pidfile::{self, PidFile};
use crate::platform::{https_client_settings, pid_file_path, HTTPS_INBOUND_DEPTH};
use crate::routing::RoutingTable;
use alpha_cli::transport::https::{
    server_tls_config, start_server, ws_path, HttpsHub, HttpsServerSettings,
};
use alpha_cli::transport::https_client::{start_client, HttpsClient, HttpsClientSettings};
use alpha_cli::transport::select::{Supervisor, TransportMode};

/// Requested UDP socket buffer size. With the kernel default (~208 KiB) the
/// server's receive queue overflowed under one bulk TCP flow (7% of
/// datagrams dropped in `scripts/bench-netns.sh`) and throughput fell.
const UDP_SOCKET_BUFFER: usize = 4 << 20;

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
            ],
        }
    }

    /// The `ip` arguments for `verb` (`add` or `del`). The family option
    /// goes before the object, `ip -6 route add ...`: after `route add`,
    /// iproute2 takes `-6` for the destination and fails.
    fn ip_args(&self, verb: &str) -> Vec<String> {
        let mut argv = Vec::with_capacity(self.args.len() + 3);
        if self.v6 {
            argv.push("-6".to_owned());
        }
        argv.push("route".to_owned());
        argv.push(verb.to_owned());
        argv.extend(self.args.iter().cloned());
        argv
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

pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    run(config, ifname)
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

fn run(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    let local_static = read_private_key_file(&config.interface.private_key_file)?;
    let local_public = local_static.public_bytes();
    let local_pq = config
        .interface
        .pq_private_key_file
        .as_deref()
        .map(read_pq_private_key_file)
        .transpose()?;
    let pq_keys = peer_pq_public_keys(&config)?;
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
    ep_cfg.local_pq = local_pq;

    let mut endpoint = Endpoint::new(ep_cfg, peer_configs);
    // SPEC §4.7.4: peers with an ML-KEM key always use handshake v0.2.
    let pq_peers = alpha_cli::client::apply_peer_pq_keys(&mut endpoint, pq_keys);
    if pq_peers > 0 {
        info!(peers = pq_peers, "post-quantum handshake v0.2 enabled");
    }
    let routing = RoutingTable::new(allowed_lists.clone());

    let bind_addr = alpha_cli::client::udp_bind_addr(&config);
    let udps = bind_udp_group(bind_addr, pipeline_count(role)).map_err(|err| {
        format!("cannot bind UDP {bind_addr}: {err} (is another server using this listen_port?)")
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
    let mut supervisor = None;
    let (_https_rt, https_side, https_inbound) = match (&config.https, https_peer) {
        (Some(https), _) => {
            let (rt, hub, inbound) = start_https(https, &local_public)?;
            (Some(rt), Some(HttpsSide::Server(hub)), Some(inbound))
        }
        (None, Some((peer_id, mode, udp_endpoint, settings))) => {
            let framing = settings.framing;
            let (rt, client, inbound) = start_https_client(settings)?;
            info!(?mode, ?framing, "HTTPS transport client ready");
            supervisor = Some((peer_id, Supervisor::new(mode, udp_endpoint)));
            (Some(rt), Some(HttpsSide::Client(client)), Some(inbound))
        }
        (None, None) => (None, None, None),
    };

    let devs = build_tun_queues(ifname, mtu, udps.len())?;

    for addr in &config.interface.address {
        let prefix = addr.to_string();
        run_ip_cmd(
            &["addr".to_owned(), "add".to_owned()],
            &[prefix, "dev".to_owned(), ifname.to_owned()],
        )?;
    }
    run_ip_cmd(
        &["link".to_owned(), "set".to_owned()],
        &["dev".to_owned(), ifname.to_owned(), "up".to_owned()],
    )?;

    let _pid_guard = PidFile::acquire(pid_file_path(ifname))?;
    let mut installed = InstalledRoutes::new();
    if role == EndpointRole::Initiator {
        install_client_routes(ifname, &allowed_lists, &server_endpoints, &mut installed)?;
    }

    info!(
        ifname,
        mtu,
        offload = devs.first().is_some_and(|dev| dev.tcp_gso()),
        pipelines = devs.len(),
        "tunnel interface is up"
    );
    // A socket without a TUN queue of its own (the device refused more
    // queues) is closed here and leaves the `SO_REUSEPORT` group.
    let queues = devs
        .into_iter()
        .zip(udps)
        .map(|(dev, udp)| Queue::new(dev, udp))
        .collect();
    let shared = Arc::new(dataplane::Shared::new(
        endpoint, queues, https_side, routing, mtu,
    )?);
    let stopped = dataplane::spawn(shared, https_inbound, supervisor)?;
    wait_for_shutdown(stopped)?;

    // `installed` and `_pid_guard` clean up automatically on return / drop.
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
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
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
    let (tx, rx) = std::sync::mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
    let client = {
        let _guard = rt.enter();
        start_client(settings, tx)
    };
    Ok((rt, client, rx))
}

/// Installs client routes without modifying the host's existing default route.
///
/// Full-tunnel prefixes (`0.0.0.0/0`, `::/0`) are split into `/1` halves and
/// require a detectable default gateway for server endpoint bypass routes.
fn install_client_routes(
    ifname: &str,
    allowed_lists: &[Vec<IpNet>],
    server_endpoints: &[IpAddr],
    installed: &mut InstalledRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    let wants_default = |v6: bool| {
        allowed_lists
            .iter()
            .flatten()
            .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V6(_)) == v6)
    };
    let gateway_v4 = if wants_default(false) {
        Some(
            detect_default_gateway("-4")
                .ok_or("full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found")?,
        )
    } else {
        None
    };
    let gateway_v6 = if wants_default(true) {
        Some(
            detect_default_gateway("-6")
                .ok_or("full tunnel ::/0 requested, but no IPv6 default gateway found")?,
        )
    } else {
        None
    };
    for route in plan_client_routes(
        ifname,
        allowed_lists,
        server_endpoints,
        gateway_v4.as_ref(),
        gateway_v6.as_ref(),
    ) {
        installed.add_route(route)?;
    }
    Ok(())
}

/// The routes of a client in the order they are added: per family with a
/// default prefix in `allowed_ips` (and its default gateway `(via, dev)`),
/// host routes to the server's addresses of that family outside the tunnel,
/// then the two `/1` halves into the tunnel; after that one route into the
/// tunnel per other allowed prefix.
fn plan_client_routes(
    ifname: &str,
    allowed_lists: &[Vec<IpNet>],
    server_endpoints: &[IpAddr],
    gateway_v4: Option<&(String, String)>,
    gateway_v6: Option<&(String, String)>,
) -> Vec<Route> {
    let mut routes = Vec::new();
    for (v6, gateway, halves) in [
        (false, gateway_v4, ["0.0.0.0/1", "128.0.0.0/1"]),
        (true, gateway_v6, ["::/1", "8000::/1"]),
    ] {
        let Some((gw, dev)) = gateway else {
            continue;
        };
        for ip in server_endpoints.iter().filter(|ip| ip.is_ipv6() == v6) {
            routes.push(Route::via(*ip, gw, dev));
        }
        for half in halves {
            if let Ok(prefix) = half.parse::<IpNet>() {
                routes.push(Route::dev(prefix, ifname));
            }
        }
    }
    for prefix in allowed_lists.iter().flatten() {
        if prefix.prefix_len() != 0 {
            routes.push(Route::dev(*prefix, ifname));
        }
    }
    routes
}

/// Blocks until SIGINT or SIGTERM arrives, or until a packet thread stops.
///
/// The packet pipeline runs on its own threads; only signal handling uses a
/// small single-threaded tokio runtime. A stopped thread (a panic) is an
/// error: returning lets the guards remove routes and the PID file instead
/// of leaving a full-tunnel host routed into a dead interface.
fn wait_for_shutdown(
    stopped: std::sync::mpsc::Receiver<&'static str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let mut sigterm = signal(SignalKind::terminate())?;
        let dead = tokio::task::spawn_blocking(move || stopped.recv().ok());
        tokio::select! {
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

fn detect_default_gateway(family_flag: &str) -> Option<(String, String)> {
    let out = Command::new("ip")
        .args([family_flag, "route", "show", "default"])
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&out.stdout);
    let mut parts = line.split_whitespace();
    let mut gw = None;
    let mut dev = None;
    while let Some(tok) = parts.next() {
        if tok == "via" {
            gw = parts.next().map(str::to_owned);
        } else if tok == "dev" {
            dev = parts.next().map(str::to_owned);
        }
    }
    Some((gw?, dev?))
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
        assert_eq!(route.ip_args("add"), argv("-6 route add ::/1 dev alpha0"));
        assert_eq!(route.ip_args("del"), argv("-6 route del ::/1 dev alpha0"));
        let route = Route::dev(net("10.77.0.0/24"), "alpha0");
        assert_eq!(
            route.ip_args("add"),
            argv("route add 10.77.0.0/24 dev alpha0")
        );
    }

    #[test]
    fn full_tunnel_routes_for_both_families() {
        let gw4 = ("192.0.2.1".to_owned(), "eth0".to_owned());
        let gw6 = ("fe80::1".to_owned(), "eth0".to_owned());
        let routes = plan_client_routes(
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
                argv("route add 203.0.113.10/32 via 192.0.2.1 dev eth0"),
                argv("route add 0.0.0.0/1 dev alpha0"),
                argv("route add 128.0.0.0/1 dev alpha0"),
                argv("-6 route add 2001:db8::10/128 via fe80::1 dev eth0"),
                argv("-6 route add ::/1 dev alpha0"),
                argv("-6 route add 8000::/1 dev alpha0"),
            ]
        );
    }

    #[test]
    fn split_tunnel_routes_each_prefix_with_its_family() {
        let routes = plan_client_routes(
            "alpha0",
            &[vec![net("10.77.0.0/24"), net("fd77::/64")]],
            &["203.0.113.10".parse().unwrap()],
            None,
            None,
        );
        assert_eq!(
            commands(&routes, "add"),
            vec![
                argv("route add 10.77.0.0/24 dev alpha0"),
                argv("-6 route add fd77::/64 dev alpha0"),
            ]
        );
    }

    #[test]
    fn negative_family_flag_never_follows_route() {
        let gw = ("fe80::1".to_owned(), "eth0".to_owned());
        let routes = plan_client_routes(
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
        // No IPv4 default gateway was asked for, so no IPv4 halves.
        assert!(routes.iter().all(|r| r.args[0] != "0.0.0.0/1"));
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
