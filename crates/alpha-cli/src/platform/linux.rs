//! Linux TUN, UDP, and routing implementation using `tokio` and `tun-rs`
//! (`ROADMAP.md` T-07).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId};
use ipnet::IpNet;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{info, warn};
use tun_rs::DeviceBuilder;

use crate::config::{Config, HttpsEndpoint, HttpsFileConfig};
use crate::keys::{parse_public_key_b64, read_private_key_file, read_psk_file};
use crate::platform::dataplane::{self, HttpsSide};
use crate::platform::pid_file_path;
use crate::routing::RoutingTable;
use alpha_cli::transport::https::{
    server_tls_config, start_server, ws_path, HttpsHub, HttpsServerSettings,
};
use alpha_cli::transport::https_client::{
    client_tls_config, client_tls_config_with_ca_file, start_client, HttpsClient,
    HttpsClientSettings,
};
use alpha_cli::transport::select::{Supervisor, TransportMode};

/// Requested UDP socket buffer size. With the kernel default (~208 KiB) the
/// server's receive queue overflowed under one bulk TCP flow (7% of
/// datagrams dropped in `scripts/bench-netns.sh`) and throughput fell.
const UDP_SOCKET_BUFFER: usize = 4 << 20;

/// Tracks routes added by this process and removes them on drop so even early
/// errors leave the host routing table clean.
struct InstalledRoutes {
    routes: Vec<Vec<String>>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add_route(&mut self, args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
        run_ip_cmd(&["route".to_owned(), "add".to_owned()], &args)?;
        self.routes.push(args);
        Ok(())
    }

    fn cleanup(&mut self) {
        for args in self.routes.drain(..).rev() {
            if let Err(err) = run_ip_cmd(&["route".to_owned(), "del".to_owned()], &args) {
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

/// PID file guard that prevents concurrent instances and removes the file on drop.
struct PidFileGuard {
    path: PathBuf,
}

impl PidFileGuard {
    fn create(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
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

pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    run(config, ifname)
}

pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    let pid_path = pid_file_path(ifname);
    let pid_text = fs::read_to_string(&pid_path)?;
    let pid = pid_text.trim();
    if !pid.chars().all(|c| c.is_ascii_digit()) || pid.is_empty() {
        return Err("invalid PID file contents".into());
    }
    let status = Command::new("kill").args(["-TERM", pid]).status()?;
    if !status.success() {
        return Err(format!("failed to send SIGTERM to pid {pid}").into());
    }
    Ok(())
}

fn run(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    let local_static = read_private_key_file(&config.interface.private_key_file)?;
    let local_public = local_static.public_bytes();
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
        if let (Some(https), TransportMode::Https | TransportMode::Auto) =
            (&peer.https_endpoint, mode)
        {
            let addrs = resolve_https_endpoint(https)?;
            server_endpoints.extend(addrs.iter().map(SocketAddr::ip));
            let settings = HttpsClientSettings {
                host: https.host.clone(),
                port: https.port,
                addrs,
                ws_path: peer
                    .https_path
                    .clone()
                    .unwrap_or_else(|| ws_path(&public_key)),
                tls: match &peer.https_ca_file {
                    Some(ca) => client_tls_config_with_ca_file(ca)?,
                    None => client_tls_config(),
                },
            };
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

    let endpoint = Endpoint::new(ep_cfg, peer_configs);
    let routing = RoutingTable::new(allowed_lists.clone());

    let bind_addr: SocketAddr = match config.interface.listen_port {
        Some(port) => SocketAddr::from(([0, 0, 0, 0], port)),
        None => SocketAddr::from(([0, 0, 0, 0], 0)),
    };
    let udp = UdpSocket::bind(bind_addr)?;
    tune_udp_buffers(&udp);
    info!(ifname, bind = %udp.local_addr()?, "UDP socket bound");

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
            let (rt, client, inbound) = start_https_client(settings)?;
            info!(?mode, "HTTPS transport client ready");
            supervisor = Some((peer_id, Supervisor::new(mode, udp_endpoint)));
            (Some(rt), Some(HttpsSide::Client(client)), Some(inbound))
        }
        (None, None) => (None, None, None),
    };

    let dev = build_tun(ifname, mtu)?;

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

    let _pid_guard = PidFileGuard::create(pid_file_path(ifname))?;
    let mut installed = InstalledRoutes::new();
    if role == EndpointRole::Initiator {
        install_client_routes(ifname, &allowed_lists, &server_endpoints, &mut installed)?;
    }

    info!(
        ifname,
        mtu,
        offload = dev.tcp_gso(),
        "tunnel interface is up"
    );
    let shared = Arc::new(dataplane::Shared::new(
        endpoint, udp, https_side, dev, routing, mtu,
    )?);
    let stopped = dataplane::spawn(shared, https_inbound, supervisor)?;
    wait_for_shutdown(stopped)?;

    // `installed` and `_pid_guard` clean up automatically on return / drop.
    Ok(())
}

/// Most received HTTPS messages waiting for the packet threads; beyond
/// this they are dropped like lost UDP datagrams (`SPEC.md` §12.7).
const HTTPS_INBOUND_DEPTH: usize = 4096;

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
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("alpha-https")
        .enable_all()
        .build()?;
    let (tx, rx) = std::sync::mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
    let hub = rt.block_on(start_server(settings, tx))?;
    info!(listen = %hub.local_addr(), "HTTPS transport listening");
    Ok((rt, hub, rx))
}

/// Resolves the HTTPS server name once, before the tunnel routes exist.
///
/// The client then connects only to these addresses, and each of them gets
/// a bypass route around a full tunnel; a later DNS answer could point into
/// the tunnel, which is down exactly when the fallback is needed.
fn resolve_https_endpoint(
    https: &HttpsEndpoint,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error>> {
    let mut addrs: Vec<SocketAddr> = (https.host.as_str(), https.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve https_endpoint host: {e}"))?
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Err("https_endpoint host resolves to no address".into());
    }
    Ok(addrs)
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
    let has_default_v4 = allowed_lists
        .iter()
        .flatten()
        .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V4(_)));
    let has_default_v6 = allowed_lists
        .iter()
        .flatten()
        .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V6(_)));

    if has_default_v4 {
        let (gw, dev_name) = detect_default_gateway("-4")
            .ok_or("full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found")?;
        for ip in server_endpoints {
            if let IpAddr::V4(v4) = ip {
                installed.add_route(vec![
                    format!("{v4}/32"),
                    "via".to_owned(),
                    gw.clone(),
                    "dev".to_owned(),
                    dev_name.clone(),
                ])?;
            }
        }
        for half in ["0.0.0.0/1", "128.0.0.0/1"] {
            installed.add_route(vec![half.to_owned(), "dev".to_owned(), ifname.to_owned()])?;
        }
    }

    if has_default_v6 {
        let (gw, dev_name) = detect_default_gateway("-6")
            .ok_or("full tunnel ::/0 requested, but no IPv6 default gateway found")?;
        for ip in server_endpoints {
            if let IpAddr::V6(v6) = ip {
                installed.add_route(vec![
                    "-6".to_owned(),
                    format!("{v6}/128"),
                    "via".to_owned(),
                    gw.clone(),
                    "dev".to_owned(),
                    dev_name.clone(),
                ])?;
            }
        }
        for half in ["::/1", "8000::/1"] {
            installed.add_route(vec![
                "-6".to_owned(),
                half.to_owned(),
                "dev".to_owned(),
                ifname.to_owned(),
            ])?;
        }
    }

    for prefix in allowed_lists.iter().flatten() {
        if prefix.prefix_len() == 0 {
            continue;
        }
        let mut args = Vec::new();
        if matches!(prefix, IpNet::V6(_)) {
            args.push("-6".to_owned());
        }
        args.push(prefix.to_string());
        args.push("dev".to_owned());
        args.push(ifname.to_owned());
        installed.add_route(args)?;
    }

    Ok(())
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

/// Creates the TUN device with TSO/GSO offload, falling back to a plain
/// device on kernels that refuse `IFF_VNET_HDR`.
fn build_tun(ifname: &str, mtu: u16) -> Result<tun_rs::SyncDevice, Box<dyn std::error::Error>> {
    match DeviceBuilder::new()
        .name(ifname)
        .mtu(mtu)
        .offload(true)
        .build_sync()
    {
        Ok(dev) => Ok(dev),
        Err(err) => {
            warn!(%err, "TUN offload unavailable, using plain device");
            Ok(DeviceBuilder::new().name(ifname).mtu(mtu).build_sync()?)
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
