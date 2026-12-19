//! Linux TUN, UDP, and routing implementation using `tokio` and `tun-rs`
//! (`ROADMAP.md` T-07).

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_core::endpoint::{Action, Endpoint, EndpointConfig, EndpointRole, PeerConfig};
use alpha_core::Tai64n;
use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::{sleep_until, Instant};
use tracing::{info, warn};
use tun_rs::DeviceBuilder;

use crate::config::Config;
use crate::keys::{parse_public_key_b64, read_private_key_file, read_psk_file};
use crate::platform::pid_file_path;
use crate::routing::RoutingTable;

/// Maximum UDP datagram receive buffer size.
const MAX_UDP_BUF: usize = 2048;

/// Tracks installed client routes so they can be removed cleanly on shutdown.
struct InstalledRoutes {
    routes: Vec<String>,
}

impl InstalledRoutes {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add_route(&mut self, args: &[String]) {
        if run_ip_cmd(&["route".to_owned(), "replace".to_owned()], args).is_ok() {
            self.routes.push(args.join(" "));
        }
    }

    fn cleanup(&self) {
        for spec in self.routes.iter().rev() {
            let parts: Vec<String> = spec.split_whitespace().map(str::to_owned).collect();
            let _ = run_ip_cmd(&["route".to_owned(), "del".to_owned()], &parts);
        }
    }
}

pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    validate_ifname(ifname)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_async(config, ifname))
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
    for peer in &config.peers {
        let public_key = parse_public_key_b64(&peer.public_key)?;
        let psk = match &peer.psk_file {
            Some(path) => Some(read_psk_file(path)?),
            None => None,
        };
        if let Some(ep) = peer.endpoint {
            server_endpoints.push(ep.ip());
        }
        allowed_lists.push(peer.allowed_ips.clone());
        peer_configs.push(PeerConfig {
            public_key,
            psk,
            endpoint: peer.endpoint,
            keepalive_secs: peer.keepalive,
        });
    }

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

    let dev = DeviceBuilder::new().name(ifname).mtu(mtu).build_async()?;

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

    let mut installed = InstalledRoutes::new();
    if role == EndpointRole::Initiator {
        let has_default_v4 = allowed_lists
            .iter()
            .flatten()
            .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V4(_)));
        if has_default_v4 {
            if let Some((gw, dev_name)) = detect_default_gateway_v4() {
                for ip in &server_endpoints {
                    if let IpAddr::V4(v4) = ip {
                        installed.add_route(&[
                            format!("{v4}/32"),
                            "via".to_owned(),
                            gw.clone(),
                            "dev".to_owned(),
                            dev_name.clone(),
                        ]);
                    }
                }
            }
        }
        for prefix in allowed_lists.iter().flatten() {
            installed.add_route(&[prefix.to_string(), "dev".to_owned(), ifname.to_owned()]);
        }
    }

    let pid_path = pid_file_path(ifname);
    let _ = fs::write(&pid_path, format!("{}\n", std::process::id()));

    let start = Instant::now();
    let mut next_tick_at = Instant::now() + Duration::from_secs(1);
    let mut udp_buf = vec![0u8; MAX_UDP_BUF];
    let mut tun_buf = vec![0u8; usize::from(mtu) + 64];
    let mut sigterm = signal(SignalKind::terminate())?;

    info!(ifname, mtu, "tunnel interface is up");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down");
                break;
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                break;
            }
            res = udp.recv_from(&mut udp_buf) => {
                let (len, src) = res?;
                let now = start.elapsed();
                let unix_now = current_tai64n()?;
                let actions = endpoint.handle_datagram(now, unix_now, src, &udp_buf[..len], &mut OsRng);
                dispatch_actions(actions, &udp, &dev, &routing, start, &mut next_tick_at).await;
            }
            res = dev.recv(&mut tun_buf) => {
                let len = res?;
                let pkt = &tun_buf[..len];
                if let Some(peer_id) = routing.lookup_destination(pkt) {
                    let now = start.elapsed();
                    let unix_now = current_tai64n()?;
                    let actions = endpoint.send_ip_packet(now, unix_now, peer_id, pkt, &mut OsRng);
                    dispatch_actions(actions, &udp, &dev, &routing, start, &mut next_tick_at).await;
                }
            }
            _ = sleep_until(next_tick_at) => {
                let now = start.elapsed();
                let unix_now = current_tai64n()?;
                let actions = endpoint.tick(now, unix_now, &mut OsRng);
                next_tick_at = Instant::now() + Duration::from_secs(1);
                dispatch_actions(actions, &udp, &dev, &routing, start, &mut next_tick_at).await;
            }
        }
    }

    installed.cleanup();
    let _ = fs::remove_file(&pid_path);
    Ok(())
}

async fn dispatch_actions(
    actions: Vec<Action>,
    udp: &UdpSocket,
    dev: &tun_rs::AsyncDevice,
    routing: &RoutingTable,
    start: Instant,
    next_tick_at: &mut Instant,
) {
    for action in actions {
        match action {
            Action::SendDatagram { addr, bytes } => {
                if let Err(err) = udp.send_to(&bytes, addr).await {
                    warn!(%addr, %err, "failed to send UDP datagram");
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

fn detect_default_gateway_v4() -> Option<(String, String)> {
    let out = Command::new("ip")
        .args(["route", "show", "default"])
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
