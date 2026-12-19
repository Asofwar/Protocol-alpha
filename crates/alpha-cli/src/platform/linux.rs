//! Linux TUN, UDP, and routing implementation using `tokio` and `tun-rs`
//! (`ROADMAP.md` T-07).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_core::endpoint::{Action, Endpoint, EndpointConfig, EndpointRole, PeerConfig};
use alpha_core::Tai64n;
use ipnet::IpNet;
use rand_core::OsRng;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::{sleep_until, Instant};
use tracing::{info, warn};
use tun_rs::{DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use crate::config::Config;
use crate::keys::{parse_public_key_b64, read_private_key_file, read_psk_file};
use crate::platform::pid_file_path;
use crate::routing::RoutingTable;

/// Maximum UDP datagram receive buffer size.
const MAX_UDP_BUF: usize = 2048;

/// Upper bound on datagrams handled per UDP wakeup before yielding.
const IO_BATCH: usize = 128;

/// Requested UDP socket buffer size. With the kernel default (~208 KiB) the
/// server's receive queue overflowed under one bulk TCP flow (7% of
/// datagrams dropped in `scripts/bench-netns.sh`) and throughput fell.
const UDP_SOCKET_BUFFER: usize = 4 << 20;

/// Most datagrams the kernel accepts in one UDP GSO send (`UDP_MAX_SEGMENTS`).
const GSO_MAX_SEGMENTS: usize = 64;

/// Largest UDP GSO payload: one IPv4 datagram minus IP and UDP headers.
const GSO_MAX_BYTES: usize = 65_507;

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
    let rt = tokio::runtime::Builder::new_current_thread()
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
    tune_udp_buffers(&udp);
    info!(ifname, bind = %udp.local_addr()?, "UDP socket bound");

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

    let start = Instant::now();
    let mut next_tick_at = Instant::now() + Duration::from_secs(1);
    let mut io = DataPlane::new(mtu);
    let mut sigterm = signal(SignalKind::terminate())?;

    info!(
        ifname,
        mtu,
        offload = dev.tcp_gso(),
        "tunnel interface is up"
    );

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
            res = udp.readable() => {
                if let Err(err) = res {
                    warn!(%err, "UDP socket error");
                    continue;
                }
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    continue;
                };
                // Drain everything the socket has queued in one wakeup.
                for _ in 0..IO_BATCH {
                    let (len, src) = match udp.try_recv_from(&mut io.udp_buf) {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                        Err(err) => {
                            warn!(%err, "UDP receive error");
                            break;
                        }
                    };
                    let actions = endpoint.handle_datagram(
                        start.elapsed(), unix_now, src, &io.udp_buf[..len], &mut OsRng,
                    );
                    io.queue(actions, &routing, start, &mut next_tick_at);
                }
                io.flush(&udp, &dev).await;
            }
            res = dev.recv_multiple(&mut io.tun_raw, &mut io.tun_bufs, &mut io.tun_sizes, 0) => {
                let count = match res {
                    Ok(n) => n,
                    Err(err) => {
                        warn!(%err, "TUN receive error");
                        continue;
                    }
                };
                let Ok(unix_now) = current_tai64n() else {
                    warn!("system clock unavailable");
                    continue;
                };
                // With offload one read can carry a whole TSO super-packet
                // that tun-rs has already split into MTU-sized IP packets.
                for i in 0..count {
                    let len = io.tun_sizes[i];
                    let Some(pkt) = io.tun_bufs[i].get(..len) else { continue };
                    if let Some(peer_id) = routing.lookup_destination(pkt) {
                        let actions = endpoint.send_ip_packet(
                            start.elapsed(), unix_now, peer_id, pkt, &mut OsRng,
                        );
                        io.queue(actions, &routing, start, &mut next_tick_at);
                    }
                }
                io.flush(&udp, &dev).await;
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
                io.queue(actions, &routing, start, &mut next_tick_at);
                io.flush(&udp, &dev).await;
            }
        }
    }

    // `installed` and `_pid_guard` clean up automatically on return / drop.
    Ok(())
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

/// Reusable buffers and output queues for the packet loop (`ROADMAP.md` T-10).
///
/// Packets are processed in batches: one wakeup drains the UDP socket or
/// reads a whole TUN offload batch, and the resulting writes are flushed
/// together. TUN writes go through `send_multiple`, which coalesces TCP
/// segments back into large packets (GRO) when offload is active.
struct DataPlane {
    udp_buf: Vec<u8>,
    tun_raw: Vec<u8>,
    tun_bufs: Vec<Vec<u8>>,
    tun_sizes: Vec<usize>,
    udp_out: Vec<(SocketAddr, Vec<u8>)>,
    tun_out: Vec<Vec<u8>>,
    gro: GROTable,
    gso_buf: Vec<u8>,
    udp_gso: bool,
}

impl DataPlane {
    fn new(mtu: u16) -> Self {
        let pkt = usize::from(mtu) + 64;
        Self {
            udp_buf: vec![0u8; MAX_UDP_BUF],
            tun_raw: vec![0u8; VIRTIO_NET_HDR_LEN + 65_535],
            tun_bufs: vec![vec![0u8; pkt]; IDEAL_BATCH_SIZE],
            tun_sizes: vec![0usize; IDEAL_BATCH_SIZE],
            udp_out: Vec::with_capacity(IDEAL_BATCH_SIZE),
            tun_out: Vec::with_capacity(IO_BATCH),
            gro: GROTable::default(),
            gso_buf: Vec::with_capacity(GSO_MAX_BYTES),
            udp_gso: true,
        }
    }

    /// Turns endpoint actions into queued writes.
    fn queue(
        &mut self,
        actions: Vec<Action>,
        routing: &RoutingTable,
        start: Instant,
        next_tick_at: &mut Instant,
    ) {
        for action in actions {
            match action {
                Action::SendDatagram { addr, bytes } => self.udp_out.push((addr, bytes)),
                Action::DeliverIpPacket { peer_id, bytes } => {
                    if routing.is_allowed_source(peer_id, &bytes) {
                        // `send_multiple` needs room for the virtio header
                        // in front of each packet.
                        let mut framed = Vec::with_capacity(VIRTIO_NET_HDR_LEN + bytes.len());
                        framed.resize(VIRTIO_NET_HDR_LEN, 0);
                        framed.extend_from_slice(&bytes);
                        self.tun_out.push(framed);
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

    /// Writes everything queued by [`Self::queue`].
    ///
    /// Runs of equal-size datagrams to one address (a TSO burst after
    /// encryption) go out with one UDP GSO `sendmsg`; the rest one by one.
    async fn flush(&mut self, udp: &UdpSocket, dev: &tun_rs::AsyncDevice) {
        let queued = std::mem::take(&mut self.udp_out);
        let mut rest = queued.as_slice();
        while let Some(((addr, first), _)) = rest.split_first() {
            let run = if self.udp_gso {
                gso_run_len(rest, *addr, first.len())
            } else {
                1
            };
            let (now, later) = rest.split_at(run);
            rest = later;
            if run > 1 {
                match self.send_gso(udp, *addr, now).await {
                    Ok(()) => continue,
                    Err(err) if gso_unsupported(&err) => {
                        // The kernel, driver or path cannot segment: stop
                        // trying for the rest of the run.
                        warn!(%err, "UDP GSO unsupported, disabling GSO");
                        self.udp_gso = false;
                    }
                    Err(err) => {
                        // Transient (for example ENOBUFS): keep GSO on and
                        // retry this run datagram by datagram.
                        warn!(%err, datagrams = run, "UDP GSO send failed");
                    }
                }
            }
            for (addr, bytes) in now {
                if let Err(err) = send_one(udp, *addr, bytes).await {
                    warn!(%addr, %err, "failed to send UDP datagram");
                }
            }
        }
        self.udp_out = queued;
        self.udp_out.clear();

        if !self.tun_out.is_empty() {
            if let Err(err) = dev
                .send_multiple(&mut self.gro, &mut self.tun_out, VIRTIO_NET_HDR_LEN)
                .await
            {
                let packets = self.tun_out.len();
                warn!(%err, packets, "failed to write IP packets to TUN");
            }
            self.tun_out.clear();
        }
    }

    /// Sends a run of datagrams to one address with a single `sendmsg` and
    /// `UDP_SEGMENT` (UDP GSO). The kernel cuts the buffer back into the
    /// original datagrams, so what goes on the wire is unchanged.
    async fn send_gso(
        &mut self,
        udp: &UdpSocket,
        addr: SocketAddr,
        run: &[(SocketAddr, Vec<u8>)],
    ) -> std::io::Result<()> {
        use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, SockaddrStorage};
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;

        let Some((_, first)) = run.first() else {
            return Ok(());
        };
        let segment = u16::try_from(first.len()).map_err(|_| ErrorKind::InvalidInput)?;
        self.gso_buf.clear();
        for (_, bytes) in run {
            self.gso_buf.extend_from_slice(bytes);
        }
        let dest = SockaddrStorage::from(addr);
        let fd = udp.as_raw_fd();
        loop {
            udp.writable().await?;
            let sent = udp.try_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(&self.gso_buf)];
                let cmsg = [ControlMessage::UdpGsoSegments(&segment)];
                sendmsg(fd, &iov, &cmsg, MsgFlags::empty(), Some(&dest))
                    .map_err(std::io::Error::from)
            });
            match sent {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Errors after which UDP GSO will not start working, so it is switched off:
/// `EIO` (device cannot checksum/segment), `EINVAL` (rejected segment size),
/// `ENOPROTOOPT`/`EOPNOTSUPP` (kernel without `UDP_SEGMENT`).
fn gso_unsupported(err: &std::io::Error) -> bool {
    use nix::errno::Errno;

    err.raw_os_error().is_some_and(|code| {
        [
            Errno::EIO,
            Errno::EINVAL,
            Errno::ENOPROTOOPT,
            Errno::EOPNOTSUPP,
        ]
        .iter()
        .any(|e| *e as i32 == code)
    })
}

/// Sends one datagram, waiting for socket space if needed.
async fn send_one(udp: &UdpSocket, addr: SocketAddr, bytes: &[u8]) -> std::io::Result<usize> {
    match udp.try_send_to(bytes, addr) {
        Err(err) if err.kind() == ErrorKind::WouldBlock => udp.send_to(bytes, addr).await,
        other => other,
    }
}

/// Length of the leading run of `queue` that one UDP GSO send can carry:
/// same destination, every datagram `segment` bytes long except that the
/// last may be shorter, at most [`GSO_MAX_SEGMENTS`] datagrams and
/// [`GSO_MAX_BYTES`] in total. Always at least 1 for a non-empty queue.
fn gso_run_len(queue: &[(SocketAddr, Vec<u8>)], addr: SocketAddr, segment: usize) -> usize {
    let mut total = 0usize;
    let mut run = 0usize;
    for (dst, bytes) in queue.iter().take(GSO_MAX_SEGMENTS) {
        if *dst != addr || bytes.len() > segment || bytes.is_empty() {
            break;
        }
        total += bytes.len();
        if total > GSO_MAX_BYTES {
            break;
        }
        run += 1;
        if bytes.len() < segment {
            break; // a short datagram can only be the last segment
        }
    }
    run.max(1)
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
fn build_tun(ifname: &str, mtu: u16) -> Result<tun_rs::AsyncDevice, Box<dyn std::error::Error>> {
    match DeviceBuilder::new()
        .name(ifname)
        .mtu(mtu)
        .offload(true)
        .build_async()
    {
        Ok(dev) => Ok(dev),
        Err(err) => {
            warn!(%err, "TUN offload unavailable, using plain device");
            Ok(DeviceBuilder::new().name(ifname).mtu(mtu).build_async()?)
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
    use std::net::Ipv4Addr;

    use alpha_core::PeerId;

    use super::*;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn routing() -> RoutingTable {
        RoutingTable::new(vec![vec!["10.77.0.2/32".parse().unwrap()]])
    }

    #[test]
    fn queue_frames_tun_packets_with_virtio_headroom() {
        let mut io = DataPlane::new(1380);
        let start = Instant::now();
        let mut next_tick = start + Duration::from_secs(10);
        let pkt = ipv4_packet(Ipv4Addr::new(10, 77, 0, 2), Ipv4Addr::new(10, 77, 0, 1));
        io.queue(
            vec![Action::DeliverIpPacket {
                peer_id: PeerId(0),
                bytes: pkt.clone(),
            }],
            &routing(),
            start,
            &mut next_tick,
        );
        assert_eq!(io.tun_out.len(), 1);
        assert_eq!(
            &io.tun_out[0][..VIRTIO_NET_HDR_LEN],
            &[0u8; VIRTIO_NET_HDR_LEN]
        );
        assert_eq!(&io.tun_out[0][VIRTIO_NET_HDR_LEN..], &pkt[..]);
    }

    #[test]
    fn negative_queue_drops_packet_with_foreign_source() {
        // Cryptokey routing: a peer may only inject its own allowed sources.
        let mut io = DataPlane::new(1380);
        let start = Instant::now();
        let mut next_tick = start + Duration::from_secs(10);
        let spoofed = ipv4_packet(Ipv4Addr::new(10, 77, 0, 99), Ipv4Addr::new(10, 77, 0, 1));
        io.queue(
            vec![Action::DeliverIpPacket {
                peer_id: PeerId(0),
                bytes: spoofed,
            }],
            &routing(),
            start,
            &mut next_tick,
        );
        assert!(io.tun_out.is_empty());
    }

    #[test]
    fn queue_collects_datagrams_and_pulls_tick_forward() {
        let mut io = DataPlane::new(1380);
        let start = Instant::now();
        let mut next_tick = start + Duration::from_secs(10);
        let addr: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        io.queue(
            vec![
                Action::SendDatagram {
                    addr,
                    bytes: vec![1, 2, 3],
                },
                Action::ScheduleTick {
                    at: Duration::from_secs(2),
                },
                Action::ScheduleTick {
                    at: Duration::from_secs(30),
                },
            ],
            &routing(),
            start,
            &mut next_tick,
        );
        assert_eq!(io.udp_out, vec![(addr, vec![1, 2, 3])]);
        assert_eq!(next_tick, start + Duration::from_secs(2));
    }

    fn dgrams(spec: &[(&str, usize)]) -> Vec<(SocketAddr, Vec<u8>)> {
        spec.iter()
            .map(|&(addr, len)| (addr.parse().unwrap(), vec![0xAA; len]))
            .collect()
    }

    const A: &str = "198.51.100.1:51820";
    const B: &str = "198.51.100.2:51820";

    #[test]
    fn gso_run_takes_equal_datagrams_and_a_short_tail() {
        let q = dgrams(&[(A, 1400), (A, 1400), (A, 1400), (A, 700), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 1400), 4);
    }

    #[test]
    fn negative_gso_run_stops_at_other_peer_or_longer_datagram() {
        let q = dgrams(&[(A, 1400), (B, 1400), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 1400), 1);
        let q = dgrams(&[(A, 700), (A, 1400)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 700), 1);
        let q = dgrams(&[(A, 100), (A, 0)]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 100), 1);
    }

    #[test]
    fn gso_run_respects_kernel_limits() {
        let q = dgrams(&[(A, 100); 100]);
        assert_eq!(gso_run_len(&q, A.parse().unwrap(), 100), GSO_MAX_SEGMENTS);
        let q = dgrams(&[(A, 1450); 64]);
        let run = gso_run_len(&q, A.parse().unwrap(), 1450);
        assert_eq!(run, GSO_MAX_BYTES / 1450);
        assert!(run * 1450 <= GSO_MAX_BYTES);
    }

    #[test]
    fn gso_unsupported_only_for_permanent_errors() {
        use std::io::Error;
        for code in [
            nix::libc::EIO,
            nix::libc::EINVAL,
            nix::libc::ENOPROTOOPT,
            nix::libc::EOPNOTSUPP,
        ] {
            assert!(gso_unsupported(&Error::from_raw_os_error(code)));
        }
        for code in [
            nix::libc::ENOBUFS,
            nix::libc::EAGAIN,
            nix::libc::ECONNREFUSED,
        ] {
            assert!(!gso_unsupported(&Error::from_raw_os_error(code)));
        }
        assert!(!gso_unsupported(&Error::other("not an OS error")));
    }

    /// Loopback, no root: a GSO send must arrive as the original datagrams,
    /// byte for byte, including a shorter last one.
    #[tokio::test]
    async fn send_gso_delivers_original_datagrams_on_loopback() {
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = rx.local_addr().unwrap();
        let mut sent: Vec<(SocketAddr, Vec<u8>)> = (0..5u8).map(|i| (dst, vec![i; 1200])).collect();
        sent.push((dst, vec![0xEE; 300]));
        assert_eq!(gso_run_len(&sent, dst, 1200), sent.len());

        let mut io = DataPlane::new(1380);
        match io.send_gso(&tx, dst, &sent).await {
            Ok(()) => {}
            // Kernels without UDP_SEGMENT: nothing to check here.
            Err(err) if gso_unsupported(&err) => return,
            Err(err) => panic!("GSO send failed: {err}"),
        }

        let mut buf = vec![0u8; 2048];
        for (_, expected) in &sent {
            let (len, from) = tokio::time::timeout(Duration::from_secs(5), rx.recv_from(&mut buf))
                .await
                .expect("datagram did not arrive")
                .unwrap();
            assert_eq!(from, tx.local_addr().unwrap());
            assert_eq!(&buf[..len], expected.as_slice());
        }
    }
}
