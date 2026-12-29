//! Portable tunnel loop for every client but the Linux one (`ROADMAP.md`
//! T-15): Windows, macOS and Android.
//!
//! The Linux client keeps its own multi-threaded data plane
//! (`platform/dataplane.rs`). Everywhere else one tokio task runs the
//! packets, the timers and the transport supervisor: UDP, the HTTPS
//! transport and the automatic UDP ↔ HTTPS switch (`SPEC.md` §12.8). The
//! platform code only creates the TUN device and sets addresses and routes;
//! the device reaches this loop through [`TunIo`].
//!
//! A running tunnel is driven through [`Control`]: stop it, read
//! [`TunnelStats`] and receive [`TunnelEvent`]s (the desktop service and the
//! Android bridge forward them to the GUI, `ROADMAP.md` T-20).

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, HandshakeStatus, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::{PqPublicKey, PqStaticKeyPair, PresharedKey, StaticKeyPair, Tai64n};
use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, Notify};
use tokio::time::{interval, sleep_until, Instant, MissedTickBehavior};
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::clock::TunnelClock;
use crate::config::{peer_pq_public_keys, Config, HttpsEndpoint, PeerFileConfig};
use crate::journal::{Event, TunnelJournal};
use crate::keys::{
    parse_public_key_b64, read_pq_private_key_file, read_private_key_file, read_psk_file, KeyError,
};
use crate::routing::RoutingTable;
use crate::transport::https::ws_path;
use crate::transport::https_client::{
    start_client_with_journal, HttpsClient, HttpsClientSettings, LateAddrs,
};
use crate::transport::select::{Supervisor, TransportMode};
use crate::udp_family;
use crate::AtomicU64;

/// How often the transport supervisor and the status check run
/// (`SPEC.md` §12.8), as on Linux.
pub const SUPERVISOR_PERIOD: Duration = Duration::from_secs(1);

/// Most received HTTPS messages waiting for the packet loop; beyond this
/// they are dropped like lost UDP datagrams (`SPEC.md` §12.7).
pub const HTTPS_INBOUND_DEPTH: usize = 4096;

/// Receive buffer for one UDP datagram: the largest a socket can return, so
/// a big tunnel MTU never truncates a packet.
const MAX_UDP_BUF: usize = 65_535;

/// Room above the MTU in the TUN read buffer (a device may prepend a header).
const TUN_BUF_SLACK: usize = 64;

/// Most events a slow subscriber may fall behind before it misses some.
const EVENT_BACKLOG: usize = 64;

/// How long a tunnel in `auto` mode waits at the start for the addresses of
/// the HTTPS server before it starts over UDP without them.
const AUTO_RESOLVE_WAIT: Duration = Duration::from_secs(3);

/// Unanswered Init messages after which the server counts as silent: one
/// may simply be lost.
pub const STALLED_ATTEMPTS: u32 = 2;

/// Error of the client loop or its setup. Messages never hold key material
/// (`CLAUDE.md` §6.6).
pub type ClientError = Box<dyn std::error::Error + Send + Sync>;

/// Messages the HTTPS transport client received, with the server address.
type HttpsInbound = std::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>;

/// A TUN device as the loop uses it: one IP packet per call.
pub trait TunIo: Send + Sync {
    /// Reads one IP packet into `buf`.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Writes one IP packet.
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
impl TunIo for tun_rs::AsyncDevice {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        tun_rs::AsyncDevice::recv(self, buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        tun_rs::AsyncDevice::send(self, packet)
    }
}

/// Transport the tunnel runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// UDP with the noise obfuscation (`SPEC.md` §6).
    Udp,
    /// WebSocket over TLS (`SPEC.md` §12).
    Https,
}

impl Transport {
    fn of(addr: PeerAddr) -> Self {
        if addr.is_udp() {
            Self::Udp
        } else {
            Self::Https
        }
    }
}

/// `ip:port` of the server, for the journal.
fn address(addr: PeerAddr) -> String {
    match addr {
        PeerAddr::Udp(addr) | PeerAddr::Https(addr) => addr.to_string(),
    }
}

/// What a tunnel reports while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    /// No session with the server yet, or the session was lost.
    Connecting,
    /// A session with the server is established.
    Up {
        /// Transport the session runs on.
        transport: Transport,
    },
    /// The session moved to another transport (`SPEC.md` §12.8).
    TransportChanged {
        /// Previous transport.
        from: Transport,
        /// New transport.
        to: Transport,
    },
    /// The handshake in progress sent Init number `attempt` (2 and up)
    /// without an answer yet.
    HandshakeRetry {
        /// Init messages sent by this handshake so far.
        attempt: u32,
    },
    /// The tunnel stopped; `error` is `None` after [`Control::stop`].
    Stopped {
        /// Why the loop ended, safe to show (no secrets).
        error: Option<String>,
    },
}

/// Counters and state of a tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelStats {
    /// Bytes of IP packets received from the tunnel and written to the TUN.
    pub rx_bytes: u64,
    /// Original IP bytes accepted by the UDP socket or HTTPS send queue.
    /// Excludes control messages, padding and packets awaiting a session.
    pub tx_bytes: u64,
    /// When the last handshake with the server completed (to the second).
    pub last_handshake: Option<SystemTime>,
    /// Transport of the current session, `None` without one.
    pub transport: Option<Transport>,
    /// Current address of the server (`udp://ip:port` or `https://ip:port`).
    pub endpoint: Option<String>,
}

/// Shared control block of a running tunnel: stop it, read its counters and
/// subscribe to its events. Cheap to clone through `Arc`.
#[derive(Debug)]
pub struct Control {
    stopping: AtomicBool,
    dns_ignored: AtomicBool,
    wake: Notify,
    network: Notify,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    status: Mutex<Status>,
    events: broadcast::Sender<TunnelEvent>,
    journal: Option<TunnelJournal>,
    /// The packet loop could not send a packet since the last check, see
    /// [`Control::send_failed`].
    send_failed: AtomicBool,
    send_error: Mutex<Option<String>>,
    /// Between [`Control::offline`] and [`Control::network_changed`].
    offline: AtomicBool,
}

#[derive(Debug, Default)]
struct Status {
    last_handshake: Option<SystemTime>,
    transport: Option<Transport>,
    endpoint: Option<String>,
    /// Init messages of the running handshake without an answer.
    pending_attempts: u32,
}

impl Control {
    /// A control block for a tunnel that has not started yet.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::build(None)
    }

    /// Like [`Control::new`], for a tunnel that writes down in `journal`
    /// how the connection goes.
    #[must_use]
    pub fn with_journal(journal: TunnelJournal) -> Arc<Self> {
        Self::build(Some(journal))
    }

    fn build(journal: Option<TunnelJournal>) -> Arc<Self> {
        let (events, _) = broadcast::channel(EVENT_BACKLOG);
        Arc::new(Self {
            stopping: AtomicBool::new(false),
            dns_ignored: AtomicBool::new(false),
            wake: Notify::new(),
            network: Notify::new(),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            status: Mutex::new(Status::default()),
            events,
            journal,
            send_failed: AtomicBool::new(false),
            send_error: Mutex::new(None),
            offline: AtomicBool::new(false),
        })
    }

    /// Adds `event` to the journal, if the tunnel has one.
    fn note(&self, event: Event) {
        if let Some(journal) = &self.journal {
            journal.note(event);
        }
    }

    fn sent_ip(&self, bytes: usize) {
        if bytes != 0 {
            self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }

    /// Notes that the system refused to send a packet to the server. Cheap
    /// enough for every packet: only the first error between two checks of
    /// [`StatusTracker`] is kept.
    fn send_failed(&self, err: &io::Error) {
        if self.journal.is_some() && !self.send_failed.swap(true, Ordering::Relaxed) {
            *self
                .send_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(err.to_string());
        }
    }

    fn take_send_error(&self) -> Option<String> {
        if !self.send_failed.load(Ordering::Relaxed) {
            return None;
        }
        let error = self
            .send_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.send_failed.store(false, Ordering::Relaxed);
        error
    }

    fn note_send_error(&self) {
        let error = self.take_send_error();
        // Without a network every packet fails, with errors that lead astray:
        // the ones for the server go into the tunnel itself.
        if let Some(error) = error.filter(|_| !self.offline.load(Ordering::Relaxed)) {
            self.note(Event::SendFailed { error });
        }
    }

    /// Asks the loop to stop; it returns after cleaning up. Idempotent.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// Tells the loop that the computer is on another network: it shakes
    /// hands again at once instead of waiting for the server's silence, and
    /// replaces the HTTPS connection.
    pub fn network_changed(&self) {
        // What could not be sent on the old network is no news on this one.
        self.take_send_error();
        self.offline.store(false, Ordering::Relaxed);
        self.network.notify_one();
    }

    /// Notes that the system does not use the DNS servers of the profile:
    /// names may be looked up around the tunnel.
    pub fn dns_failed(&self) {
        self.dns_ignored.store(true, Ordering::SeqCst);
        self.note(Event::DnsNotApplied);
    }

    /// Notes that no network of the computer leads to the server.
    pub fn offline(&self) {
        self.offline.store(true, Ordering::Relaxed);
        self.note(Event::Offline);
    }

    /// False after [`Control::dns_failed`].
    #[must_use]
    pub fn dns_applied(&self) -> bool {
        !self.dns_ignored.load(Ordering::SeqCst)
    }

    /// True while the server leaves handshakes unanswered.
    #[must_use]
    pub fn is_stalled(&self) -> bool {
        self.lock_status().pending_attempts >= STALLED_ATTEMPTS
    }

    /// True once [`Control::stop`] was called.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> TunnelStats {
        let status = self.lock_status();
        TunnelStats {
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            last_handshake: status.last_handshake,
            transport: status.transport,
            endpoint: status.endpoint.clone(),
        }
    }

    /// Events from now on. A subscriber that falls more than 64 events
    /// behind gets `RecvError::Lagged` and continues with newer ones.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<TunnelEvent> {
        self.events.subscribe()
    }

    fn emit(&self, event: TunnelEvent) {
        debug!(?event, "tunnel event");
        // No subscriber is fine: nobody is watching.
        let _ = self.events.send(event);
    }

    fn lock_status(&self) -> MutexGuard<'_, Status> {
        // Each critical section only assigns or clones fields, so the
        // state stays consistent even if a holder panicked.
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn stopped(&self) {
        loop {
            let notified = self.wake.notified();
            if self.is_stopping() {
                return;
            }
            notified.await;
        }
    }
}

/// Gives `endpoint` the ML-KEM public keys of its peers, `keys[i]` for
/// `PeerId(i)` as [`peer_pq_public_keys`] returns them, and returns how many
/// peers now use the post-quantum handshake v0.2 (`SPEC.md` §4.7.4).
pub fn apply_peer_pq_keys(endpoint: &mut Endpoint, keys: Vec<Option<PqPublicKey>>) -> usize {
    let mut pq_peers = 0;
    for (idx, key) in keys.into_iter().enumerate() {
        if key.is_some() {
            endpoint.set_peer_pq_public_key(PeerId(idx), key);
            if endpoint.peer_is_post_quantum(PeerId(idx)) == Some(true) {
                pq_peers += 1;
            }
        }
    }
    pq_peers
}

/// The messages that move a tunnel in use to the network the computer is on
/// now: a new handshake at the server's UDP address, so that the server
/// learns the client's new address at once (`SPEC.md` §5). Nothing on HTTPS,
/// where the new connection does that, and nothing for an idle tunnel, which
/// shakes hands with its next packet.
pub fn handshake_after_move(
    endpoint: &mut Endpoint,
    peer: PeerId,
    now: Duration,
    unix_now: Tai64n,
) -> Vec<Action> {
    let Some(addr @ PeerAddr::Udp(_)) = endpoint.peer_addr(peer) else {
        return Vec::new();
    };
    let in_use = endpoint
        .handshake_status(now, peer)
        .is_some_and(|s| s.has_session || s.pending_attempts > 0);
    if !in_use {
        return Vec::new();
    }
    endpoint.start_handshake_via(now, unix_now, peer, addr, &mut OsRng)
}

/// The HTTPS transport peer of a client (`SPEC.md` §12.8).
struct HttpsPeer {
    peer: PeerId,
    mode: TransportMode,
    udp_endpoint: Option<SocketAddr>,
    settings: HttpsClientSettings,
}

impl HttpsPeer {
    /// Name and port of the server for the journal.
    fn server(&self) -> String {
        let (host, port) = (&self.settings.host, self.settings.port);
        match host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port).to_string(),
            Err(_) => format!("{host}:{port}"),
        }
    }
}

/// Everything the loop needs, built from a [`Config`] and its keys.
pub struct TunnelSetup {
    endpoint: Endpoint,
    routing: RoutingTable,
    allowed: Vec<Vec<IpNet>>,
    https: Option<HttpsPeer>,
    /// The peer whose state the events report: the server of a client.
    server: Option<PeerId>,
    server_addrs: Vec<IpAddr>,
    role: EndpointRole,
    mtu: u16,
    bind: SocketAddr,
    #[cfg(test)]
    bound_port: Option<tokio::sync::oneshot::Sender<u16>>,
    /// Time of the protocol timers.
    clock: TunnelClock,
}

impl TunnelSetup {
    /// Reads the key files the config names and builds the setup (`alpha up`).
    pub fn load(config: &Config) -> Result<Self, ClientError> {
        let local_static = read_private_key_file(&config.interface.private_key_file)?;
        let local_pq = config
            .interface
            .pq_private_key_file
            .as_deref()
            .map(read_pq_private_key_file)
            .transpose()?;
        let psks = config
            .peers
            .iter()
            .map(|p| p.psk_file.as_deref().map(read_psk_file).transpose())
            .collect::<Result<Vec<_>, KeyError>>()?;
        Self::from_config_with_pq(config, local_static, local_pq, psks)
    }

    /// Builds the setup from a checked config and keys that do not come
    /// from files (the Android profile): `psks[i]` belongs to `config.peers[i]`.
    ///
    /// Without an ML-KEM key of its own the setup cannot serve a peer with
    /// `pq_public_key` and fails; use [`Self::from_config_with_pq`] then.
    ///
    /// Resolves the HTTPS server name once, see [`https_client_settings`].
    pub fn from_config(
        config: &Config,
        local_static: StaticKeyPair,
        psks: Vec<Option<PresharedKey>>,
    ) -> Result<Self, ClientError> {
        Self::from_config_with_pq(config, local_static, None, psks)
    }

    /// [`Self::from_config`] with the local static ML-KEM-768 key, for the
    /// post-quantum handshake v0.2 with every peer that has `pq_public_key`
    /// (`SPEC.md` §4.7.4).
    pub fn from_config_with_pq(
        config: &Config,
        local_static: StaticKeyPair,
        local_pq: Option<PqStaticKeyPair>,
        psks: Vec<Option<PresharedKey>>,
    ) -> Result<Self, ClientError> {
        if psks.len() != config.peers.len() {
            return Err("one PSK slot per peer expected".into());
        }
        let pq_keys = peer_pq_public_keys(config)?;
        if local_pq.is_none() && pq_keys.iter().any(Option::is_some) {
            return Err("a peer has pq_public_key but no local ML-KEM key was given".into());
        }
        let role = if config.interface.listen_port.is_some() {
            EndpointRole::Responder
        } else {
            EndpointRole::Initiator
        };
        #[cfg(target_os = "linux")]
        let mtu = crate::udp_family::tunnel_mtu(config);
        #[cfg(not(target_os = "linux"))]
        let mtu = config.interface.effective_mtu();
        let mut peer_configs = Vec::with_capacity(config.peers.len());
        let mut allowed = Vec::with_capacity(config.peers.len());
        let mut server_addrs = Vec::new();
        let mut https = None;
        let mut server = None;
        for (idx, (peer, psk)) in config.peers.iter().zip(psks).enumerate() {
            let public_key = parse_public_key_b64(&peer.public_key)?;
            let mode = peer.effective_transport();
            if let Some(ep) = peer.endpoint {
                if mode != TransportMode::Https {
                    server_addrs.push(ep.ip());
                }
            }
            if let Some(settings) = https_client_settings(peer, &public_key)? {
                #[cfg(target_os = "linux")]
                let settings = HttpsClientSettings {
                    addrs: standalone_https_addresses(settings.addrs),
                    ..settings
                };
                server_addrs.extend(settings.addrs.iter().map(SocketAddr::ip));
                https = Some(HttpsPeer {
                    peer: PeerId(idx),
                    mode,
                    udp_endpoint: peer.endpoint,
                    settings,
                });
            }
            if role == EndpointRole::Initiator
                && server.is_none()
                && (peer.endpoint.is_some() || peer.https_endpoint.is_some())
            {
                server = Some(PeerId(idx));
            }
            allowed.push(peer.allowed_ips.clone());
            peer_configs.push(PeerConfig {
                public_key,
                psk,
                // SPEC §12.8: `https` never uses UDP; its address is set by
                // the supervisor once the HTTPS connection is up.
                endpoint: match mode {
                    TransportMode::Https => None,
                    TransportMode::Udp | TransportMode::Auto => peer.endpoint.map(PeerAddr::Udp),
                },
                keepalive_secs: peer.keepalive,
            });
        }
        server_addrs.sort_unstable();
        server_addrs.dedup();

        let mut ep_cfg = EndpointConfig::new(role, local_static);
        ep_cfg.tun_mtu = mtu;
        ep_cfg.padding_mode = config.interface.effective_padding();
        ep_cfg.local_pq = local_pq;
        let mut endpoint = Endpoint::new(ep_cfg, peer_configs);
        let pq_peers = apply_peer_pq_keys(&mut endpoint, pq_keys);
        if pq_peers > 0 {
            info!(peers = pq_peers, "post-quantum handshake v0.2 enabled");
        }
        let bind = udp_bind_addr(config);
        Ok(Self {
            endpoint,
            routing: RoutingTable::new(allowed.clone()),
            allowed,
            https,
            server,
            server_addrs,
            role,
            mtu,
            bind,
            #[cfg(test)]
            bound_port: None,
            clock: TunnelClock::new(),
        })
    }

    /// Server addresses (UDP endpoints and resolved HTTPS addresses) that a
    /// full tunnel must route around the TUN.
    #[must_use]
    pub fn server_addrs(&self) -> &[IpAddr] {
        &self.server_addrs
    }

    /// The HTTPS server name if it had no address at the start
    /// ([`https_client_settings`]). The caller must look it up and route the
    /// answers around the tunnel; the HTTPS transport waits for them.
    pub fn late_https_addrs(&mut self) -> Option<LateAddrs> {
        self.https.as_mut()?.settings.wait_for_addrs()
    }

    /// `allowed_ips` of each peer, in config order: the routes of a client.
    #[must_use]
    pub fn allowed_ips(&self) -> &[Vec<IpNet>] {
        &self.allowed
    }

    /// Initiator (client) or responder (server).
    #[must_use]
    pub fn role(&self) -> EndpointRole {
        self.role
    }

    /// Writes down where the tunnel looks for the server.
    fn note_servers(&self, control: &Control) {
        let udp = match &self.https {
            Some(https) if https.mode == TransportMode::Https => None,
            Some(https) => https.udp_endpoint.map(PeerAddr::Udp),
            None => self.server.and_then(|id| self.endpoint.peer_addr(id)),
        };
        control.note(Event::Connecting {
            udp: udp.map(address),
            https: self.https.as_ref().map(HttpsPeer::server),
        });
        if let Some(https) = self.https.as_ref().filter(|h| h.settings.addrs.is_empty()) {
            control.note(Event::HttpsNoAddress {
                host: https.settings.host.clone(),
            });
        }
    }

    /// Tunnel MTU.
    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Local UDP address to bind (port 0 by default on a client).
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind
    }

    /// Replaces the local UDP address, for tests on loopback.
    #[must_use]
    pub fn with_bind_addr(mut self, bind: SocketAddr) -> Self {
        self.bind = bind;
        self
    }
}

/// Local address of the tunnel's UDP socket (`ROADMAP.md` T-23.8).
///
/// A server binds `[::]:listen_port`, a dual-stack socket that takes
/// clients over IPv4 and IPv6 ([`crate::udp_family`]). A client needs that
/// same socket if any of its UDP destinations uses IPv6, regardless of order.
/// The client uses an ephemeral port unless it sets `udp_source_port`.
#[must_use]
pub fn udp_bind_addr(config: &Config) -> SocketAddr {
    if let Some(port) = config.interface.listen_port {
        return SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    }
    let needs_v6 = config.peers.iter().any(|peer| {
        peer.effective_transport() != TransportMode::Https
            && matches!(peer.endpoint, Some(SocketAddr::V6(_)))
    });
    let ip = if needs_v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, config.interface.udp_source_port.unwrap_or(0))
}

/// Settings of the HTTPS transport client for `peer`, or `None` when the
/// peer is not reached over HTTPS (`transport = "udp"` or no
/// `https_endpoint`, `SPEC.md` §12.8). Resolves the server name once, see
/// [`resolve_https_endpoint`]. In `auto` mode with a UDP address a name
/// without an answer leaves `addrs` empty: the tunnel starts over UDP.
pub fn https_client_settings(
    peer: &PeerFileConfig,
    server_public: &[u8; 32],
) -> Result<Option<HttpsClientSettings>, ClientError> {
    let (Some(https), TransportMode::Https | TransportMode::Auto) =
        (&peer.https_endpoint, peer.effective_transport())
    else {
        return Ok(None);
    };
    let addrs = if peer.endpoint.is_some() && peer.effective_transport() == TransportMode::Auto {
        resolve_in_time(https, AUTO_RESOLVE_WAIT).unwrap_or_else(|err| {
            warn!(%err, "no address of the HTTPS server yet, starting over UDP");
            Vec::new()
        })
    } else {
        resolve_https_endpoint(https)?
    };
    Ok(Some(HttpsClientSettings {
        host: https.host.clone(),
        port: https.port,
        addrs,
        late_addrs: None,
        ws_path: peer
            .https_path
            .clone()
            .unwrap_or_else(|| ws_path(server_public)),
        tls: peer.tls_config()?,
        // SPEC §12.8: the client offers ALPN by this setting.
        framing: peer.effective_https_framing(),
        tcp_bbr: peer.https_tcp_bbr.unwrap_or(false),
    }))
}

/// When at least one answer has an outside route, pin only those that can
/// be reached. Otherwise keep the list for the caller's normal error or
/// retry handling. An empty list would trigger a second DNS lookup.
#[cfg(target_os = "linux")]
pub fn select_https_addresses(
    answers: Vec<SocketAddr>,
    reachable: impl Fn(SocketAddr) -> bool,
) -> Vec<SocketAddr> {
    if answers.len() <= 1 {
        return answers;
    }
    let usable: Vec<_> = answers.iter().copied().filter(|a| reachable(*a)).collect();
    if usable.is_empty() {
        answers
    } else {
        usable
    }
}

/// Ask Linux for a source address before installing the tunnel routes.
/// Connecting a UDP socket performs the route lookup without sending a packet.
/// netifd has its own lookup that also knows about the configured uplink.
#[cfg(target_os = "linux")]
pub fn standalone_https_addresses(answers: Vec<SocketAddr>) -> Vec<SocketAddr> {
    select_https_addresses(answers, |addr| {
        let bind = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        std::net::UdpSocket::bind(bind)
            .and_then(|socket| socket.connect(addr))
            .is_ok()
    })
}

/// Resolves the HTTPS server name once, before the tunnel routes exist.
///
/// The client then connects only to these addresses, and each of them gets
/// a bypass route around a full tunnel; a later DNS answer could point into
/// the tunnel, which is down exactly when the fallback is needed.
pub fn resolve_https_endpoint(https: &HttpsEndpoint) -> Result<Vec<SocketAddr>, ClientError> {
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

/// [`resolve_https_endpoint`] on a thread of its own, given up after `wait`:
/// without an answer from the DNS servers the system's lookup takes long.
fn resolve_in_time(https: &HttpsEndpoint, wait: Duration) -> Result<Vec<SocketAddr>, ClientError> {
    let (tx, answer) = std::sync::mpsc::channel();
    let https = https.clone();
    std::thread::Builder::new()
        .name("alpha-dns".into())
        .spawn(move || {
            // Nobody listens any more after `wait`.
            let _ = tx.send(resolve_https_endpoint(&https));
        })?;
    match answer.recv_timeout(wait) {
        Ok(result) => result,
        Err(_) => Err("no answer to the lookup of the https_endpoint host".into()),
    }
}

/// Runs the tunnel until [`Control::stop`] or a fatal error, on the current
/// tokio runtime. Binds the UDP socket itself; the HTTPS client, if any,
/// runs on the same runtime. Ends with a [`TunnelEvent::Stopped`].
pub async fn run<T: TunIo>(
    setup: TunnelSetup,
    tun: &T,
    control: &Arc<Control>,
) -> Result<(), ClientError> {
    let result = run_inner(setup, tun, control).await;
    control.emit(TunnelEvent::Stopped {
        error: result.as_ref().err().map(ToString::to_string),
    });
    result
}

/// A TUN read may be cancelled while another select branch wins. Until
/// the device returns a valid length, any part of its buffer may be dirty.
struct TunRead<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> TunRead<'a> {
    async fn recv(tun: &impl TunIo, buf: &'a mut [u8]) -> io::Result<Self> {
        let mut packet = Self {
            len: buf.len(),
            buf,
        };
        let len = tun.recv(packet.buf).await?;
        if len > packet.len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        packet.len = len;
        Ok(packet)
    }
}

impl Drop for TunRead<'_> {
    fn drop(&mut self) {
        self.buf[..self.len].zeroize();
    }
}

async fn run_inner<T: TunIo>(
    setup: TunnelSetup,
    tun: &T,
    control: &Arc<Control>,
) -> Result<(), ClientError> {
    if setup.server.is_some() {
        setup.note_servers(control);
    }
    let TunnelSetup {
        mut endpoint,
        routing,
        https,
        server,
        mtu,
        bind,
        role,
        clock,
        ..
    } = setup;
    let udp = udp_family::bind_tunnel_udp(bind, role)?;
    #[cfg(test)]
    if let Some(bound) = setup.bound_port {
        let _ = bound.send(udp.local_addr()?.port());
    }
    let udp_v6 = udp_family::is_ipv6_socket(&udp);
    udp.set_nonblocking(true)?;
    let udp = UdpSocket::from_std(udp)?;
    info!(bind = %udp.local_addr()?, "UDP socket bound");
    let mut https = match https {
        Some(peer) => {
            let mode = peer.mode;
            let https = ClientHttps::start(peer, control)?;
            info!(?mode, "HTTPS transport client ready");
            Some(https)
        }
        None => None,
    };
    let client = https.as_ref().map(|h| Arc::clone(&h.client));
    let out = Outputs {
        udp: &udp,
        udp_v6,
        https: client.as_deref(),
        tun,
        routing: &routing,
        control,
    };

    let mut next_tick_at = Instant::now() + Duration::from_secs(1);
    let mut udp_buf = vec![0u8; MAX_UDP_BUF];
    let mut tun_buf = vec![0u8; usize::from(mtu) + TUN_BUF_SLACK];
    let mut second = interval(SUPERVISOR_PERIOD);
    second.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ready = https.as_ref().and_then(ClientHttps::explicit_client);
    let mut tracker = StatusTracker::new(server);
    if server.is_some() {
        control.emit(TunnelEvent::Connecting);
    }

    loop {
        let actions = tokio::select! {
            () = control.stopped() => {
                info!("stopping the tunnel");
                return Ok(());
            }
            res = udp.recv_from(&mut udp_buf) => {
                let (len, src) = match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "UDP receive error");
                        continue;
                    }
                };
                let Some(unix_now) = current_tai64n() else { continue };
                let src = udp_family::canonical(src);
                endpoint.handle_datagram_with_tx(clock.now(), unix_now, PeerAddr::Udp(src), &udp_buf[..len], &mut OsRng)
            }
            res = TunRead::recv(tun, &mut tun_buf) => {
                let packet = match res {
                    Ok(packet) => packet,
                    Err(err) if matches!(err.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => continue,
                    // A device that failed once (closed fd, revoked VPN,
                    // removed adapter) keeps failing: end the loop instead of
                    // spinning on it.
                    Err(err) => return Err(format!("TUN device failed: {err}").into()),
                };
                let pkt = &packet.buf[..packet.len];
                let Some(peer_id) = routing.lookup_destination(pkt) else { continue };
                let Some(unix_now) = current_tai64n() else { continue };
                endpoint.send_ip_packet_with_tx(clock.now(), unix_now, peer_id, pkt, &mut OsRng)
            }
            Some((src, bytes)) = recv_https(&mut https) => {
                let Some(unix_now) = current_tai64n() else { continue };
                // SPEC §12.4: each message is parsed like a UDP datagram.
                endpoint.handle_datagram_with_tx(clock.now(), unix_now, PeerAddr::Https(src), &bytes, &mut OsRng)
            }
            () = control.network.notified() => {
                if let Some(https) = https.as_mut() {
                    https.sup.network_changed();
                    second.reset_immediately();
                }
                tracker.network_changed(control);
                let (Some(peer), Some(unix_now)) = (server, current_tai64n()) else { continue };
                control_actions(handshake_after_move(&mut endpoint, peer, clock.now(), unix_now))
            }
            () = supervisor_tick(&mut second, ready.as_deref()) => {
                let now = clock.now();
                let mut actions = Vec::new();
                if let Some(https) = https.as_mut() {
                    if let Some(unix_now) = current_tai64n() {
                        actions = https.step(&mut endpoint, now, unix_now);
                    }
                    tracker.https = https.link;
                    tracker.falls_back = https.toggles.contains(&true);
                }
                if let Some(peer) = server {
                    let status = endpoint.handshake_status(now, peer);
                    tracker.observe(status, endpoint.peer_addr(peer), now, SystemTime::now(), control);
                }
                if let Some(https) = https.as_mut() {
                    https.switch(control);
                }
                control_actions(actions)
            }
            () = sleep_until(next_tick_at) => {
                next_tick_at = Instant::now() + Duration::from_secs(1);
                let Some(unix_now) = current_tai64n() else { continue };
                control_actions(endpoint.tick(clock.now(), unix_now, &mut OsRng))
            }
        };
        out.dispatch(actions, &clock, &mut next_tick_at).await;
    }
}

// Timer and transport changes emit only control messages (§5, §12.8).
fn control_actions(actions: Vec<Action>) -> Vec<(Action, usize)> {
    actions.into_iter().map(|action| (action, 0)).collect()
}

/// Where the actions of the endpoint go.
struct Outputs<'a, T> {
    udp: &'a UdpSocket,
    /// The socket is IPv6: IPv4 destinations go in mapped form
    /// ([`udp_family::for_socket`]).
    udp_v6: bool,
    https: Option<&'a HttpsClient>,
    tun: &'a T,
    routing: &'a RoutingTable,
    control: &'a Control,
}

impl<T: TunIo> Outputs<'_, T> {
    async fn dispatch(
        &self,
        actions: Vec<(Action, usize)>,
        clock: &TunnelClock,
        next_tick_at: &mut Instant,
    ) {
        for (action, ip_bytes) in actions {
            match action {
                Action::SendDatagram {
                    addr: PeerAddr::Udp(dst),
                    bytes,
                } => {
                    let to = udp_family::for_socket(dst, self.udp_v6);
                    match self.udp.send_to(&bytes, to).await {
                        Ok(n) if n == bytes.len() => self.control.sent_ip(ip_bytes),
                        Ok(_) => {}
                        Err(err) => {
                            warn!(addr = %dst, %err, "failed to send UDP datagram");
                            self.control.send_failed(&err);
                        }
                    }
                }
                Action::SendDatagram {
                    addr: PeerAddr::Https(dst),
                    bytes,
                } => {
                    // One connection: `dst` is its server address, which the
                    // supervisor keeps the peer on (`SPEC.md` §12.5). A
                    // message that cannot be queued is dropped like a lost
                    // datagram.
                    let sent = self
                        .https
                        .is_some_and(|c| c.remote_addr() == Some(dst) && c.send(&bytes));
                    if sent {
                        self.control.sent_ip(ip_bytes);
                    } else {
                        debug!(addr = %dst, "HTTPS connection gone or queue full, dropping message");
                    }
                }
                Action::DeliverIpPacket { peer_id, bytes } => {
                    // Wipe rejected packets too, including on cancellation during send.
                    let bytes = Zeroizing::new(bytes);
                    // Cryptokey routing: a peer may only send from its own
                    // allowed_ips.
                    if self.routing.is_allowed_source(peer_id, &bytes) {
                        match self.tun.send(&bytes).await {
                            Ok(_) => {
                                self.control
                                    .rx_bytes
                                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            }
                            Err(err) => warn!(?peer_id, %err, "failed to write IP packet to TUN"),
                        }
                    }
                }
                Action::ScheduleTick { at } => {
                    let candidate = Instant::now() + at.saturating_sub(clock.now());
                    if candidate < *next_tick_at {
                        *next_tick_at = candidate;
                    }
                }
            }
        }
    }
}

/// The HTTPS transport client of a tunnel (`SPEC.md` §12): the connection,
/// the messages it received and the transport supervisor.
struct ClientHttps {
    client: Arc<HttpsClient>,
    /// Received messages for the async loop; `None` when the packet threads
    /// of [`run_threaded`] read them themselves.
    inbound: Option<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    peer: PeerId,
    sup: Supervisor,
    was_on_https: Option<bool>,
    /// Server address of the connection that was up in the last step.
    link: Option<SocketAddr>,
    /// What [`Self::switch`] does after the last step: turn the client on
    /// or off, in this order, and then replace the connection.
    toggles: Vec<bool>,
    reconnect: bool,
}

impl ClientHttps {
    /// Keep `auto` on its original UDP-first schedule (§12.8).
    fn explicit_client(&self) -> Option<Arc<HttpsClient>> {
        (self.sup.mode() == TransportMode::Https).then(|| Arc::clone(&self.client))
    }

    /// Starts the client on the current tokio runtime, initially disabled;
    /// the supervisor turns it on.
    fn start(peer: HttpsPeer, control: &Arc<Control>) -> io::Result<Self> {
        let (mut https, rx) = Self::start_blocking(peer, control);
        // The client hands messages to a std channel so that packet
        // threads can block on it; this thread moves them into the tokio
        // loop. It ends when the client or the loop goes away.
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
        https.inbound = Some(inbound);
        Ok(https)
    }

    /// Like [`Self::start`], but returns the received messages on a std
    /// channel for a packet thread to block on.
    fn start_blocking(peer: HttpsPeer, control: &Arc<Control>) -> (Self, HttpsInbound) {
        let (tx, rx) = std::sync::mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
        let client = start_client_with_journal(peer.settings, tx, control.journal.clone());
        let https = Self {
            client,
            inbound: None,
            peer: peer.peer,
            sup: Supervisor::new(peer.mode, peer.udp_endpoint),
            was_on_https: None,
            link: None,
            toggles: Vec::new(),
            reconnect: false,
        };
        (https, rx)
    }

    /// One supervisor step (`SPEC.md` §12.8): returns the messages to send,
    /// to be sent after [`Self::switch`].
    fn step(&mut self, endpoint: &mut Endpoint, now: Duration, unix_now: Tai64n) -> Vec<Action> {
        let https_remote = self.client.remote_addr();
        let Some(driven) =
            self.sup
                .drive(endpoint, self.peer, now, unix_now, https_remote, &mut OsRng)
        else {
            return Vec::new();
        };
        self.link = https_remote.filter(|_| !driven.reconnect_https);
        self.toggles.extend(driven.https_toggles);
        self.reconnect |= driven.reconnect_https;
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

    /// Turns the HTTPS client on or off as the last [`Self::step`] decided.
    /// Called after [`StatusTracker::observe`] wrote down why: the client
    /// has news of its own for the journal as soon as it is on.
    fn switch(&mut self, control: &Control) {
        for on in self.toggles.drain(..) {
            // In `https` mode it is on from the start: nothing to tell.
            if on && self.sup.mode() == TransportMode::Auto {
                control.note(Event::HttpsOn);
            }
            self.client.set_enabled(on);
        }
        if std::mem::take(&mut self.reconnect) {
            self.client.reconnect();
        }
    }
}

/// A connection may open before the next tick. Keep the periodic check
/// independent of the notification so it still covers missed events.
async fn supervisor_tick(second: &mut tokio::time::Interval, ready: Option<&HttpsClient>) {
    if let Some(client) = ready {
        tokio::select! {
            _ = second.tick() => {}
            () = client.ready() => {}
        }
    } else {
        second.tick().await;
    }
}

impl Drop for ClientHttps {
    fn drop(&mut self) {
        // Close the connection with the loop; the client task ends with it.
        self.client.set_enabled(false);
    }
}

/// Next message received over HTTPS; never resolves without a client.
async fn recv_https(https: &mut Option<ClientHttps>) -> Option<(SocketAddr, Vec<u8>)> {
    match https {
        Some(ClientHttps {
            inbound: Some(inbound),
            ..
        }) => inbound.recv().await,
        _ => std::future::pending().await,
    }
}

/// Turns the once-a-second handshake state of the server into events, the
/// status in [`Control`] and entries of the journal.
#[derive(Debug)]
struct StatusTracker {
    server: Option<PeerId>,
    session_started_at: Option<Duration>,
    attempts: u32,
    reported: Option<Transport>,
    /// The connection the journal says is up.
    noted: Option<PeerAddr>,
    /// The journal is to say when the server answers again, even if nothing
    /// else changed.
    trouble: bool,
    /// Server address of the live HTTPS connection, set before
    /// [`Self::observe`], and the one of the step before.
    https: Option<SocketAddr>,
    https_before: Option<SocketAddr>,
    /// The supervisor gives up on UDP in this step and turns HTTPS on, set
    /// before [`Self::observe`].
    falls_back: bool,
    /// The HTTPS connection in `noted` was cut since.
    cut: bool,
    /// Inits of the pending handshake that may have had no network or no
    /// HTTPS connection to go out on.
    unsent: u32,
    /// The journal says that the pending handshake has no answer.
    told: bool,
    /// The server left a handshake unanswered since the session started:
    /// the session is no sign that it still knows this client.
    unanswered: bool,
}

impl StatusTracker {
    fn new(server: Option<PeerId>) -> Self {
        Self {
            server,
            session_started_at: None,
            attempts: 0,
            reported: None,
            noted: None,
            trouble: false,
            https: None,
            https_before: None,
            falls_back: false,
            cut: false,
            unsent: 0,
            told: false,
            unanswered: false,
        }
    }

    /// The computer moved to another network.
    fn network_changed(&mut self, control: &Control) {
        control.note(Event::NetworkChanged);
        self.trouble = true;
    }

    /// Writes down what changed since the last call. An idle tunnel lets
    /// its session end and makes a new one with the next packet: that is no
    /// event.
    fn note(&mut self, status: &HandshakeStatus, addr: Option<PeerAddr>, control: &Control) {
        let https_before = std::mem::replace(&mut self.https_before, self.https);
        let Some(addr) = addr else { return };
        let transport = Transport::of(addr);
        if matches!(self.noted, Some(PeerAddr::Https(remote)) if self.https != Some(remote)) {
            self.cut = true;
        }
        // A probe of UDP beside a working HTTPS connection may fail.
        let probe = status.pending_via.is_some_and(|via| via != addr);
        self.note_no_answer(status, addr, probe, https_before, control);

        let started = status.session_started_at;
        // HTTPS may have reported a cut since this handshake completed.
        // Do not follow the cut with a stale "connected" or "moved".
        let new_session =
            started.is_some() && started != self.session_started_at && is_up(addr, self.https);
        if new_session {
            self.unanswered = false;
        }
        // A session goes on over a new connection of the same transport
        // without a new handshake. After a short cut that is no news: the
        // HTTPS client told of it, and the server may have started anew.
        let goes_on = started.is_some()
            && !self.unanswered
            && (status.pending_attempts == 0 || probe)
            && is_up(addr, self.https)
            && self.noted.is_some_and(|before| {
                Transport::of(before) == transport && (before != addr || (self.trouble && self.cut))
            });
        if new_session || goes_on {
            let before = self.noted.replace(addr);
            // The tunnel had no session for a while, after a sleep say.
            let back = self.cut && self.session_started_at.is_none();
            match before.map(Transport::of) {
                Some(from) if from != transport => control.note(Event::Moved {
                    from,
                    to: transport,
                    server: address(addr),
                }),
                _ if self.trouble || back || before != Some(addr) => {
                    control.note(Event::Connected {
                        transport,
                        server: address(addr),
                    });
                }
                _ => {}
            }
            self.trouble = false;
            self.cut = false;
        } else if started.is_none() && self.session_started_at.is_some() && self.trouble {
            let lost = self.noted.take().unwrap_or(addr);
            control.note(Event::Lost {
                transport: Transport::of(lost),
            });
        }
    }

    /// Tells once per handshake that the server does not answer it. An Init
    /// without a network or an HTTPS connection to go out on does not count:
    /// the journal has the reason from others then.
    fn note_no_answer(
        &mut self,
        status: &HandshakeStatus,
        addr: PeerAddr,
        probe: bool,
        https_before: Option<SocketAddr>,
        control: &Control,
    ) {
        let attempts = status.pending_attempts;
        if attempts < self.attempts {
            self.unsent = 0;
            self.told = false;
        }
        // The connection may have come up after the last Init: it has to be
        // there for two steps.
        if control.offline.load(Ordering::Relaxed)
            || !(is_up(addr, self.https) && is_up(addr, https_before))
        {
            self.unsent = attempts;
        }
        if probe {
            return;
        }
        // The answer to the last Init may be on its way: wait for the next
        // step, unless this one already draws the conclusion.
        let ended = status.session_started_at.is_none() && self.session_started_at.is_some();
        let decided = self.falls_back || ended;
        let stalled = |now: u32, before: u32| {
            now >= STALLED_ATTEMPTS && (before >= STALLED_ATTEMPTS || decided)
        };
        if stalled(attempts, self.attempts) {
            self.trouble = true;
            self.unanswered = true;
        }
        let sent = |attempts: u32| attempts.saturating_sub(self.unsent);
        if stalled(sent(attempts), sent(self.attempts)) && !self.told {
            self.told = true;
            control.note(Event::NoAnswer {
                transport: Transport::of(addr),
                server: address(addr),
            });
        }
    }

    fn observe(
        &mut self,
        status: Option<HandshakeStatus>,
        addr: Option<PeerAddr>,
        now: Duration,
        wall: SystemTime,
        control: &Control,
    ) {
        if self.server.is_none() {
            return;
        }
        control.note_send_error();
        let Some(status) = status else { return };
        self.note(&status, addr, control);
        let transport = addr.map(Transport::of);
        let mut st = control.lock_status();
        st.endpoint = addr.map(|a| a.to_string());
        st.pending_attempts = status.pending_attempts;

        // Attempts may disappear on timeout, and a rekey can finish between polls.
        if let Some(started) = status.session_started_at {
            if self.session_started_at != Some(started) {
                st.last_handshake = wall.checked_sub(now.saturating_sub(started));
            }
        }
        st.transport = if status.has_session { transport } else { None };
        drop(st);

        if status.pending_attempts > self.attempts && status.pending_attempts >= 2 {
            control.emit(TunnelEvent::HandshakeRetry {
                attempt: status.pending_attempts,
            });
        }
        match (self.session_started_at.is_some(), status.has_session) {
            (false, true) => {
                if let Some(t) = transport {
                    control.emit(TunnelEvent::Up { transport: t });
                }
                self.reported = transport;
            }
            (true, false) => {
                control.emit(TunnelEvent::Connecting);
                self.reported = None;
            }
            (true, true) => {
                if let (Some(from), Some(to)) = (self.reported, transport) {
                    if from != to {
                        control.emit(TunnelEvent::TransportChanged { from, to });
                    }
                }
                self.reported = transport.or(self.reported);
            }
            (false, false) => {}
        }
        self.session_started_at = status.session_started_at;
        self.attempts = status.pending_attempts;
    }
}

/// True if messages to `addr` go out while `https` is the server address of
/// the live HTTPS connection.
fn is_up(addr: PeerAddr, https: Option<SocketAddr>) -> bool {
    match addr {
        PeerAddr::Udp(_) => true,
        PeerAddr::Https(remote) => https == Some(remote),
    }
}

fn current_tai64n() -> Option<Tai64n> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let now = Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos()).ok();
    if now.is_none() {
        warn!("system clock unavailable");
    }
    now
}

mod threads;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use threads::InterruptibleTun;
// The Linux binary and portable clients must agree on UDP offload limits
// and fallbacks. Only expose this implementation detail to the Linux build.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use threads::batch as udp_batch;
pub use threads::{run_threaded, BlockingTun};

#[cfg(test)]
mod tests;
