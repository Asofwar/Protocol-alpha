//! One TUN reader chooses a channel only after the ordinary destination check.
//! Inbound checks still use each authenticated peer's own allowed IPs.

use super::{HttpsSide, Mode, PeerAddr, PeerId, Shared};
use alpha_cli::flow::FlowMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

// The standard reader is monomorphized with () and has no flow table,
// channel selection or extra flushes.
pub(super) trait Routes {
    fn begin(&mut self, _main: &Shared) {}

    fn select(&mut self, _packet: &[u8], peer: PeerId) -> Option<PeerId> {
        Some(peer)
    }

    fn channel<'a>(&'a self, main: &'a Shared, id: PeerId) -> Option<(&'a Shared, PeerId)> {
        Some((main, id))
    }

    fn flush_run(&self) -> bool {
        false
    }
}

impl Routes for () {}

pub(super) struct Distribution {
    flows: FlowMap,
    // On the server, all channels are peers of the same endpoint.
    clients: Vec<Arc<Shared>>,
    count: usize,
    now: Duration,
    refresh: Duration,
    ready: u8,
}

impl Distribution {
    pub(super) fn new(mode: Mode, clients: Vec<Arc<Shared>>) -> Self {
        Self {
            flows: FlowMap::new(mode == Mode::Adaptive),
            clients,
            count: mode.count(),
            now: Duration::ZERO,
            refresh: Duration::ZERO,
            ready: 0,
        }
    }

    fn refresh_with(&mut self, main: &Shared, online: impl Fn(&Shared, SocketAddr) -> bool) {
        self.now = main.now();
        if self.now < self.refresh {
            return;
        }
        // Keep locks out of the packet loop. Only a confirmed session and a
        // live connection to that address qualify (SPEC §§4.5, 12.5).
        self.refresh = self.now.saturating_add(Duration::from_millis(10));
        self.ready = 0;
        for i in 0..self.count {
            if let Some((lane, id)) = self.channel(main, PeerId(i)) {
                if available(lane, id, &online) {
                    self.ready |= 1 << i;
                }
            }
        }
        if self.ready == 0 && !self.clients.is_empty() {
            // At startup or during a complete outage only the primary client
            // handles pending traffic. No fan-out or fallback to UDP. A server
            // leaves the mask empty and drops traffic until a peer is ready.
            self.ready = 1;
        }
    }
}

impl Routes for Distribution {
    fn begin(&mut self, main: &Shared) {
        self.refresh_with(main, connected);
    }

    fn select(&mut self, packet: &[u8], _peer: PeerId) -> Option<PeerId> {
        self.flows.select(packet, self.ready, self.now).map(PeerId)
    }

    fn channel<'a>(&'a self, main: &'a Shared, id: PeerId) -> Option<(&'a Shared, PeerId)> {
        if self.clients.is_empty() || id.0 == 0 {
            Some((main, id))
        } else {
            Some((self.clients.get(id.0 - 1)?, PeerId(0)))
        }
    }

    fn flush_run(&self) -> bool {
        !self.clients.is_empty()
    }
}

fn available(
    lane: &Shared,
    peer: PeerId,
    online: impl FnOnce(&Shared, SocketAddr) -> bool,
) -> bool {
    let addr = {
        let ep = lane.endpoint();
        if !ep
            .handshake_status(lane.now(), peer)
            .is_some_and(|s| s.has_session)
        {
            return false;
        }
        ep.peer_addr(peer)
    };
    let Some(PeerAddr::Https(remote)) = addr else {
        return false;
    };
    online(lane, remote)
}

fn connected(lane: &Shared, remote: SocketAddr) -> bool {
    match &lane.https {
        Some(HttpsSide::Server(hub)) => hub.has_verified_connection(remote),
        Some(HttpsSide::Client(client)) => client.remote_addr() == Some(remote),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    // Real established sessions without I/O. Distribution never calls io().
    fn lane() -> Arc<Shared> {
        let (endpoint, _) = super::super::tests::established_pair(Duration::ZERO);
        let (stopped_tx, stopped_rx) = mpsc::channel();
        Arc::new(Shared {
            endpoint: Mutex::new(endpoint),
            #[cfg(feature = "openwrt")]
            transit: None,
            clock: TunnelClock::new(),
            queues: Arc::from([]),
            https: None,
            routing: RoutingTable::new(vec![]),
            mtu: 1380,
            udp_gso: AtomicBool::new(false),
            moved: AtomicBool::new(false),
            timer: Timer {
                deadline: Mutex::new(None),
                changed: Condvar::new(),
            },
            bufs: Arc::new(BufPool::new()),
            read_bufs: ReadBufs::new(),
            stopped_tx,
            stopped_rx: Mutex::new(Some(stopped_rx)),
        })
    }

    #[test]
    fn client_runs_use_the_sealing_endpoint_and_only_its_peer() {
        let main = lane();
        let clients = vec![lane(), lane(), lane()];
        let mut routes = Distribution::new(Mode::Performance, clients.clone());
        assert!(routes.flush_run());
        let mut server = Distribution::new(Mode::Balanced, vec![]);
        assert!(!server.flush_run());
        let (chosen, peer) = server.channel(&main, PeerId(1)).unwrap();
        assert!(std::ptr::eq(chosen, main.as_ref()));
        assert_eq!(peer, PeerId(1));
        server.begin(&main);
        assert_eq!(server.ready, 0);
        for (i, expected) in std::iter::once(&main).chain(&clients).enumerate() {
            let (chosen, id) = routes.channel(&main, PeerId(i)).unwrap();
            assert!(std::ptr::eq(chosen, expected.as_ref()));
            assert_eq!(id, PeerId(0));
            assert!(!available(chosen, id, |_, _| true)); // UDP session
            chosen
                .endpoint()
                .set_peer_addr(id, PeerAddr::Https("[::1]:8443".parse().unwrap()));
            assert!(!available(chosen, id, connected)); // no connection
            assert!(!available(chosen, PeerId(1), |_, _| true)); // no session
        }
        assert!(routes.channel(&main, PeerId(4)).is_none());
        routes.begin(&main);
        assert_eq!(routes.ready, 1);
    }

    #[test]
    fn closing_one_client_keeps_healthy_flows_pinned_after_reconnect() {
        let main = lane();
        let other = lane();
        let remote = "[::1]:8443".parse().unwrap();
        for client in [&main, &other] {
            client
                .endpoint()
                .set_peer_addr(PeerId(0), PeerAddr::Https(remote));
        }
        let mut routes = Distribution::new(Mode::Balanced, vec![other.clone()]);
        routes.refresh_with(&main, |_, addr| addr == remote);
        assert_eq!(routes.ready, 3);
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = 59;
        let healthy = packet;
        assert_eq!(routes.select(&healthy, PeerId(0)), Some(PeerId(0)));
        // Search for an independent bucket even on a randomized hash collision.
        assert!((1..=255).any(|i| {
            packet[39] = i;
            routes.select(&packet, PeerId(0)) == Some(PeerId(1))
        }));
        routes.refresh = Duration::ZERO;
        routes.refresh_with(&main, |lane, _| !std::ptr::eq(lane, other.as_ref()));
        assert_eq!(routes.ready, 1);
        assert_eq!(routes.select(&healthy, PeerId(0)), Some(PeerId(0)));
        assert_eq!(routes.select(&packet, PeerId(0)), Some(PeerId(0)));
        routes.refresh = Duration::ZERO;
        routes.refresh_with(&main, |_, _| true);
        assert_eq!(routes.ready, 3);
        assert_eq!(routes.select(&packet, PeerId(0)), Some(PeerId(0)));
        assert_eq!(routes.select(&healthy, PeerId(0)), Some(PeerId(0)));
    }

    #[tokio::test]
    async fn client_reassigns_a_flow_after_all_connections_go_down() {
        use alpha_cli::client::https_client_settings;
        use alpha_cli::config::PeerFileConfig;
        use alpha_cli::transport::https_client::start_client;
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let remote = "[::1]:8443".parse().unwrap();
        let peer = PeerId(0);
        let public = [7; 32];
        let config: PeerFileConfig = toml::from_str(&format!(
            r#"public_key = "{}"
allowed_ips = ["::/0"]
https_endpoint = "{remote}"
transport = "https"
https_framing = "h2""#,
            STANDARD.encode(public)
        ))
        .unwrap();
        let client = || {
            let mut lane = lane();
            lane.endpoint().set_peer_addr(peer, PeerAddr::Https(remote));
            let settings = https_client_settings(&config, &public).unwrap().unwrap();
            // Managers start disabled. No connection or TUN is needed.
            let https = start_client(settings, mpsc::sync_channel(1).0);
            Arc::get_mut(&mut lane).unwrap().https = Some(HttpsSide::Client(https));
            assert!(available(&lane, peer, |_, _| true));
            assert!(!available(&lane, peer, connected));
            lane
        };
        let main = client();
        let other = client();
        let mut routes = Distribution::new(Mode::Balanced, vec![other.clone()]);
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = 59;
        let secondary = |lane: &Shared, _: SocketAddr| std::ptr::eq(lane, other.as_ref());
        routes.refresh_with(&main, secondary);
        assert_eq!(routes.select(&packet, peer), Some(PeerId(1)));

        // Poll the actual disconnected managers with both sessions intact.
        routes.refresh = Duration::ZERO;
        routes.begin(&main);
        assert_eq!(routes.ready, 1);
        assert_eq!(routes.select(&packet, peer), Some(peer));

        // Only the secondary returns, then the primary. Keep the flow pinned.
        for ready in [2, 3] {
            routes.refresh = Duration::ZERO;
            routes.refresh_with(&main, |lane, addr| ready == 3 || secondary(lane, addr));
            assert_eq!(routes.ready, ready);
            assert_eq!(routes.select(&packet, peer), Some(PeerId(1)));
        }
    }

    #[test]
    fn server_only_uses_ready_members_and_keeps_the_replacement() {
        let mut routes = Distribution::new(Mode::Balanced, Vec::new());
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = 59; // IPv6, no next header.
        let matched = PeerId(0);
        assert_eq!(routes.select(&packet, matched), None);
        routes.ready = 2;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(1)));
        routes.ready = 3;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(1)));
        routes.ready = 1;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(0)));
        routes.ready = 3;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(0)));
        routes.ready = 0;
        assert_eq!(routes.select(&packet, matched), None);
    }
}
