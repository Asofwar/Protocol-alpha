use super::*;
use alpha_core::{PqStaticKeyPair, StaticKeyPair};
use rand_core::RngCore;
use zeroize::Zeroizing;

const CLIENT: &str = "192.0.2.2:51822";
const FIRST: &str = "192.0.2.1:51820";
const SECOND: &str = "192.0.2.1:51821";

fn udp(value: &str) -> PeerAddr {
    PeerAddr::Udp(value.parse().unwrap())
}

fn wall(second: u64) -> Tai64n {
    Tai64n::from_unix(1_730_000_000 + second, 0).unwrap()
}

struct Fixture {
    first: EndpointConfig,
    second: EndpointConfig,
    peers: Vec<PeerConfig>,
    pq: Vec<Option<PqPublicKey>>,
    servers: [Endpoint; 2],
}

fn config() -> Fixture {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    let (local_pq, pq_seed) = PqStaticKeyPair::generate(&mut OsRng);
    let client = StaticKeyPair::from_secret_bytes(*seed);
    let mut pq = Vec::new();
    let mut peers = Vec::new();
    let servers = [(FIRST, 25), (SECOND, 5)].map(|(src, keepalive)| {
        let key = StaticKeyPair::generate(&mut OsRng);
        let (server_pq, _) = PqStaticKeyPair::generate(&mut OsRng);
        pq.push(Some(server_pq.public_key().clone()));
        peers.push(PeerConfig {
            public_key: key.public_bytes(),
            endpoint: Some(udp(src)),
            keepalive_secs: Some(keepalive),
            psk: None,
        });
        let mut cfg = EndpointConfig::new(EndpointRole::Responder, key);
        cfg.local_pq = Some(server_pq);
        let mut server = Endpoint::new(
            cfg,
            vec![PeerConfig {
                public_key: client.public_bytes(),
                endpoint: None,
                keepalive_secs: Some(keepalive),
                psk: None,
            }],
        );
        server.set_peer_pq_public_key(PeerId(0), Some(local_pq.public_key().clone()));
        server
    });
    let mut first = EndpointConfig::new(EndpointRole::Initiator, client);
    first.local_pq = Some(local_pq);
    let mut second = EndpointConfig::new(
        EndpointRole::Initiator,
        StaticKeyPair::from_secret_bytes(*seed),
    );
    second.local_pq = Some(PqStaticKeyPair::from_seed(&pq_seed));
    Fixture {
        first,
        second,
        peers,
        pq,
        servers,
    }
}

impl Fixture {
    fn split(mut self) -> Result<(Endpoint, Transit, [Endpoint; 2]), &'static str> {
        let transit = Transit::split(&self.first, self.second, &mut self.peers, &mut self.pq)?;
        let mut primary = Endpoint::new(self.first, self.peers);
        assert_eq!(
            alpha_cli::client::apply_peer_pq_keys(&mut primary, self.pq),
            1
        );
        Ok((primary, transit, self.servers))
    }
}

#[test]
fn reject_changed_local_identities_and_wrong_peer_slots_before_starting() {
    let mut cfg = config();
    cfg.second.local_static = StaticKeyPair::generate(&mut OsRng);
    assert!(cfg.split().is_err());
    let mut cfg = config();
    cfg.second.local_pq = Some(PqStaticKeyPair::generate(&mut OsRng).0);
    assert!(cfg.split().is_err());
    let mut cfg = config();
    cfg.peers[1].endpoint = Some(udp(FIRST));
    assert!(cfg.split().is_err());
    let mut cfg = config();
    cfg.peers[1].keepalive_secs = Some(25);
    assert!(cfg.split().is_err());
    let mut cfg = config();
    cfg.pq[1] = None;
    assert!(cfg.split().is_err());
    let mut cfg = config();
    cfg.pq[1] = cfg.pq[0].clone();
    assert!(cfg.split().is_err());
}

fn datagrams(actions: Vec<Action>) -> Vec<(PeerAddr, Vec<u8>)> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::SendDatagram { addr, bytes } => Some((addr, bytes)),
            Action::ScheduleTick { .. } => None,
            Action::DeliverIpPacket { .. } => panic!("idle handshake delivered an IP packet"),
        })
        .collect()
}

fn connected() -> (Endpoint, Transit, [Endpoint; 2]) {
    let (mut first, mut second, mut servers) = config().split().unwrap();
    let now = Duration::ZERO;
    let mut actions = first.tick(now, wall(0), &mut OsRng);
    second.tick(&mut first, now, wall(0), &mut actions);
    // Two independent v0.2 handshakes, two Init2 parts each.
    assert_eq!(datagram_count(&actions), 4);
    for _ in 0..2 {
        let mut batch = RxBatch::default();
        for (addr, packet) in datagrams(std::mem::take(&mut actions)) {
            let id = usize::from(addr == udp(SECOND));
            for (dst, bytes) in datagrams(servers[id].handle_datagram(
                now,
                wall(0),
                udp(CLIENT),
                &packet,
                &mut OsRng,
            )) {
                assert_eq!(dst, udp(CLIENT));
                batch.push_owned(addr, bytes);
            }
        }
        for item in &batch.items {
            let RxOutcome::Slow(out) = second.commit(&mut first, now, wall(0), &batch, item) else {
                panic!("handshake must go through the control path");
            };
            actions.extend(out);
        }
    }
    for endpoint in [&first, &second.endpoint, &servers[0], &servers[1]] {
        assert_eq!(endpoint.peer_count(), 1);
        assert_eq!(endpoint.peer_is_post_quantum(LOCAL), Some(true));
        assert!(endpoint.handshake_status(now, LOCAL).unwrap().has_session);
    }
    (first, second, servers)
}

fn datagram_count(actions: &[Action]) -> usize {
    actions
        .iter()
        .filter(|a| matches!(a, Action::SendDatagram { .. }))
        .count()
}

fn receive(
    first: &mut Endpoint,
    second: &mut Transit,
    at: u64,
    mut batch: RxBatch,
) -> Vec<RxOutcome> {
    let now = Duration::from_secs(at);
    super::super::find_selected_targets(now, &mut batch, |src| second.select(first, src));
    super::super::open_targets(&mut batch);
    batch
        .items
        .iter()
        .map(|item| second.commit(first, now, wall(at), &batch, item))
        .collect()
}

#[test]
fn status_includes_each_configured_peer_in_order() {
    let (first, second, _) = connected();
    let plain = sessions(&first, None, Duration::ZERO);
    let both = sessions(&first, Some(&second), Duration::ZERO);
    assert_eq!(plain.len(), 1);
    assert_eq!(both.len(), 2);
    assert_eq!(both[0], plain[0]);
    assert_eq!(both[0].1, Some(udp(FIRST)));
    assert_eq!(both[1].1, Some(udp(SECOND)));
    assert!(both.iter().all(|(s, _)| s.has_session));
}

#[test]
fn mixed_batch_maps_two_independent_sessions_and_rejects_other_sources() {
    let (mut first, mut second, mut servers) = connected();
    let mut batch = RxBatch::default();
    for (server, addr) in servers.iter_mut().zip([udp(FIRST), udp(SECOND)]) {
        let actions = server.send_ip_packet(
            Duration::from_secs(1),
            wall(1),
            LOCAL,
            &[0x45; 40],
            &mut OsRng,
        );
        let (_, bytes) = datagrams(actions).pop().unwrap();
        batch.push_owned(udp("192.0.2.1:51823"), bytes.clone());
        batch.push_owned(addr, bytes);
    }
    assert!(matches!(
        receive(&mut first, &mut second, 1, batch).as_slice(),
        [
            RxOutcome::Drop,
            RxOutcome::Deliver(PeerId(0)),
            RxOutcome::Drop,
            RxOutcome::Deliver(PeerId(1))
        ]
    ));
}

#[test]
fn packets_opened_on_the_control_path_still_need_a_matching_request() {
    use super::super::TunQueue;
    use crate::routing::RoutingTable;

    let (mut first, mut second, mut servers) = connected();
    let routing = RoutingTable::with_return_path("10.77.98.2".parse().unwrap());
    // 10.77.98.2:12345 -> 9.9.9.9:443, empty UDP payload.
    let request = [
        69, 0, 0, 28, 0, 0, 64, 0, 64, 17, 188, 112, 10, 77, 98, 2, 9, 9, 9, 9, 48, 57, 1, 187, 0,
        8, 0, 0,
    ];
    let mut reply = request;
    reply[12..20].rotate_left(4);
    reply[20..24].rotate_left(2);
    let mut queue = TunQueue::default();
    for allowed in [false, true] {
        if allowed {
            assert_eq!(routing.lookup_destination(&request), Some(PeerId(0)));
        }
        let now = Duration::from_secs(1);
        let actions = servers[1].send_ip_packet(now, wall(1), LOCAL, &reply, &mut OsRng);
        let (_, bytes) = datagrams(actions).pop().unwrap();
        let mut batch = RxBatch::default();
        // No preselected target: session confirmation and data can arrive in one batch.
        batch.push_owned(udp(SECOND), bytes);
        let RxOutcome::Slow(actions) =
            second.commit(&mut first, now, wall(1), &batch, &batch.items[0])
        else {
            panic!("missing control-path actions");
        };
        let mut delivered = false;
        for action in actions {
            if let Action::DeliverIpPacket { peer_id, bytes } = action {
                assert_eq!(peer_id, SECONDARY);
                delivered = queue.push(&routing, peer_id, &bytes);
            }
        }
        assert_eq!(delivered, allowed);
    }
    assert_eq!(routing.lookup_destination(&request), Some(SECONDARY));
}

#[test]
fn only_a_fresh_authentic_keepalive_delays_the_secondary_probe() {
    let (mut first, mut second, mut servers) = connected();
    let actions = servers[1].tick(Duration::from_secs(5), wall(5), &mut OsRng);
    let (_, bytes) = datagrams(actions).pop().unwrap();
    let packet = || {
        let mut batch = RxBatch::default();
        batch.push_owned(udp(SECOND), bytes.clone());
        batch
    };
    assert!(matches!(
        receive(&mut first, &mut second, 5, packet()).as_slice(),
        [RxOutcome::Deliver(SECONDARY)]
    ));
    assert!(matches!(
        receive(&mut first, &mut second, 14, packet()).as_slice(),
        [RxOutcome::Drop]
    ));
    for (at, expected) in [(19, 0), (20, 1), (21, 1)] {
        let now = Duration::from_secs(at);
        let mut actions = first.tick(now, wall(at), &mut OsRng);
        second.tick(&mut first, now, wall(at), &mut actions);
        assert_eq!(
            first.handshake_status(now, LOCAL).unwrap().pending_attempts,
            0
        );
        assert_eq!(
            second
                .endpoint
                .handshake_status(now, LOCAL)
                .unwrap()
                .pending_attempts,
            expected
        );
        if at == 21 {
            assert!(
                datagrams(actions).is_empty(),
                "must not replace a pending handshake"
            );
        }
    }
}
