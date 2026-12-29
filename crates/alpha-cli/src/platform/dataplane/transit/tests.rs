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
