//! In-memory network simulator tests for [`Endpoint`] (`ROADMAP.md` T-05).

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::{
    DEAD_PEER_SECS, HANDSHAKE_RATE_LIMIT_PER_IP, HTTPS_FALLBACK_INIT_ATTEMPTS,
    PASSIVE_KEEPALIVE_SECS, REJECT_AFTER_SECS, REKEY_AFTER_SECS, REKEY_TIMEOUT_SECS,
    X25519_KEY_LEN,
};
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::handshake::{StaticKeyPair, Tai64n};
use alpha_core::obfs::{derive_obfs_key, wrap_handshake, MIN_WRAPPED_INIT_LEN, MSG_TYPE_INIT};
use alpha_core::PresharedKey;
use rand_core::{CryptoRng, RngCore};

/// Deterministic test-only PRNG (SplitMix64). Never used in production.
struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

/// Parses a UDP peer address.
fn udp(addr: &str) -> PeerAddr {
    PeerAddr::Udp(addr.parse::<SocketAddr>().unwrap())
}

fn unix_at(now: Duration) -> Tai64n {
    Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).expect("valid ts")
}

fn make_pair(
    client_addr: PeerAddr,
    server_addr: PeerAddr,
    psk: Option<[u8; 32]>,
) -> (Endpoint, Endpoint, TestRng) {
    let mut rng = TestRng::new(0xDEAD_BEEF_CAFE_BABE);
    let client_static = StaticKeyPair::generate(&mut rng);
    let server_static = StaticKeyPair::generate(&mut rng);
    let client_pub = client_static.public_bytes();
    let server_pub = server_static.public_bytes();

    let client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, client_static),
        vec![PeerConfig {
            public_key: server_pub,
            psk: psk.map(PresharedKey::from_bytes),
            endpoint: Some(server_addr),
            keepalive_secs: None,
        }],
    );
    let server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: client_pub,
            psk: psk.map(PresharedKey::from_bytes),
            endpoint: None,
            keepalive_secs: None,
        }],
    );
    let _ = client_addr;
    (client, server, rng)
}

fn deliver_all(
    from_addr: PeerAddr,
    dst: &mut Endpoint,
    actions: Vec<Action>,
    now: Duration,
    rng: &mut TestRng,
) -> (Vec<Action>, Vec<(PeerId, Vec<u8>)>) {
    let mut outgoing = Vec::new();
    let mut delivered = Vec::new();
    for action in actions {
        match action {
            Action::SendDatagram { bytes, .. } => {
                let next = dst.handle_datagram(now, unix_at(now), from_addr, &bytes, rng);
                for a in next {
                    match a {
                        Action::DeliverIpPacket { peer_id, bytes } => {
                            delivered.push((peer_id, bytes));
                        }
                        other => outgoing.push(other),
                    }
                }
            }
            Action::DeliverIpPacket { peer_id, bytes } => delivered.push((peer_id, bytes)),
            Action::ScheduleTick { .. } => {}
        }
    }
    (outgoing, delivered)
}

#[test]
fn first_connection_and_bidirectional_data() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, Some([0x77; 32]));
    let now = Duration::from_secs(0);

    // Client sends IP packet -> triggers Init.
    let c_actions = client.send_ip_packet(now, unix_at(now), PeerId(0), b"hello-srv", &mut rng);
    let (s_actions, _) = deliver_all(c_addr, &mut server, c_actions, now, &mut rng);
    // Server sends Resp -> client installs session and flushes queued packet.
    let (c_actions, _) = deliver_all(s_addr, &mut client, s_actions, now, &mut rng);
    let (_, s_delivered) = deliver_all(c_addr, &mut server, c_actions, now, &mut rng);
    assert_eq!(s_delivered, vec![(PeerId(0), b"hello-srv".to_vec())]);

    // Server replies with IP packet -> delivered to client.
    let s_reply = server.send_ip_packet(now, unix_at(now), PeerId(0), b"hello-cli", &mut rng);
    let (_, c_delivered) = deliver_all(s_addr, &mut client, s_reply, now, &mut rng);
    assert_eq!(c_delivered, vec![(PeerId(0), b"hello-cli".to_vec())]);
}

#[test]
fn rekey_after_120s_without_packet_loss() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, None);

    // Establish initial session at t = 0.
    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"init", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    let (_, d) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    assert_eq!(d, vec![(PeerId(0), b"init".to_vec())]);

    // At t = REKEY_AFTER_SECS, send packet: data must still flow AND a new handshake starts.
    let t1 = Duration::from_secs(REKEY_AFTER_SECS);
    let c_out = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"during-rekey", &mut rng);
    let send_count = c_out
        .iter()
        .filter(|a| matches!(a, Action::SendDatagram { .. }))
        .count();
    assert_eq!(send_count, 2, "expected data packet + rekey Init");

    let (s_out, s_deliv) = deliver_all(c_addr, &mut server, c_out, t1, &mut rng);
    assert_eq!(s_deliv, vec![(PeerId(0), b"during-rekey".to_vec())]);
    let (c_confirm, _) = deliver_all(s_addr, &mut client, s_out, t1, &mut rng);
    deliver_all(c_addr, &mut server, c_confirm, t1, &mut rng);

    // Past REJECT_AFTER_SECS of the FIRST session, the new session keeps working seamlessly.
    let t2 = Duration::from_secs(REJECT_AFTER_SECS + 10);
    let post = client.send_ip_packet(t2, unix_at(t2), PeerId(0), b"after-rekey", &mut rng);
    let (_, d2) = deliver_all(c_addr, &mut server, post, t2, &mut rng);
    assert_eq!(d2, vec![(PeerId(0), b"after-rekey".to_vec())]);
}

#[test]
fn lost_resp_triggers_retry_and_recovers() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, None);

    let t0 = Duration::from_secs(0);
    let c_init = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"queued-msg", &mut rng);
    // Server receives Init, emits Resp, which is LOST on the network.
    let (s_resp_lost, _) = deliver_all(c_addr, &mut server, c_init, t0, &mut rng);
    assert!(s_resp_lost
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { .. })));

    // Advance past REKEY_TIMEOUT_SECS + max jitter (333 ms).
    let t1 = Duration::from_secs(REKEY_TIMEOUT_SECS + 1);
    let c_retry = client.tick(t1, unix_at(t1), &mut rng);
    let (s_resp, _) = deliver_all(c_addr, &mut server, c_retry, t1, &mut rng);
    let (c_flush, _) = deliver_all(s_addr, &mut client, s_resp, t1, &mut rng);
    let (_, s_deliv) = deliver_all(c_addr, &mut server, c_flush, t1, &mut rng);
    assert_eq!(s_deliv, vec![(PeerId(0), b"queued-msg".to_vec())]);
}

#[test]
fn client_roaming_updates_server_peer_address() {
    let c_addr1 = udp("192.0.2.10:40000");
    let c_addr2 = udp("198.51.100.77:51234");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr1, s_addr, None);

    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"wifi", &mut rng);
    let (a, _) = deliver_all(c_addr1, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_addr1, &mut server, a, t0, &mut rng);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_addr1));

    // Client roams to a new IP:port and sends a packet without re-handshaking.
    let t1 = Duration::from_secs(1);
    let roam = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"lte", &mut rng);
    let (_, s_deliv) = deliver_all(c_addr2, &mut server, roam, t1, &mut rng);
    assert_eq!(s_deliv, vec![(PeerId(0), b"lte".to_vec())]);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_addr2));
}

/// `SPEC.md` §12.5: the same IP:port on another transport is a different
/// address. A data packet arriving over HTTPS still finds its session by
/// roaming, and the peer address moves to the HTTPS address.
#[test]
fn transport_change_with_same_socket_addr_roams() {
    let c_udp = udp("192.0.2.10:40000");
    let c_https = PeerAddr::Https(c_udp.socket_addr());
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_udp, s_addr, None);

    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"udp", &mut rng);
    let (a, _) = deliver_all(c_udp, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_udp, &mut server, a, t0, &mut rng);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_udp));

    let t1 = Duration::from_secs(1);
    let moved = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"https", &mut rng);
    let (_, s_deliv) = deliver_all(c_https, &mut server, moved, t1, &mut rng);
    assert_eq!(s_deliv, vec![(PeerId(0), b"https".to_vec())]);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_https));

    // Replies now go to the HTTPS address, not the UDP one.
    let reply = server.send_ip_packet(t1, unix_at(t1), PeerId(0), b"back", &mut rng);
    let dests: Vec<PeerAddr> = reply
        .iter()
        .filter_map(|a| match a {
            Action::SendDatagram { addr, .. } => Some(*addr),
            _ => None,
        })
        .collect();
    assert_eq!(dests, vec![c_https]);
}

#[test]
fn garbage_and_probes_produce_zero_datagrams() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (_, mut server, mut rng) = make_pair(c_addr, s_addr, None);
    let now = Duration::from_secs(0);

    for len in [0usize, 1, 15, 29, 30, 128, 1186, 1187, 1339, 1400, 1450] {
        let mut garbage = vec![0u8; len];
        rng.fill_bytes(&mut garbage);
        let actions = server.handle_datagram(now, unix_at(now), c_addr, &garbage, &mut rng);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::SendDatagram { .. })),
            "probe of len {len} must not elicit a response"
        );
    }
}

#[test]
fn init_flood_rate_limited_per_ip() {
    let c_addr = udp("192.0.2.10:40000");
    let mut rng = TestRng::new(999);
    let client_static = StaticKeyPair::generate(&mut rng);
    let server_static = StaticKeyPair::generate(&mut rng);
    let server_pub = server_static.public_bytes();
    let client_pub = client_static.public_bytes();

    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: client_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );

    let obfs = derive_obfs_key(&server_pub);
    let mut responses = 0usize;
    for i in 0..(HANDSHAKE_RATE_LIMIT_PER_IP * 3) {
        let now = Duration::from_secs(0);
        let ts = Tai64n::from_unix(1_700_000_000, i + 1).unwrap();
        let (_, init_msg) =
            alpha_core::Initiator::initiate(&client_static, server_pub, None, i + 1, ts, &mut rng)
                .unwrap();
        let wrapped = wrap_handshake(&obfs, MSG_TYPE_INIT, &init_msg, &mut rng).unwrap();
        let actions = server.handle_datagram(now, ts, c_addr, &wrapped, &mut rng);
        if actions
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { .. }))
        {
            responses += 1;
        }
    }
    assert_eq!(responses, HANDSHAKE_RATE_LIMIT_PER_IP as usize);
}

#[test]
fn server_with_1000_clients_connects_and_routes() {
    let s_addr = udp("203.0.113.1:51820");
    let mut rng = TestRng::new(0x1234_5678);
    let server_static = StaticKeyPair::generate(&mut rng);
    let server_pub = server_static.public_bytes();

    let mut peer_configs = Vec::with_capacity(1000);
    let mut client_statics = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let sk = StaticKeyPair::generate(&mut rng);
        peer_configs.push(PeerConfig {
            public_key: sk.public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        });
        client_statics.push(sk);
    }

    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        peer_configs,
    );
    assert_eq!(server.peer_count(), 1000);

    // Connect client #999 (worst-case linear scan index on roaming).
    let last_sk = client_statics.pop().unwrap();
    let mut client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, last_sk),
        vec![PeerConfig {
            public_key: server_pub,
            psk: None,
            endpoint: Some(s_addr),
            keepalive_secs: None,
        }],
    );
    let c_addr = udp("192.0.2.250:45000");
    let now = Duration::from_secs(0);
    let a = client.send_ip_packet(now, unix_at(now), PeerId(0), b"client-999", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, now, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, now, &mut rng);
    let (_, d) = deliver_all(c_addr, &mut server, a, now, &mut rng);
    assert_eq!(d, vec![(PeerId(999), b"client-999".to_vec())]);
}

#[test]
fn server_restart_accepts_new_handshake_with_fresh_timestamp() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let mut rng = TestRng::new(777);
    let c_sk = StaticKeyPair::generate(&mut rng);
    let s_sk_bytes = [0x55u8; X25519_KEY_LEN];
    let s_sk1 = StaticKeyPair::from_secret_bytes(s_sk_bytes);
    let s_pub = s_sk1.public_bytes();
    let c_pub = c_sk.public_bytes();

    let mut client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, c_sk),
        vec![PeerConfig {
            public_key: s_pub,
            psk: None,
            endpoint: Some(s_addr),
            keepalive_secs: None,
        }],
    );
    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, s_sk1),
        vec![PeerConfig {
            public_key: c_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );

    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"before", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_addr, &mut server, a, t0, &mut rng);

    // Simulate server restart (all sessions and last_timestamp lost).
    let mut restarted = Endpoint::new(
        EndpointConfig::new(
            EndpointRole::Responder,
            StaticKeyPair::from_secret_bytes(s_sk_bytes),
        ),
        vec![PeerConfig {
            public_key: c_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );

    // Client triggers rekey at t = REKEY_AFTER_SECS; restarted server completes it.
    let t1 = Duration::from_secs(REKEY_AFTER_SECS);
    let out = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"after-restart", &mut rng);
    let (s_out, _) = deliver_all(c_addr, &mut restarted, out, t1, &mut rng);
    let (c_out, _) = deliver_all(s_addr, &mut client, s_out, t1, &mut rng);
    deliver_all(c_addr, &mut restarted, c_out, t1, &mut rng);

    let data = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"alive", &mut rng);
    let (_, d) = deliver_all(c_addr, &mut restarted, data, t1, &mut rng);
    assert_eq!(d, vec![(PeerId(0), b"alive".to_vec())]);
}

#[test]
fn idle_session_rekeys_via_tick_without_data() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, None);

    // Establish session at t = 0.
    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"start", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_addr, &mut server, a, t0, &mut rng);

    // Advance straight to REKEY_AFTER_SECS with NO outgoing data packets.
    let t1 = Duration::from_secs(REKEY_AFTER_SECS);
    let c_tick = client.tick(t1, unix_at(t1), &mut rng);
    let (s_out, _) = deliver_all(c_addr, &mut server, c_tick, t1, &mut rng);
    assert!(
        s_out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { .. })),
        "tick() must trigger Init rekey on idle initiator"
    );
    let (c_confirm, _) = deliver_all(s_addr, &mut client, s_out, t1, &mut rng);
    deliver_all(c_addr, &mut server, c_confirm, t1, &mut rng);

    // Session stays alive past REJECT_AFTER_SECS of the original session.
    let t2 = Duration::from_secs(REJECT_AFTER_SECS + 15);
    let data = client.send_ip_packet(t2, unix_at(t2), PeerId(0), b"still-alive", &mut rng);
    let (_, d) = deliver_all(c_addr, &mut server, data, t2, &mut rng);
    assert_eq!(d, vec![(PeerId(0), b"still-alive".to_vec())]);
}

#[test]
fn duplicate_reordered_and_lost_packets_handled_correctly() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, None);

    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"init", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_addr, &mut server, a, t0, &mut rng);

    let p0 = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"pkt-0", &mut rng);
    let p1 = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"pkt-1", &mut rng);
    let p2 = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"pkt-2", &mut rng);

    // Simulate: p1 is lost, p2 arrives before p0, and p2 is duplicated.
    let _ = p1;
    let (_, d_p2) = deliver_all(c_addr, &mut server, p2.clone(), t0, &mut rng);
    assert_eq!(d_p2, vec![(PeerId(0), b"pkt-2".to_vec())]);

    let (dup_out, d_dup) = deliver_all(c_addr, &mut server, p2, t0, &mut rng);
    assert!(d_dup.is_empty(), "duplicate packet must be dropped");
    assert!(
        !dup_out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { .. })),
        "duplicate packet must elicit no response"
    );

    let (_, d_p0) = deliver_all(c_addr, &mut server, p0, t0, &mut rng);
    assert_eq!(d_p0, vec![(PeerId(0), b"pkt-0".to_vec())]);
}

#[test]
fn forged_resp_does_not_destroy_pending_handshake() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let mut rng = TestRng::new(4242);
    let client_static = StaticKeyPair::generate(&mut rng);
    let server_static = StaticKeyPair::generate(&mut rng);
    let server_pub = server_static.public_bytes();
    let client_pub = client_static.public_bytes();

    let mut client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, client_static),
        vec![PeerConfig {
            public_key: server_pub,
            psk: None,
            endpoint: Some(s_addr),
            keepalive_secs: None,
        }],
    );
    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: client_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );

    let now = Duration::from_secs(0);
    let c_init = client.send_ip_packet(now, unix_at(now), PeerId(0), b"secret", &mut rng);

    // Server produces a genuine Resp.
    let (s_resp, _) = deliver_all(c_addr, &mut server, c_init, now, &mut rng);
    // Attacker sends a forged Resp wrapped with the same obfs_key (wrong auth tag inside).
    let obfs = derive_obfs_key(&server_pub);
    let forged_raw = [0xEEu8; alpha_core::constants::RESP_LEN];
    let forged_wrapped = wrap_handshake(
        &obfs,
        alpha_core::obfs::MSG_TYPE_RESP,
        &forged_raw,
        &mut rng,
    )
    .unwrap();
    let forged_actions =
        client.handle_datagram(now, unix_at(now), s_addr, &forged_wrapped, &mut rng);
    assert!(forged_actions.is_empty());

    // Genuine Resp arriving right after must still complete the pending handshake!
    let (c_flush, _) = deliver_all(s_addr, &mut client, s_resp, now, &mut rng);
    let (_, d) = deliver_all(c_addr, &mut server, c_flush, now, &mut rng);
    assert_eq!(d, vec![(PeerId(0), b"secret".to_vec())]);
}

#[test]
fn previous_session_expires_after_60s_grace_period() {
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, None);

    // Establish session #1 at t = 0.
    let t0 = Duration::from_secs(0);
    let a = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"s1-init", &mut rng);
    let (a, _) = deliver_all(c_addr, &mut server, a, t0, &mut rng);
    let (a, _) = deliver_all(s_addr, &mut client, a, t0, &mut rng);
    deliver_all(c_addr, &mut server, a, t0, &mut rng);

    // Capture two in-flight packets encrypted under session #1.
    let old_pkt_in_grace = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"in-grace", &mut rng);
    let old_pkt_after_grace =
        client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"after-grace", &mut rng);

    // Trigger rekey at t = 10s? Wait: trigger at t = REKEY_AFTER_SECS (120s) - NO,
    // wait: at t = 120s + 60s = 180s both grace and REJECT_AFTER_SECS expire at once.
    // Using a quick tick at t = 120s promotes session #2 while #1 has 60s grace.
    let t_rekey = Duration::from_secs(REKEY_AFTER_SECS);
    let rekey_init = client.tick(t_rekey, unix_at(t_rekey), &mut rng);
    let (s_resp, _) = deliver_all(c_addr, &mut server, rekey_init, t_rekey, &mut rng);
    let (c_confirm, _) = deliver_all(s_addr, &mut client, s_resp, t_rekey, &mut rng);
    deliver_all(c_addr, &mut server, c_confirm, t_rekey, &mut rng);

    // At t_rekey + 59s: old session #1 packet is still accepted.
    let t_in_grace = t_rekey + Duration::from_secs(59);
    let (_, d1) = deliver_all(c_addr, &mut server, old_pkt_in_grace, t_in_grace, &mut rng);
    assert_eq!(d1, vec![(PeerId(0), b"in-grace".to_vec())]);

    // At t_rekey + 60s: old session #1 is expired and dropped silently.
    let t_after_grace = t_rekey + Duration::from_secs(60);
    let (out, d2) = deliver_all(
        c_addr,
        &mut server,
        old_pkt_after_grace,
        t_after_grace,
        &mut rng,
    );
    assert!(d2.is_empty());
    assert!(!out.iter().any(|a| matches!(a, Action::SendDatagram { .. })));
}

fn send_dests(actions: &[Action]) -> Vec<PeerAddr> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::SendDatagram { addr, .. } => Some(*addr),
            _ => None,
        })
        .collect()
}

/// SPEC §12.8: unanswered UDP Init messages are counted, and the client can
/// move the peer to HTTPS and complete a handshake there.
#[test]
fn unanswered_udp_inits_counted_then_handshake_over_https() {
    let c_udp = udp("192.0.2.10:40000");
    let c_https = PeerAddr::Https(c_udp.socket_addr());
    let s_udp = udp("203.0.113.1:51820");
    let s_https = PeerAddr::Https("203.0.113.1:443".parse().unwrap());
    let (mut client, mut server, mut rng) = make_pair(c_udp, s_udp, None);

    let t0 = Duration::from_secs(0);
    let first = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"queued", &mut rng);
    assert_eq!(send_dests(&first), vec![s_udp]);
    let st = client.handshake_status(t0, PeerId(0)).unwrap();
    assert_eq!(
        (st.has_session, st.pending_attempts, st.pending_via),
        (false, 1, None)
    );

    // The UDP Init is lost; the retry is the second attempt.
    let t1 = Duration::from_secs(REKEY_TIMEOUT_SECS + 1);
    let retry = client.tick(t1, unix_at(t1), &mut rng);
    assert_eq!(send_dests(&retry), vec![s_udp]);
    let st = client.handshake_status(t1, PeerId(0)).unwrap();
    assert_eq!(st.pending_attempts, HTTPS_FALLBACK_INIT_ATTEMPTS);

    // Fall back: move the peer to HTTPS and start over there.
    client.set_peer_addr(PeerId(0), s_https);
    let init = client.start_handshake_via(t1, unix_at(t1), PeerId(0), s_https, &mut rng);
    assert_eq!(send_dests(&init), vec![s_https]);
    let st = client.handshake_status(t1, PeerId(0)).unwrap();
    assert_eq!((st.pending_attempts, st.pending_via), (1, None));

    let (resp, _) = deliver_all(c_https, &mut server, init, t1, &mut rng);
    let (flush, _) = deliver_all(s_https, &mut client, resp, t1, &mut rng);
    assert_eq!(send_dests(&flush), vec![s_https]);
    let (_, delivered) = deliver_all(c_https, &mut server, flush, t1, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"queued".to_vec())]);
    assert!(client.handshake_status(t1, PeerId(0)).unwrap().has_session);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_https));
}

/// Establishes a session with the client's peer on `s_https`.
fn pair_over_https() -> (Endpoint, Endpoint, TestRng, PeerAddr, PeerAddr) {
    let c_https = PeerAddr::Https("192.0.2.10:40000".parse().unwrap());
    let s_https = PeerAddr::Https("203.0.113.1:443".parse().unwrap());
    let (mut client, mut server, mut rng) = make_pair(c_https, s_https, None);
    let t0 = Duration::from_secs(0);
    let init = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"hello", &mut rng);
    let (resp, _) = deliver_all(c_https, &mut server, init, t0, &mut rng);
    let (flush, _) = deliver_all(s_https, &mut client, resp, t0, &mut rng);
    let (_, delivered) = deliver_all(c_https, &mut server, flush, t0, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"hello".to_vec())]);
    (client, server, rng, c_https, s_https)
}

/// SPEC §12.8: a UDP probe does not move data until its Resp arrives, and
/// a successful probe moves both sides to UDP.
#[test]
fn udp_probe_moves_tunnel_to_udp_only_after_resp() {
    let (mut client, mut server, mut rng, _c_https, s_https) = pair_over_https();
    let c_udp = udp("192.0.2.10:40001");
    let s_udp = udp("203.0.113.1:51820");

    let t1 = Duration::from_secs(10);
    let probe = client.start_handshake_via(t1, unix_at(t1), PeerId(0), s_udp, &mut rng);
    assert_eq!(send_dests(&probe), vec![s_udp]);
    let st = client.handshake_status(t1, PeerId(0)).unwrap();
    assert_eq!((st.has_session, st.pending_via), (true, Some(s_udp)));
    // Data still goes over HTTPS while the probe is in flight.
    let data = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"still-https", &mut rng);
    assert_eq!(send_dests(&data), vec![s_https]);

    let (resp, _) = deliver_all(c_udp, &mut server, probe, t1, &mut rng);
    let (confirm, _) = deliver_all(s_udp, &mut client, resp, t1, &mut rng);
    assert_eq!(client.peer_addr(PeerId(0)), Some(s_udp));
    assert_eq!(send_dests(&confirm), vec![s_udp]);
    deliver_all(c_udp, &mut server, confirm, t1, &mut rng);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_udp));

    let data = client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"now-udp", &mut rng);
    assert_eq!(send_dests(&data), vec![s_udp]);
    let (_, delivered) = deliver_all(c_udp, &mut server, data, t1, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"now-udp".to_vec())]);
}

/// SPEC §12.8: an unanswered probe gives up after
/// `HTTPS_FALLBACK_INIT_ATTEMPTS` Init messages and leaves the HTTPS
/// session alone.
#[test]
fn negative_unanswered_udp_probe_gives_up_and_keeps_https() {
    let (mut client, _server, mut rng, _c_https, s_https) = pair_over_https();
    let s_udp = udp("203.0.113.1:51820");

    let t1 = Duration::from_secs(10);
    let probe = client.start_handshake_via(t1, unix_at(t1), PeerId(0), s_udp, &mut rng);
    assert_eq!(send_dests(&probe), vec![s_udp]);
    let t2 = t1 + Duration::from_secs(REKEY_TIMEOUT_SECS + 1);
    let retry = client.tick(t2, unix_at(t2), &mut rng);
    assert_eq!(send_dests(&retry), vec![s_udp]);
    let t3 = t2 + Duration::from_secs(REKEY_TIMEOUT_SECS + 1);
    let after = client.tick(t3, unix_at(t3), &mut rng);
    assert!(!send_dests(&after).contains(&s_udp));
    let st = client.handshake_status(t3, PeerId(0)).unwrap();
    assert_eq!(
        (st.has_session, st.pending_attempts, st.pending_via),
        (true, 0, None)
    );
    assert_eq!(client.peer_addr(PeerId(0)), Some(s_https));
    assert!(client.handshake_status(t3, PeerId(99)).is_none());
}

fn sent_bytes(actions: &[Action]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::SendDatagram { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .collect()
}

/// The HTTPS server keeps a connection open only while the core accepts
/// messages from it (`SPEC.md` §12.6), and the data plane reads "accepted"
/// as "`handle_datagram` returned any action". This pins that contract:
/// every accepted message yields at least one action, and every rejected
/// one (junk, replayed Init, replayed data, keepalive replay) yields none.
#[test]
fn handle_datagram_yields_actions_iff_message_accepted() {
    let c_https = PeerAddr::Https("192.0.2.10:40000".parse().unwrap());
    let s_https = PeerAddr::Https("203.0.113.1:443".parse().unwrap());
    let (mut client, mut server, mut rng) = make_pair(c_https, s_https, None);
    let t0 = Duration::from_secs(0);
    let ts = unix_at(t0);

    // Junk of every interesting length: no actions.
    for len in [0usize, 1, 29, 30, 128, 1186, 1296, 1400] {
        let mut garbage = vec![0u8; len];
        rng.fill_bytes(&mut garbage);
        assert!(server
            .handle_datagram(t0, ts, c_https, &garbage, &mut rng)
            .is_empty());
    }

    // A valid Init: accepted. Its replay: rejected.
    let init = sent_bytes(&client.send_ip_packet(t0, ts, PeerId(0), b"hello", &mut rng));
    assert_eq!(init.len(), 1);
    let resp = server.handle_datagram(t0, ts, c_https, &init[0], &mut rng);
    assert!(!resp.is_empty());
    assert!(server
        .handle_datagram(t0, ts, c_https, &init[0], &mut rng)
        .is_empty());

    // Data on the new session (confirms it): accepted. Its replay: rejected.
    let resp = sent_bytes(&resp);
    let flush = client.handle_datagram(t0, ts, s_https, &resp[0], &mut rng);
    let data = sent_bytes(&flush);
    assert_eq!(data.len(), 1);
    assert!(!server
        .handle_datagram(t0, ts, c_https, &data[0], &mut rng)
        .is_empty());
    assert!(server
        .handle_datagram(t0, ts, c_https, &data[0], &mut rng)
        .is_empty());

    // A keepalive (empty payload) delivers nothing but is still accepted.
    let t1 = Duration::from_secs(1);
    let keepalive = sent_bytes(&client.send_ip_packet(t1, unix_at(t1), PeerId(0), b"", &mut rng));
    assert_eq!(keepalive.len(), 1);
    let accepted = server.handle_datagram(t1, unix_at(t1), c_https, &keepalive[0], &mut rng);
    assert!(!accepted.is_empty());
    assert!(!accepted
        .iter()
        .any(|a| matches!(a, Action::DeliverIpPacket { .. })));
    assert!(server
        .handle_datagram(t1, unix_at(t1), c_https, &keepalive[0], &mut rng)
        .is_empty());

    // A data packet with one flipped bit fails AEAD: rejected.
    let t2 = Duration::from_secs(2);
    let mut forged = sent_bytes(&client.send_ip_packet(t2, unix_at(t2), PeerId(0), b"x", &mut rng));
    let last = forged[0].len() - 1;
    forged[0][last] ^= 1;
    assert!(server
        .handle_datagram(t2, unix_at(t2), c_https, &forged[0], &mut rng)
        .is_empty());
}

/// Step of the [`Link`] simulation: both endpoints tick this often.
const STEP: Duration = Duration::from_millis(100);

/// Two endpoints on a link that can be cut, driven in [`STEP`]s with the
/// timers of both sides, for the dead peer and passive keepalive rules
/// (`SPEC.md` §5). Records when each side sent what.
struct Link {
    client: Endpoint,
    server: Endpoint,
    rng: TestRng,
    c_addr: PeerAddr,
    s_addr: PeerAddr,
    now: Duration,
    /// Everything sent is lost while set.
    cut: bool,
    /// Times at which the client sent an Init.
    client_inits: Vec<Duration>,
    /// Times at which the server sent any datagram.
    server_sent: Vec<Duration>,
    /// Times at which the server sent an Init (must stay empty).
    server_inits: Vec<Duration>,
}

impl Link {
    /// Establishes a session at t = 0 with one data packet from the client.
    fn new() -> Self {
        let c_addr = udp("192.0.2.10:40000");
        let s_addr = udp("203.0.113.1:51820");
        let (client, server, rng) = make_pair(c_addr, s_addr, None);
        let mut link = Self {
            client,
            server,
            rng,
            c_addr,
            s_addr,
            now: Duration::ZERO,
            cut: false,
            client_inits: Vec::new(),
            server_sent: Vec::new(),
            server_inits: Vec::new(),
        };
        link.client_send(b"hello");
        assert!(
            link.client
                .handshake_status(link.now, PeerId(0))
                .unwrap()
                .has_session
        );
        link.client_inits.clear();
        link.server_sent.clear();
        link.server_inits.clear(); // the Resp may be as long as an Init
        link
    }

    fn is_init(bytes: &[u8]) -> bool {
        bytes.len() >= MIN_WRAPPED_INIT_LEN
    }

    /// Carries datagrams both ways until nothing is in flight.
    fn pump(&mut self, mut from_client: Vec<Action>, mut from_server: Vec<Action>) {
        let now = self.now;
        for _ in 0..16 {
            let mut to_client = Vec::new();
            for action in from_server.drain(..) {
                if let Action::SendDatagram { bytes, .. } = action {
                    self.server_sent.push(now);
                    if Self::is_init(&bytes) {
                        self.server_inits.push(now);
                    }
                    if !self.cut {
                        to_client.push(bytes);
                    }
                }
            }
            let mut to_server = Vec::new();
            for action in from_client.drain(..) {
                if let Action::SendDatagram { bytes, .. } = action {
                    if Self::is_init(&bytes) {
                        self.client_inits.push(now);
                    }
                    if !self.cut {
                        to_server.push(bytes);
                    }
                }
            }
            if to_client.is_empty() && to_server.is_empty() {
                return;
            }
            for bytes in to_server {
                from_server.extend(self.server.handle_datagram(
                    now,
                    unix_at(now),
                    self.c_addr,
                    &bytes,
                    &mut self.rng,
                ));
            }
            for bytes in to_client {
                from_client.extend(self.client.handle_datagram(
                    now,
                    unix_at(now),
                    self.s_addr,
                    &bytes,
                    &mut self.rng,
                ));
            }
        }
    }

    fn client_send(&mut self, payload: &[u8]) {
        let now = self.now;
        let out = self
            .client
            .send_ip_packet(now, unix_at(now), PeerId(0), payload, &mut self.rng);
        self.pump(out, Vec::new());
    }

    fn server_send(&mut self, payload: &[u8]) {
        let now = self.now;
        let out = self
            .server
            .send_ip_packet(now, unix_at(now), PeerId(0), payload, &mut self.rng);
        self.pump(Vec::new(), out);
    }

    /// Advances to `until` in [`STEP`]s, ticking both sides at each step.
    fn run_until(&mut self, until: Duration) {
        while self.now < until {
            self.now += STEP;
            let now = self.now;
            let c = self.client.tick(now, unix_at(now), &mut self.rng);
            let s = self.server.tick(now, unix_at(now), &mut self.rng);
            self.pump(c, s);
        }
    }

    /// Sends one client data packet every second until `until`.
    fn client_data_until(&mut self, until: Duration) {
        while self.now < until {
            self.client_send(b"one-way");
            let next = self.now + Duration::from_secs(1);
            self.run_until(next);
        }
    }
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// SPEC §5 (dead peer): data sent into a cut link starts a handshake
/// exactly `DEAD_PEER_SECS` after the first unanswered data packet, not
/// before, and the retries follow the rekey rules (§4.5).
#[test]
fn dead_peer_starts_handshake_after_15s_of_unanswered_data() {
    let mut link = Link::new();
    // The server's passive keepalive at 10 s answers the first packet.
    link.run_until(secs(20));
    assert!(link.client_inits.is_empty());

    link.cut = true;
    link.client_send(b"into-the-void");
    // More data does not move the timer: it runs from the first packet.
    link.run_until(secs(25));
    link.client_send(b"still-nothing");
    link.run_until(secs(20 + DEAD_PEER_SECS) - STEP);
    assert!(link.client_inits.is_empty(), "no handshake before 15 s");
    link.run_until(secs(20 + DEAD_PEER_SECS));
    assert_eq!(link.client_inits, vec![secs(20 + DEAD_PEER_SECS)]);

    // Retries as for a rekey: the second Init REKEY_TIMEOUT (+ jitter) later,
    // which is what the `auto` client counts for the HTTPS fallback (§12.8).
    link.run_until(secs(20 + DEAD_PEER_SECS + REKEY_TIMEOUT_SECS + 1));
    assert_eq!(link.client_inits.len(), 2);
    let gap = link.client_inits[1] - link.client_inits[0];
    assert!(gap >= secs(REKEY_TIMEOUT_SECS) && gap <= secs(REKEY_TIMEOUT_SECS) + STEP * 4);
    let st = link.client.handshake_status(link.now, PeerId(0)).unwrap();
    assert_eq!(st.pending_attempts, HTTPS_FALLBACK_INIT_ATTEMPTS);

    // The link comes back: the next retry completes and data flows again.
    link.cut = false;
    link.run_until(secs(20 + DEAD_PEER_SECS + 2 * REKEY_TIMEOUT_SECS + 2));
    let st = link.client.handshake_status(link.now, PeerId(0)).unwrap();
    assert_eq!((st.has_session, st.pending_attempts), (true, 0));
}

/// SPEC §5 (passive keepalive): with one-way client -> server data on a
/// working link the server answers with a keepalive 10 s after the first
/// unanswered packet, so the client never starts an extra handshake.
#[test]
fn negative_one_way_data_gets_passive_keepalive_and_no_handshake() {
    let mut link = Link::new();
    link.client_data_until(secs(100));
    // "hello" at t = 0 was the first unanswered data packet.
    assert_eq!(
        link.server_sent.first(),
        Some(&secs(PASSIVE_KEEPALIVE_SECS))
    );
    for pair in link.server_sent.windows(2) {
        assert!(pair[1] - pair[0] <= secs(PASSIVE_KEEPALIVE_SECS + 1));
    }
    assert!(link.client_inits.is_empty(), "no extra handshake in 100 s");
}

/// SPEC §5: an idle tunnel (keepalives only) does not trigger the dead peer
/// rule even when the link is cut; only the rekey at 120 s does.
#[test]
fn negative_idle_tunnel_never_triggers_dead_peer() {
    let mut link = Link::new();
    // Let the passive keepalive answer "hello", then cut the link.
    link.run_until(secs(PASSIVE_KEEPALIVE_SECS + 1));
    link.cut = true;
    link.run_until(secs(REKEY_AFTER_SECS) - STEP);
    assert!(link.client_inits.is_empty());
    link.run_until(secs(REKEY_AFTER_SECS));
    assert_eq!(link.client_inits, vec![secs(REKEY_AFTER_SECS)]);
}

/// SPEC §5: the responder never initiates, even when its data goes
/// unanswered.
#[test]
fn negative_responder_never_starts_dead_peer_handshake() {
    let mut link = Link::new();
    link.run_until(secs(PASSIVE_KEEPALIVE_SECS + 1));
    link.cut = true;
    while link.now < secs(100) {
        link.server_send(b"to-nobody");
        let next = link.now + Duration::from_secs(1);
        link.run_until(next);
        let st = link.server.handshake_status(link.now, PeerId(0)).unwrap();
        assert_eq!(st.pending_attempts, 0);
    }
    assert!(link.server_inits.is_empty());
}

/// SPEC §5: no passive keepalive when the side sent something within
/// `PASSIVE_KEEPALIVE_SECS` of the data it received.
#[test]
fn negative_passive_keepalive_skipped_after_own_send() {
    let mut link = Link::new();
    link.run_until(secs(20));
    link.client_send(b"request");
    link.run_until(secs(25));
    link.server_send(b"reply");
    let sent_before = link.server_sent.len();
    link.run_until(secs(40));
    assert_eq!(link.server_sent.len(), sent_before, "no keepalive at 30 s");
    // New data starts the timer again.
    link.client_send(b"request-2");
    link.run_until(secs(40 + PASSIVE_KEEPALIVE_SECS));
    assert_eq!(
        link.server_sent.last(),
        Some(&secs(40 + PASSIVE_KEEPALIVE_SECS))
    );
    assert!(link.client_inits.is_empty());
}

/// SPEC §5: `timer_deadline` covers both new timers, so a caller that only
/// ticks at the scheduled deadline wakes in time.
#[test]
fn timer_deadline_covers_dead_peer_and_passive_keepalive() {
    let mut link = Link::new();
    link.run_until(secs(20));
    link.cut = true;
    link.client_send(b"x");
    // Client: the dead peer timer comes before the keepalive (45 s).
    assert_eq!(
        link.client.timer_deadline(link.now),
        Some(secs(20 + DEAD_PEER_SECS))
    );

    link.cut = false;
    let mut link = Link::new();
    link.run_until(secs(20));
    link.client_send(b"y");
    assert_eq!(
        link.server.timer_deadline(link.now),
        Some(secs(20 + PASSIVE_KEEPALIVE_SECS))
    );
}

#[test]
fn pending_packets_expire_individually_during_handshake() {
    let c = udp("192.0.2.10:40000");
    let s = udp("203.0.113.1:51820");
    let (mut client, mut server, mut rng) = make_pair(c, s, None);
    let send = |client: &mut Endpoint, t, body: &[u8], rng: &mut TestRng| {
        client.send_ip_packet(secs(t), unix_at(secs(t)), PeerId(0), body, rng)
    };
    send(&mut client, 1, b"expired", &mut rng);
    send(&mut client, 29, b"recent", &mut rng);
    let t = secs(31);
    let init = client.tick(t, unix_at(t), &mut rng);
    let (resp, _) = deliver_all(c, &mut server, init, t, &mut rng);
    let (data, _) = deliver_all(s, &mut client, resp, t, &mut rng);
    let (_, delivered) = deliver_all(c, &mut server, data, t, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"recent".to_vec())]);
}

#[test]
fn incoming_stream_arms_one_deadline_but_a_single_reply_does_not() {
    let mut link = Link::new();
    for t in 1..=14 {
        link.run_until(secs(t));
        link.server_send(b"stream");
    }
    link.cut = true;
    link.run_until(secs(14 + DEAD_PEER_SECS) - STEP);
    assert!(link.client_inits.is_empty());
    link.run_until(secs(14 + DEAD_PEER_SECS));
    assert_eq!(link.client_inits, vec![secs(14 + DEAD_PEER_SECS)]);
    let mut idle = Link::new();
    idle.server_send(b"single");
    idle.run_until(secs(80));
    assert!(idle.client_inits.is_empty());
}
