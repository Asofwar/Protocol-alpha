//! Tests for the split data path of [`Endpoint`]: `prepare_send` and
//! `SendCipher::seal` on the sender, `data_target`, `RecvCipher::open` and
//! `commit_data` on the receiver.

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::DEFAULT_TUN_MTU;
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::handshake::{StaticKeyPair, Tai64n};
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

/// Receives one datagram the way a pipelined data path does: data packets are
/// opened outside the endpoint and committed afterwards, everything else goes
/// to `handle_datagram`. Returns outgoing actions and delivered IP packets.
fn receive(
    dst: &mut Endpoint,
    from: PeerAddr,
    bytes: &[u8],
    now: Duration,
    rng: &mut TestRng,
) -> (Vec<Action>, Vec<(PeerId, Vec<u8>)>) {
    if let Some(target) = dst.data_target(now, from, bytes) {
        let mut plain = Vec::new();
        let Ok(counter) = target.cipher.open(bytes, &mut plain) else {
            return (Vec::new(), Vec::new());
        };
        if !dst.commit_data(now, &target, counter, from, plain.is_empty()) || plain.is_empty() {
            return (Vec::new(), Vec::new());
        }
        return (Vec::new(), vec![(target.peer_id, plain)]);
    }
    let mut outgoing = Vec::new();
    let mut delivered = Vec::new();
    for action in dst.handle_datagram(now, unix_at(now), from, bytes, rng) {
        match action {
            Action::DeliverIpPacket { peer_id, bytes } => delivered.push((peer_id, bytes)),
            Action::SendDatagram { .. } => outgoing.push(action),
            Action::ScheduleTick { .. } => {}
        }
    }
    (outgoing, delivered)
}

fn datagrams(actions: Vec<Action>) -> Vec<Vec<u8>> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::SendDatagram { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect()
}

/// Seals a prepared batch, in reverse order when `reverse` is set.
fn seal_batch(
    client: &mut Endpoint,
    packets: &[&[u8]],
    now: Duration,
    rng: &mut TestRng,
    reverse: bool,
) -> Vec<Vec<u8>> {
    let prepared = client
        .prepare_send(now, unix_at(now), PeerId(0), packets, rng)
        .unwrap_or_else(|_| panic!("fast path expected"));
    assert_eq!(prepared.slots.len(), packets.len());
    let mut jobs: Vec<_> = prepared.slots.into_iter().zip(packets.iter()).collect();
    if reverse {
        jobs.reverse();
    }
    jobs.into_iter()
        .map(|((counter, pad), packet)| {
            let mut out = Vec::new();
            prepared
                .cipher
                .seal(counter, packet, pad, &mut out)
                .unwrap();
            out
        })
        .collect()
}

const C_ADDR: &str = "192.0.2.10:40000";
const S_ADDR: &str = "203.0.113.1:51820";

fn tx_datagrams(actions: Vec<(Action, usize)>) -> Vec<(Vec<u8>, usize)> {
    actions
        .into_iter()
        .filter_map(|(action, ip_bytes)| match action {
            Action::SendDatagram { bytes, .. } => Some((bytes, ip_bytes)),
            _ => {
                assert_eq!(ip_bytes, 0);
                None
            }
        })
        .collect()
}

#[test]
fn tx_lengths_follow_only_packets_actually_flushed_after_handshake() {
    let (c, s) = (udp(C_ADDR), udp(S_ADDR));
    let (mut client, mut server, mut rng) = make_pair(c, s, None);
    let t = Duration::ZERO;
    let peer = PeerId(0);
    let init = tx_datagrams(client.send_ip_packet_with_tx(t, unix_at(t), peer, b"stale", &mut rng));
    assert_eq!(init[0].1, 0);
    let resp = tx_datagrams(server.handle_datagram_with_tx(t, unix_at(t), c, &init[0].0, &mut rng));
    assert_eq!(resp[0].1, 0);
    let dropped = server.send_ip_packet_with_tx(t, unix_at(t), peer, b"no session", &mut rng);
    assert!(tx_datagrams(dropped).is_empty());

    // Delay the response until only the first packet has expired (§12.7).
    let later = Duration::from_secs(alpha_core::constants::PENDING_PACKET_TTL_SECS);
    let packets: [&[u8]; 2] = [b"a", b"second"];
    let Err(queued) = client.prepare_send_with_tx(later, unix_at(later), peer, &packets, &mut rng)
    else {
        panic!("no session yet");
    };
    assert!(tx_datagrams(queued).is_empty());
    let flushed = tx_datagrams(client.handle_datagram_with_tx(
        later,
        unix_at(later),
        s,
        &resp[0].0,
        &mut rng,
    ));
    assert_eq!(client.pending_drops(peer).unwrap().expired, 1);
    assert_eq!(flushed.len(), packets.len());
    for ((bytes, length), packet) in flushed.into_iter().zip(packets) {
        let (_, delivered) = receive(&mut server, c, &bytes, later, &mut rng);
        assert_eq!(length, packet.len());
        assert_eq!(length, delivered[0].1.len());
    }
}

/// Runs the handshake through the pipelined receive path. Returns endpoints
/// with established sessions on both sides; the server's session is confirmed
/// by the client's queued packets.
fn establish() -> (Endpoint, Endpoint, TestRng, Duration) {
    let c_addr = udp(C_ADDR);
    let s_addr = udp(S_ADDR);
    let (mut client, mut server, mut rng) = make_pair(c_addr, s_addr, Some([0x42; 32]));
    let now = Duration::from_secs(1);

    let packets: [&[u8]; 3] = [b"q-one", b"q-two", b"q-three"];
    let Err(actions) = client.prepare_send(now, unix_at(now), PeerId(0), &packets, &mut rng) else {
        panic!("no session yet: slow path expected");
    };
    let init = datagrams(actions);
    assert_eq!(init.len(), 1, "exactly one Init for the whole batch");

    let (resp, delivered) = receive(&mut server, c_addr, &init[0], now, &mut rng);
    assert!(delivered.is_empty());
    let resp = datagrams(resp);
    assert_eq!(resp.len(), 1);

    // Responder session is unconfirmed: no fast path yet.
    assert!(server
        .prepare_send(now, unix_at(now), PeerId(0), &[], &mut rng)
        .is_err());

    let (flushed, _) = receive(&mut client, s_addr, &resp[0], now, &mut rng);
    let flushed = datagrams(flushed);
    assert_eq!(flushed.len(), 3);

    let mut got = Vec::new();
    for d in &flushed {
        let (out, delivered) = receive(&mut server, c_addr, d, now, &mut rng);
        assert!(out.is_empty());
        got.extend(delivered);
    }
    assert_eq!(
        got,
        packets
            .iter()
            .map(|p| (PeerId(0), p.to_vec()))
            .collect::<Vec<_>>()
    );
    (client, server, rng, now)
}

#[test]
fn send_plan_reserves_only_the_requested_slots() {
    let (mut client, _, mut rng, now) = establish();
    let peer = PeerId(0);
    for size in [0, 1, 2, 4, 5, 17, 32, 48, 128, 129] {
        let packets = vec![&b"packet"[..]; size];
        let plain = client
            .prepare_send(now, unix_at(now), peer, &packets, &mut rng)
            .unwrap_or_else(|_| panic!("expected fast path"));
        let tracked = client
            .prepare_send_with_tx(now, unix_at(now), peer, &packets, &mut rng)
            .unwrap_or_else(|_| panic!("expected fast path with accounting"));
        for plan in [plain, tracked] {
            assert_eq!(plan.slots.len(), size);
            assert_eq!(plan.slots.capacity(), size);
        }
    }
}

#[test]
fn batch_padding_keeps_packet_order_across_the_stack_limit() {
    let (mut client, mut server, mut rng, now) = establish();
    let (mut reference, _, mut other_rng, time) = establish();
    let input = [0x42; DEFAULT_TUN_MTU as usize];
    for width in [63, 64, 65] {
        let packets: Vec<_> = (1..=width).map(|i| &input[..i * 7]).collect();
        let wires = seal_batch(&mut client, &packets, now, &mut rng, false);
        assert_eq!(wires.len(), width);
        for (wire, packet) in wires.iter().zip(&packets) {
            let single = seal_batch(&mut reference, &[*packet], time, &mut other_rng, false);
            assert_eq!(wire.len(), single[0].len());
            let (out, delivered) = receive(&mut server, udp(C_ADDR), wire, now, &mut rng);
            assert!(out.is_empty());
            assert_eq!(delivered.len(), 1);
            assert_eq!(delivered[0].1, *packet);
        }
    }
}

#[test]
fn tx_lengths_exclude_interleaved_rekey_init_and_keepalive() {
    let (mut client, _, mut rng, now) = establish();
    let at = now + Duration::from_secs(alpha_core::constants::REKEY_AFTER_SECS);
    let packets: [&[u8]; 3] = [b"one", b"", b"four"];
    let Err(actions) = client.prepare_send_with_tx(at, unix_at(at), PeerId(0), &packets, &mut rng)
    else {
        panic!("rekey requires the slow path");
    };
    let lengths: Vec<_> = tx_datagrams(actions).into_iter().map(|(_, n)| n).collect();
    assert_eq!(lengths, [3, 0, 0, 4]);
}

#[test]
fn handshake_and_flush_through_pipeline_promotes_unconfirmed_session() {
    let (_client, mut server, mut rng, now) = establish();
    // First committed packet promoted the responder session to current.
    let prepared = server
        .prepare_send(now, unix_at(now), PeerId(0), &[b"reply"], &mut rng)
        .unwrap_or_else(|_| panic!("server session must be confirmed"));
    assert_eq!(prepared.addr, udp(C_ADDR));
}

#[test]
fn bidirectional_batches_including_reverse_seal_order() {
    let (mut client, mut server, mut rng, now) = establish();
    let c_addr = udp(C_ADDR);
    let s_addr = udp(S_ADDR);

    let packets: [&[u8]; 4] = [b"a", b"bb", b"ccc", b""];
    let wires = seal_batch(&mut client, &packets, now, &mut rng, true);
    let mut got: Vec<Vec<u8>> = Vec::new();
    for w in &wires {
        let (out, delivered) = receive(&mut server, c_addr, w, now, &mut rng);
        assert!(out.is_empty());
        got.extend(delivered.into_iter().map(|(_, p)| p));
    }
    // Reverse order on the wire; the empty packet is a keepalive.
    assert_eq!(got, vec![b"ccc".to_vec(), b"bb".to_vec(), b"a".to_vec()]);

    let wires = seal_batch(&mut server, &[b"down"], now, &mut rng, false);
    let (_, delivered) = receive(&mut client, s_addr, &wires[0], now, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"down".to_vec())]);
}

#[test]
fn oversized_packet_keeps_the_initiator_session() {
    check_mixed_batch(EndpointRole::Initiator);
}

#[test]
fn oversized_packet_keeps_the_responder_session() {
    check_mixed_batch(EndpointRole::Responder);
}

fn check_mixed_batch(role: EndpointRole) {
    let (client, server, mut rng, now) = establish();
    let (mut sender, mut receiver, src) = match role {
        EndpointRole::Initiator => (client, server, udp(C_ADDR)),
        EndpointRole::Responder => (server, client, udp(S_ADDR)),
    };
    let id = PeerId(0);
    let status = sender.handshake_status(now, id);
    let mtu = usize::from(DEFAULT_TUN_MTU);
    let oversized = vec![0x42; mtu + 1];
    let packets: [&[u8]; 3] = [&oversized[..mtu], &oversized, b"after"];
    let Err(actions) = sender.prepare_send(now, unix_at(now), id, &packets, &mut rng) else {
        panic!("oversized packet must trigger per-packet handling");
    };
    assert_eq!(sender.handshake_status(now, id), status);
    assert_eq!(sender.pending_drops(id).unwrap().no_session, 0);
    let wires = datagrams(actions);
    assert_eq!(wires.len(), 2);
    for (wire, expected) in wires.iter().zip([packets[0], packets[2]]) {
        let (out, delivered) = receive(&mut receiver, src, wire, now, &mut rng);
        assert!(out.is_empty());
        assert_eq!(delivered.len(), 1);
        assert!(delivered[0].1 == expected);
    }
    assert!(sender
        .prepare_send(now, unix_at(now), id, &[b"next"], &mut rng)
        .is_ok());
}

#[test]
fn duplicate_in_one_batch_delivered_once() {
    let (mut client, mut server, mut rng, now) = establish();
    let c_addr = udp(C_ADDR);
    let wires = seal_batch(&mut client, &[b"once"], now, &mut rng, false);

    // Both copies open (open is stateless) before either is committed.
    let t1 = server.data_target(now, c_addr, &wires[0]).unwrap();
    let t2 = server.data_target(now, c_addr, &wires[0]).unwrap();
    let mut p1 = Vec::new();
    let mut p2 = Vec::new();
    let c1 = t1.cipher.open(&wires[0], &mut p1).unwrap();
    let c2 = t2.cipher.open(&wires[0], &mut p2).unwrap();
    assert!(server.commit_data(now, &t1, c1, c_addr, false));
    assert!(!server.commit_data(now, &t2, c2, c_addr, false));
}

#[test]
fn garbage_and_probes_produce_nothing() {
    let (mut client, mut server, mut rng, now) = establish();
    let c_addr = udp(C_ADDR);
    let stranger = udp("198.51.100.7:9999");

    let mut probes: Vec<Vec<u8>> = vec![Vec::new(), vec![0u8; 1], vec![0xFF; 40]];
    for len in [16usize, 64, 148, 600, 1200] {
        let mut b = vec![0u8; len];
        rng.fill_bytes(&mut b);
        probes.push(b);
    }
    // A valid data packet with a flipped tag bit.
    let mut corrupted = seal_batch(&mut client, &[b"x"], now, &mut rng, false).remove(0);
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x80;
    probes.push(corrupted);

    for probe in &probes {
        for from in [c_addr, stranger] {
            let (out, delivered) = receive(&mut server, from, probe, now, &mut rng);
            assert!(out.is_empty());
            assert!(delivered.is_empty());
        }
    }
    // A corrupted packet must not move the peer address.
    let prepared = server
        .prepare_send(now, unix_at(now), PeerId(0), &[], &mut rng)
        .unwrap_or_else(|_| panic!("session still current"));
    assert_eq!(prepared.addr, c_addr);
}

#[test]
fn roaming_commit_updates_peer_address() {
    let (mut client, mut server, mut rng, now) = establish();
    let new_addr = udp("192.0.2.99:41000");
    let wires = seal_batch(&mut client, &[b"moved"], now, &mut rng, false);
    let (_, delivered) = receive(&mut server, new_addr, &wires[0], now, &mut rng);
    assert_eq!(delivered, vec![(PeerId(0), b"moved".to_vec())]);
    assert_eq!(server.peer_addr(PeerId(0)), Some(new_addr));
}

/// `SPEC.md` §12.5: a packet from `Https(x)` for a peer known at `Udp(x)`
/// is a different address. The session is still found (roaming) and, after
/// the commit, the peer address is `Https(x)`.
#[test]
fn https_source_with_same_socket_addr_roams_after_commit() {
    let (mut client, mut server, mut rng, now) = establish();
    let c_udp = udp(C_ADDR);
    let c_https = PeerAddr::Https(c_udp.socket_addr());
    assert_ne!(c_udp, c_https);
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_udp));

    let wires = seal_batch(&mut client, &[b"over-https"], now, &mut rng, false);
    let target = server
        .data_target(now, c_https, &wires[0])
        .expect("session found by roaming");
    let mut plain = Vec::new();
    let counter = target.cipher.open(&wires[0], &mut plain).unwrap();
    assert_eq!(plain, b"over-https");
    // Nothing moves before the commit.
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_udp));
    assert!(server.commit_data(now, &target, counter, c_https, false));
    assert_eq!(server.peer_addr(PeerId(0)), Some(c_https));

    let prepared = server
        .prepare_send(now, unix_at(now), PeerId(0), &[b"reply"], &mut rng)
        .unwrap_or_else(|_| panic!("session still current"));
    assert_eq!(prepared.addr, c_https);
}

#[test]
fn timer_deadline_matches_schedule_tick() {
    let (mut client, _server, mut rng, now) = establish();
    let actions = client.send_ip_packet(now, unix_at(now), PeerId(0), b"t", &mut rng);
    let scheduled = actions.iter().find_map(|a| match a {
        Action::ScheduleTick { at } => Some(*at),
        _ => None,
    });
    assert_eq!(scheduled, client.timer_deadline(now));
    assert!(client.timer_deadline(now).is_some_and(|at| at >= now));
}

#[test]
fn slow_batch_matches_single_sends_at_rekey_and_expiry() {
    use alpha_core::constants::{REJECT_AFTER_SECS, REKEY_AFTER_SECS};

    let peer = PeerId(0);
    let packets: [&[u8]; 4] = [b"first", b"", b"second", b"last"];
    for age in [REKEY_AFTER_SECS, REJECT_AFTER_SECS] {
        let (client, server, mut rng, start) = establish();
        let (single_client, single_server, mut single_rng, _) = establish();
        let now = start + Duration::from_secs(age);
        for (mut batch, mut single) in [(client, single_client), (server, single_server)] {
            let Err(actions) = batch.prepare_send(now, unix_at(now), peer, &packets, &mut rng)
            else {
                panic!("slow path expected at age {age}");
            };
            let expected: Vec<_> = packets
                .iter()
                .flat_map(|p| single.send_ip_packet(now, unix_at(now), peer, p, &mut single_rng))
                .collect();
            assert!(
                actions == expected,
                "action order or bytes changed at age {age}"
            );
            assert_eq!(
                batch.handshake_status(now, peer),
                single.handshake_status(now, peer)
            );
            assert_eq!(batch.pending_drops(peer), single.pending_drops(peer));
            assert_eq!(batch.timer_deadline(now), single.timer_deadline(now));
        }
    }
}

#[test]
fn slow_batch_preserves_other_peers_deadlines_during_queue_eviction() {
    use alpha_core::constants::PENDING_PACKET_TTL_SECS;

    // Without an address, the queue owns the earliest deadline (SPEC §12.7).
    let setup = || {
        let mut rng = TestRng::new(42);
        let mut cfg =
            EndpointConfig::new(EndpointRole::Initiator, StaticKeyPair::generate(&mut rng));
        cfg.max_pending_queue = 2;
        let peers = (0..3)
            .map(|_| PeerConfig {
                public_key: StaticKeyPair::generate(&mut rng).public_bytes(),
                psk: None,
                endpoint: None,
                keepalive_secs: None,
            })
            .collect();
        let mut ep = Endpoint::new(cfg, peers);
        for id in 0..3 {
            let at = Duration::from_secs(id as u64);
            ep.send_ip_packet(at, unix_at(at), PeerId(id), b"old", &mut rng);
        }
        (ep, rng)
    };
    let (mut batch, mut rng) = setup();
    let (mut single, mut single_rng) = setup();
    let now = Duration::from_secs(PENDING_PACKET_TTL_SECS);
    let peer = PeerId(1);
    let packets: [&[u8]; 32] = [b"new"; 32];
    let Err(actions) = batch.prepare_send(now, unix_at(now), peer, &packets, &mut rng) else {
        panic!("queue expected");
    };
    let expected: Vec<_> = packets
        .iter()
        .flat_map(|p| single.send_ip_packet(now, unix_at(now), peer, p, &mut single_rng))
        .collect();
    assert!(actions == expected);
    // Peer 0 already expired. Evicting peer 1's old packet makes peer 2 due next.
    assert_eq!(batch.pending_drops(PeerId(0)).unwrap().expired, 1);
    assert_eq!(batch.pending_drops(peer).unwrap().full, 31);
    let due = now + Duration::from_secs(2);
    assert_eq!(actions.len(), packets.len());
    assert!(
        matches!(actions[0], Action::ScheduleTick { at } if at == now + Duration::from_secs(1))
    );
    assert!(actions[1..]
        .iter()
        .all(|a| *a == Action::ScheduleTick { at: due }));
    batch.tick(due, unix_at(due), &mut rng);
    assert_eq!(batch.pending_drops(PeerId(2)).unwrap().expired, 1);
}

/// `SPEC.md` §5: on the split data path, `prepare_send` starts the dead
/// peer timer and `commit_data` starts the passive keepalive timer for data
/// but not for keepalives, and stops the dead peer timer for both.
#[test]
fn split_path_drives_dead_peer_and_passive_keepalive_timers() {
    use alpha_core::constants::{DEAD_PEER_SECS, KEEPALIVE_SECS, PASSIVE_KEEPALIVE_SECS};

    let (mut client, mut server, mut rng, now) = establish();
    let (c_addr, s_addr) = (udp(C_ADDR), udp(S_ADDR));
    let t1 = now + Duration::from_secs(2);

    // The server answers: its passive timer stops, the client's dead peer
    // timer stops.
    let reply = seal_batch(&mut server, &[b"reply"], t1, &mut rng, false);
    receive(&mut client, s_addr, &reply[0], t1, &mut rng);
    assert_eq!(
        server.timer_deadline(t1),
        Some(t1 + Duration::from_secs(KEEPALIVE_SECS))
    );

    // A keepalive from the client does not start the passive timer. The
    // server sends data at the same moment, so its own keepalive is not due.
    let t2 = t1 + Duration::from_secs(KEEPALIVE_SECS);
    let ka = datagrams(client.tick(t2, unix_at(t2), &mut rng));
    assert_eq!(ka.len(), 1);
    let reply = seal_batch(&mut server, &[b"reply-2"], t2, &mut rng, false);
    receive(&mut server, c_addr, &ka[0], t2, &mut rng);
    assert_eq!(
        server.timer_deadline(t2),
        Some(t2 + Duration::from_secs(KEEPALIVE_SECS))
    );
    receive(&mut client, s_addr, &reply[0], t2, &mut rng);

    // Data from the client starts the client's dead peer timer and the
    // server's passive keepalive timer.
    let data = seal_batch(&mut client, &[b"data"], t2, &mut rng, false);
    assert_eq!(
        client.timer_deadline(t2),
        Some(t2 + Duration::from_secs(DEAD_PEER_SECS))
    );
    receive(&mut server, c_addr, &data[0], t2, &mut rng);
    assert_eq!(
        server.timer_deadline(t2),
        Some(t2 + Duration::from_secs(PASSIVE_KEEPALIVE_SECS))
    );
}

#[test]
fn negative_commit_rejects_packet_of_session_expired_since_lookup() {
    let (mut client, mut server, mut rng, now) = establish();
    let c_addr = udp(C_ADDR);
    let wires = seal_batch(&mut client, &[b"late"], now, &mut rng, false);
    let target = server.data_target(now, c_addr, &wires[0]).unwrap();
    let mut plain = Vec::new();
    let counter = target.cipher.open(&wires[0], &mut plain).unwrap();

    // The session expires between lookup and commit: the per-packet expiry
    // of the target peer must still drop it (`SPEC.md` §5).
    let later = now + Duration::from_secs(alpha_core::constants::REJECT_AFTER_SECS);
    assert!(!server.commit_data(later, &target, counter, c_addr, false));
    assert!(server.data_target(later, c_addr, &wires[0]).is_none());
}

/// A server with many configured peers, of which only the last one talks.
fn make_crowded_server(extra_peers: usize) -> (Endpoint, Endpoint, TestRng) {
    let mut rng = TestRng::new(0x5EED_C0FF_EE00);
    let client_static = StaticKeyPair::generate(&mut rng);
    let server_static = StaticKeyPair::generate(&mut rng);
    let client_pub = client_static.public_bytes();
    let server_pub = server_static.public_bytes();
    let mut peers: Vec<PeerConfig> = (0..extra_peers)
        .map(|_| PeerConfig {
            public_key: StaticKeyPair::generate(&mut rng).public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        })
        .collect();
    peers.push(PeerConfig {
        public_key: client_pub,
        psk: None,
        endpoint: None,
        keepalive_secs: None,
    });
    let server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        peers,
    );
    let client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, client_static),
        vec![PeerConfig {
            public_key: server_pub,
            psk: None,
            endpoint: Some(udp(S_ADDR)),
            keepalive_secs: None,
        }],
    );
    (client, server, rng)
}

#[test]
fn data_path_works_for_one_peer_among_many_and_expires_it() {
    let extra = 300;
    let (mut client, mut server, mut rng) = make_crowded_server(extra);
    let c_addr = udp(C_ADDR);
    let s_addr = udp(S_ADDR);
    let now = Duration::from_secs(1);
    let peer = PeerId(extra);

    let Err(actions) = client.prepare_send(now, unix_at(now), PeerId(0), &[b"hi"], &mut rng) else {
        panic!("no session yet: slow path expected");
    };
    let (resp, _) = receive(&mut server, c_addr, &datagrams(actions)[0], now, &mut rng);
    let (flushed, _) = receive(&mut client, s_addr, &datagrams(resp)[0], now, &mut rng);
    let (_, delivered) = receive(&mut server, c_addr, &datagrams(flushed)[0], now, &mut rng);
    assert_eq!(delivered, vec![(peer, b"hi".to_vec())]);

    // A batch may contain just idle peers or a mix including the active
    // peer. Only timers of the named peers can change on the data path.
    let idle = PeerId(0);
    let missing = PeerId(extra + 1);
    let due = server.timer_deadline(now).expect("passive keepalive");
    assert_eq!(server.data_timer_deadline(now, [idle, missing]), None);
    assert_eq!(
        server.data_timer_deadline(now, [idle, peer, peer, missing, idle]),
        Some(due)
    );
    let late = due + Duration::from_secs(1);
    assert_eq!(server.data_timer_deadline(late, [peer]), Some(late));

    let wires = seal_batch(&mut client, &[b"more"], now, &mut rng, false);
    let (_, delivered) = receive(&mut server, c_addr, &wires[0], now, &mut rng);
    assert_eq!(delivered, vec![(peer, b"more".to_vec())]);
    assert!(server
        .prepare_send(now, unix_at(now), peer, &[b"down"], &mut rng)
        .is_ok());

    // After the session lifetime the same peer's send path drops the
    // session and falls back to a handshake.
    let later = now + Duration::from_secs(alpha_core::constants::REJECT_AFTER_SECS);
    let wires = seal_batch(&mut client, &[b"stale"], now, &mut rng, false);
    let (_, delivered) = receive(&mut server, c_addr, &wires[0], later, &mut rng);
    assert!(delivered.is_empty());
    assert!(server
        .prepare_send(later, unix_at(later), peer, &[b"down"], &mut rng)
        .is_err());
}
