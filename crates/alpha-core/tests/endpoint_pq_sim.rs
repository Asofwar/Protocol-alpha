//! In-memory simulator tests for handshake v0.2 in [`Endpoint`]: the two
//! parts of `Init2` and `Resp2`, version selection and downgrade protection
//! (`SPEC.md` §4.7.4, §6.2.1, §6.5, §8; `ROADMAP.md` T-18.3).

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::{
    HANDSHAKE_PART_TIMEOUT_SECS, HANDSHAKE_RATE_LIMIT_PER_IP, MAX_HANDSHAKE_PAYLOAD,
    MAX_PART_ASSEMBLIES_PER_IP, REKEY_TIMEOUT_SECS, RESP2_LEN,
};
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::handshake::{StaticKeyPair, Tai64n};
use alpha_core::obfs::{
    derive_obfs_key, unwrap_handshake, wrap_init2, wrap_resp2, UnwrappedHandshake,
    MIN_WRAPPED_INIT2_PART_LEN, MIN_WRAPPED_RESP2_PART_LEN,
};
use alpha_core::{Initiator2, ObfsKey, PqPublicKey, PqStaticKeyPair, PresharedKey};
use rand_core::{CryptoRng, RngCore};

/// Deterministic test-only PRNG (SplitMix64). Never used in production.
struct TestRng(u64);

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

fn udp(addr: &str) -> PeerAddr {
    PeerAddr::Udp(addr.parse::<SocketAddr>().unwrap())
}

fn https(addr: &str) -> PeerAddr {
    PeerAddr::Https(addr.parse::<SocketAddr>().unwrap())
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn unix_at(now: Duration) -> Tai64n {
    Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).expect("valid ts")
}

/// Keys of one side: X25519 and, optionally, ML-KEM.
struct Keys {
    x25519_seed: [u8; 32],
    x25519_pub: [u8; 32],
    pq_seed: Option<[u8; 64]>,
    pq_pub: Option<PqPublicKey>,
}

impl Keys {
    fn new(rng: &mut TestRng, with_pq: bool) -> Self {
        let mut x25519_seed = [0u8; 32];
        rng.fill_bytes(&mut x25519_seed);
        let x25519_pub = StaticKeyPair::from_secret_bytes(x25519_seed).public_bytes();
        let (pq_seed, pq_pub) = if with_pq {
            let (pair, seed) = PqStaticKeyPair::generate(rng);
            (Some(*seed.as_bytes()), Some(pair.public_key().clone()))
        } else {
            (None, None)
        };
        Self {
            x25519_seed,
            x25519_pub,
            pq_seed,
            pq_pub,
        }
    }

    fn static_pair(&self) -> StaticKeyPair {
        StaticKeyPair::from_secret_bytes(self.x25519_seed)
    }

    fn pq_pair(&self) -> Option<PqStaticKeyPair> {
        self.pq_seed
            .map(|seed| PqStaticKeyPair::from_seed(&alpha_core::PqSeed::from_bytes(seed)))
    }

    fn config(&self, role: EndpointRole) -> EndpointConfig {
        let mut config = EndpointConfig::new(role, self.static_pair());
        config.local_pq = self.pq_pair();
        config
    }
}

fn peer_config(keys: &Keys, endpoint: Option<PeerAddr>) -> PeerConfig {
    PeerConfig {
        public_key: keys.x25519_pub,
        psk: None,
        endpoint,
        keepalive_secs: None,
    }
}

/// A client endpoint for `client` that knows `server`, with the server's
/// ML-KEM key set when `server_pq_known`.
fn client_endpoint(
    client: &Keys,
    server: &Keys,
    s_addr: PeerAddr,
    server_pq_known: bool,
) -> Endpoint {
    let mut ep = Endpoint::new(
        client.config(EndpointRole::Initiator),
        vec![peer_config(server, Some(s_addr))],
    );
    if server_pq_known {
        ep.set_peer_pq_public_key(PeerId(0), server.pq_pub.clone());
    }
    ep
}

/// A server endpoint for `server` that knows every client in `clients`,
/// with each client's ML-KEM key set when the flag says so.
fn server_endpoint(server: &Keys, clients: &[(&Keys, bool)]) -> Endpoint {
    let mut ep = Endpoint::new(
        server.config(EndpointRole::Responder),
        clients.iter().map(|(k, _)| peer_config(k, None)).collect(),
    );
    for (idx, (keys, pq_known)) in clients.iter().enumerate() {
        if *pq_known {
            ep.set_peer_pq_public_key(PeerId(idx), keys.pq_pub.clone());
        }
    }
    ep
}

/// A post-quantum client and server that know each other's ML-KEM keys.
fn pq_pair(seed: u64) -> (Endpoint, Endpoint, Keys, Keys, TestRng) {
    let mut rng = TestRng(seed);
    let client = Keys::new(&mut rng, true);
    let server = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let c_ep = client_endpoint(&client, &server, s_addr, true);
    let s_ep = server_endpoint(&server, &[(&client, true)]);
    (c_ep, s_ep, client, server, rng)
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

fn delivered(actions: &[Action]) -> Vec<(PeerId, Vec<u8>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::DeliverIpPacket { peer_id, bytes } => Some((*peer_id, bytes.clone())),
            _ => None,
        })
        .collect()
}

/// Feeds every datagram to `dst` in order and returns all actions.
fn feed(
    dst: &mut Endpoint,
    now: Duration,
    from: PeerAddr,
    datagrams: &[Vec<u8>],
    rng: &mut TestRng,
) -> Vec<Action> {
    let mut out = Vec::new();
    for d in datagrams {
        out.extend(dst.handle_datagram(now, unix_at(now), from, d, rng));
    }
    out
}

/// Type and `msg_id` of a wrapped handshake datagram.
fn describe(obfs: &ObfsKey, bytes: &[u8]) -> (&'static str, Option<u32>) {
    match unwrap_handshake(obfs, bytes).expect("valid wrapper") {
        UnwrappedHandshake::Init(_) => ("init", None),
        UnwrappedHandshake::Resp(_) => ("resp", None),
        UnwrappedHandshake::Init2Part { msg_id, second, .. } => {
            (if second { "init2b" } else { "init2a" }, Some(msg_id))
        }
        UnwrappedHandshake::Resp2Part { msg_id, second, .. } => {
            (if second { "resp2b" } else { "resp2a" }, Some(msg_id))
        }
    }
}

#[test]
fn pq_handshake_uses_two_parts_each_way_and_carries_data() {
    let (mut client, mut server, _, server_keys, mut rng) = pq_pair(1);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);
    let t0 = secs(0);
    assert_eq!(client.peer_is_post_quantum(PeerId(0)), Some(true));
    assert_eq!(server.peer_is_post_quantum(PeerId(0)), Some(true));

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"hi", &mut rng));
    assert_eq!(init.len(), 2, "Init2 goes as two datagrams");
    let msg_id = describe(&obfs, &init[0]).1;
    assert_eq!(describe(&obfs, &init[0]).0, "init2a");
    assert_eq!(describe(&obfs, &init[1]), ("init2b", msg_id));
    for part in &init {
        assert!((MIN_WRAPPED_INIT2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&part.len()));
    }
    let status = client.handshake_status(t0, PeerId(0)).unwrap();
    assert_eq!(status.pending_attempts, 1, "both parts are one attempt");

    // The first part alone gets no answer (`SPEC.md` §6.2.1, §6.6).
    assert!(feed(&mut server, t0, c_addr, &init[..1], &mut rng).is_empty());
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &init[1..], &mut rng));
    assert_eq!(resp.len(), 2, "Resp2 goes as two datagrams");
    assert_eq!(describe(&obfs, &resp[0]), ("resp2a", msg_id));
    assert_eq!(describe(&obfs, &resp[1]), ("resp2b", msg_id));
    for part in &resp {
        assert!((MIN_WRAPPED_RESP2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&part.len()));
    }

    // The client needs both parts, then flushes the queued packet.
    assert!(sent_bytes(&feed(&mut client, t0, s_addr, &resp[..1], &mut rng)).is_empty());
    let data = sent_bytes(&feed(&mut client, t0, s_addr, &resp[1..], &mut rng));
    assert_eq!(data.len(), 1);
    let got = feed(&mut server, t0, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"hi".to_vec())]);

    // And back.
    let back = sent_bytes(&server.send_ip_packet(t0, unix_at(t0), PeerId(0), b"yo", &mut rng));
    let got = feed(&mut client, t0, s_addr, &back, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"yo".to_vec())]);
}

#[test]
fn pq_parts_reordered_and_duplicated_still_complete() {
    let (mut client, mut server, _, _, mut rng) = pq_pair(2);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let t0 = secs(0);

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"x", &mut rng));
    // Second part first, then a duplicate of it, then the first part.
    let order = [init[1].clone(), init[1].clone(), init[0].clone()];
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &order, &mut rng));
    assert_eq!(resp.len(), 2);
    // A duplicate of a completed message is a replay: no second answer.
    assert!(feed(&mut server, t0, c_addr, &init, &mut rng).is_empty());

    let order = [resp[1].clone(), resp[1].clone(), resp[0].clone()];
    let data = sent_bytes(&feed(&mut client, t0, s_addr, &order, &mut rng));
    assert_eq!(data.len(), 1);
    let got = feed(&mut server, t0, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"x".to_vec())]);
    // Late duplicates of Resp2 parts change nothing.
    assert!(sent_bytes(&feed(&mut client, t0, s_addr, &resp, &mut rng)).is_empty());
}

#[test]
fn lost_init2_part_is_retried_with_a_fresh_init2() {
    let (mut client, mut server, _, server_keys, mut rng) = pq_pair(3);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);
    let t0 = secs(0);

    let first = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"z", &mut rng));
    // The second part is lost.
    assert!(feed(&mut server, t0, c_addr, &first[..1], &mut rng).is_empty());

    let t1 = secs(REKEY_TIMEOUT_SECS + 1);
    let retry = sent_bytes(&client.tick(t1, unix_at(t1), &mut rng));
    assert_eq!(retry.len(), 2, "a retry resends both parts");
    let old_id = describe(&obfs, &first[0]).1;
    let new_id = describe(&obfs, &retry[0]).1;
    assert_ne!(old_id, new_id, "a retry uses a new sender_index");
    assert_eq!(describe(&obfs, &retry[0]).0, "init2a");

    let resp = sent_bytes(&feed(&mut server, t1, c_addr, &retry, &mut rng));
    assert_eq!(resp.len(), 2);
    let data = sent_bytes(&feed(&mut client, t1, s_addr, &resp, &mut rng));
    let got = feed(&mut server, t1, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"z".to_vec())]);

    // The stale part of the first attempt has expired: its second part
    // now gets no answer.
    assert!(feed(&mut server, t1, c_addr, &first[1..], &mut rng).is_empty());
}

#[test]
fn lost_resp2_part_is_recovered_by_retry() {
    let (mut client, mut server, _, _, mut rng) = pq_pair(4);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let t0 = secs(0);

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"q", &mut rng));
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &init, &mut rng));
    // Only the first part of Resp2 arrives.
    assert!(sent_bytes(&feed(&mut client, t0, s_addr, &resp[..1], &mut rng)).is_empty());

    let t1 = secs(REKEY_TIMEOUT_SECS + 1);
    let retry = sent_bytes(&client.tick(t1, unix_at(t1), &mut rng));
    assert_eq!(retry.len(), 2);
    let resp2 = sent_bytes(&feed(&mut server, t1, c_addr, &retry, &mut rng));
    assert_eq!(resp2.len(), 2);
    // The late second part of the old Resp2 belongs to no pending handshake.
    assert!(sent_bytes(&feed(&mut client, t1, s_addr, &resp[1..], &mut rng)).is_empty());
    let data = sent_bytes(&feed(&mut client, t1, s_addr, &resp2, &mut rng));
    let got = feed(&mut server, t1, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"q".to_vec())]);
}

#[test]
fn forged_resp2_part_does_not_destroy_pending_handshake() {
    let (mut client, mut server, _, server_keys, mut rng) = pq_pair(5);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);
    let t0 = secs(0);

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"f", &mut rng));
    let msg_id = describe(&obfs, &init[0]).1.unwrap();
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &init, &mut rng));

    // Someone who knows the server's public key (so `obfs_key`) and the
    // msg_id injects a garbage first part ahead of the real one.
    let mut forged = [0u8; RESP2_LEN];
    rng.fill_bytes(&mut forged);
    forged[4..8].copy_from_slice(&msg_id.to_le_bytes());
    let forged_parts = wrap_resp2(&obfs, &forged, &mut rng).unwrap();
    let order = [forged_parts[0].clone(), resp[0].clone(), resp[1].clone()];
    // The first copy wins, the assembled Resp2 fails, nothing is sent.
    assert!(sent_bytes(&feed(&mut client, t0, s_addr, &order, &mut rng)).is_empty());
    let status = client.handshake_status(t0, PeerId(0)).unwrap();
    assert!(!status.has_session);
    assert_eq!(status.pending_attempts, 1, "pending handshake survives");

    // The collected parts were dropped, so the real parts now complete it.
    let data = sent_bytes(&feed(&mut client, t0, s_addr, &resp, &mut rng));
    assert_eq!(data.len(), 1);
    let got = feed(&mut server, t0, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"f".to_vec())]);
}

#[test]
fn server_serves_pq_and_classic_clients_side_by_side() {
    let mut rng = TestRng(6);
    let pq_client = Keys::new(&mut rng, true);
    let classic_client = Keys::new(&mut rng, false);
    let server_keys = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let pq_addr = udp("192.0.2.10:40000");
    let classic_addr = udp("192.0.2.11:40000");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);

    let mut server = server_endpoint(
        &server_keys,
        &[(&pq_client, true), (&classic_client, false)],
    );
    let mut pq = client_endpoint(&pq_client, &server_keys, s_addr, true);
    // A client of version 0.1: no ML-KEM keys at all.
    let mut classic = client_endpoint(&classic_client, &server_keys, s_addr, false);
    assert_eq!(classic.peer_is_post_quantum(PeerId(0)), Some(false));
    assert_eq!(server.peer_is_post_quantum(PeerId(1)), Some(false));
    let t0 = secs(0);

    let init = sent_bytes(&classic.send_ip_packet(t0, unix_at(t0), PeerId(0), b"v1", &mut rng));
    assert_eq!(init.len(), 1);
    assert_eq!(describe(&obfs, &init[0]).0, "init");
    let resp = sent_bytes(&feed(&mut server, t0, classic_addr, &init, &mut rng));
    assert_eq!(resp.len(), 1);
    assert_eq!(describe(&obfs, &resp[0]).0, "resp");
    let data = sent_bytes(&feed(&mut classic, t0, s_addr, &resp, &mut rng));
    let got = feed(&mut server, t0, classic_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(1), b"v1".to_vec())]);

    let init = sent_bytes(&pq.send_ip_packet(t0, unix_at(t0), PeerId(0), b"v2", &mut rng));
    assert_eq!(init.len(), 2);
    let resp = sent_bytes(&feed(&mut server, t0, pq_addr, &init, &mut rng));
    assert_eq!(resp.len(), 2);
    let data = sent_bytes(&feed(&mut pq, t0, s_addr, &resp, &mut rng));
    let got = feed(&mut server, t0, pq_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"v2".to_vec())]);
}

#[test]
fn negative_v1_init_from_client_with_pq_key_is_rejected() {
    let mut rng = TestRng(7);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let c_addr = udp("192.0.2.10:40000");
    // The server has the client's ML-KEM key; the client (or an attacker
    // replaying its X25519 identity) offers v0.1 only.
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let mut downgraded = client_endpoint(&client_keys, &server_keys, s_addr, false);
    let t0 = secs(0);

    let later = unix_at(secs(1));
    let init = sent_bytes(&downgraded.send_ip_packet(t0, later, PeerId(0), b"d", &mut rng));
    assert_eq!(init.len(), 1, "a v0.1 Init");
    assert!(feed(&mut server, t0, c_addr, &init, &mut rng).is_empty());

    // The rejection stored no timestamp: the same client with v0.2 and an
    // older timestamp still gets in (`SPEC.md` §4.7.4: the check comes
    // before the timestamp).
    let mut honest = client_endpoint(&client_keys, &server_keys, s_addr, true);
    let init = sent_bytes(&honest.send_ip_packet(t0, unix_at(t0), PeerId(0), b"h", &mut rng));
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &init, &mut rng));
    assert_eq!(resp.len(), 2);
}

#[test]
fn negative_init2_from_client_without_pq_key_on_server_is_rejected() {
    let mut rng = TestRng(8);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let c_addr = udp("192.0.2.10:40000");
    // The server does not have this client's ML-KEM key.
    let mut server = server_endpoint(&server_keys, &[(&client_keys, false)]);
    let mut client = client_endpoint(&client_keys, &server_keys, s_addr, true);
    let t0 = secs(0);

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"n", &mut rng));
    assert_eq!(init.len(), 2);
    assert!(feed(&mut server, t0, c_addr, &init, &mut rng).is_empty());
}

#[test]
fn negative_server_without_pq_key_drops_init2_parts() {
    let mut rng = TestRng(9);
    let client_keys = Keys::new(&mut rng, true);
    // The client knows an ML-KEM key for the server, but the server runs
    // without one (for example, an old config).
    let server_with_pq = Keys::new(&mut rng, true);
    let server_keys = Keys {
        x25519_seed: server_with_pq.x25519_seed,
        x25519_pub: server_with_pq.x25519_pub,
        pq_seed: None,
        pq_pub: None,
    };
    let s_addr = udp("203.0.113.1:51820");
    let c_addr = udp("192.0.2.10:40000");
    let mut server = server_endpoint(&server_keys, &[(&client_keys, false)]);
    assert_eq!(server.peer_is_post_quantum(PeerId(0)), Some(false));
    let mut client = client_endpoint(&client_keys, &server_with_pq, s_addr, true);
    let t0 = secs(0);

    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"n", &mut rng));
    assert_eq!(init.len(), 2);
    assert!(feed(&mut server, t0, c_addr, &init[..1], &mut rng).is_empty());
    assert_eq!(
        server.timer_deadline(t0),
        None,
        "no assembly entry was made"
    );
    assert!(feed(&mut server, t0, c_addr, &init[1..], &mut rng).is_empty());
}

#[test]
fn pq_client_never_falls_back_to_v1() {
    let mut rng = TestRng(10);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let s_udp = udp("203.0.113.1:51820");
    let s_https = https("203.0.113.1:443");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);
    let mut client = client_endpoint(&client_keys, &server_keys, s_udp, true);

    let t0 = secs(0);
    let mut sent = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"p", &mut rng));
    // Unanswered retries on UDP, then a probe over HTTPS.
    for i in 1..=3u64 {
        let t = secs(i * (REKEY_TIMEOUT_SECS + 1));
        sent.extend(sent_bytes(&client.tick(t, unix_at(t), &mut rng)));
    }
    let t = secs(30);
    sent.extend(sent_bytes(&client.start_handshake_via(
        t,
        unix_at(t),
        PeerId(0),
        s_https,
        &mut rng,
    )));
    assert_eq!(sent.len(), 10, "five attempts, two parts each");
    for (i, bytes) in sent.iter().enumerate() {
        let kind = describe(&obfs, bytes).0;
        let expected = if i % 2 == 0 { "init2a" } else { "init2b" };
        assert_eq!(kind, expected);
    }
}

#[test]
fn v1_resp_does_not_complete_a_v2_handshake() {
    // A v0.1 server answers a classic client; its Resp shown to a PQ client
    // with the same server key must not complete anything.
    let mut rng = TestRng(11);
    let server_keys = Keys::new(&mut rng, true);
    let client_keys = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let c_addr = udp("192.0.2.10:40000");

    let mut server = server_endpoint(&server_keys, &[(&client_keys, false)]);
    let mut classic = client_endpoint(&client_keys, &server_keys, s_addr, false);
    let mut pq = client_endpoint(&client_keys, &server_keys, s_addr, true);
    let t0 = secs(0);

    let v1_init = sent_bytes(&classic.send_ip_packet(t0, unix_at(t0), PeerId(0), b"a", &mut rng));
    let v1_resp = sent_bytes(&feed(&mut server, t0, c_addr, &v1_init, &mut rng));
    assert_eq!(v1_resp.len(), 1);

    let _ = pq.send_ip_packet(t0, unix_at(t0), PeerId(0), b"b", &mut rng);
    assert!(sent_bytes(&feed(&mut pq, t0, s_addr, &v1_resp, &mut rng)).is_empty());
    let status = pq.handshake_status(t0, PeerId(0)).unwrap();
    assert!(!status.has_session);
    assert_eq!(status.pending_attempts, 1);
}

#[test]
fn wrong_role_parts_are_dropped() {
    let (mut client, mut server, _, _, mut rng) = pq_pair(12);
    let c_addr = udp("192.0.2.10:40000");
    let s_addr = udp("203.0.113.1:51820");
    let t0 = secs(0);
    let init = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"r", &mut rng));
    // A client never accepts Init2 parts.
    assert!(feed(&mut client, t0, s_addr, &init, &mut rng).is_empty());
    let resp = sent_bytes(&feed(&mut server, t0, c_addr, &init, &mut rng));
    // A server never accepts Resp2 parts.
    assert!(feed(&mut server, t0, c_addr, &resp, &mut rng).is_empty());
}

/// Builds a wrapped `Init2` from `client` to `server` with `sender_index`
/// and timestamp `ts`, as an attacker holding the client's keys could.
fn craft_init2(
    client: &Keys,
    server: &Keys,
    sender_index: u32,
    ts: Tai64n,
    rng: &mut TestRng,
) -> [Vec<u8>; 2] {
    let (_, msg) = Initiator2::initiate(
        &client.static_pair(),
        server.x25519_pub,
        server.pq_pub.as_ref().unwrap(),
        None::<PresharedKey>,
        sender_index,
        ts,
        rng,
    )
    .unwrap();
    wrap_init2(&derive_obfs_key(&server.x25519_pub), &msg, rng).unwrap()
}

#[test]
fn init2_rate_limit_counts_assembled_messages() {
    let mut rng = TestRng(13);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let c_addr = udp("192.0.2.10:40000");
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let t0 = secs(0);

    let mut answered = 0usize;
    for i in 0..(HANDSHAKE_RATE_LIMIT_PER_IP * 3) {
        let ts = Tai64n::from_unix(1_700_000_000, i + 1).unwrap();
        let parts = craft_init2(&client_keys, &server_keys, i + 1, ts, &mut rng);
        // A lone first part never spends a token.
        assert!(feed(&mut server, t0, c_addr, &parts[..1], &mut rng).is_empty());
        if !sent_bytes(&feed(&mut server, t0, c_addr, &parts[1..], &mut rng)).is_empty() {
            answered += 1;
        }
    }
    assert_eq!(answered, HANDSHAKE_RATE_LIMIT_PER_IP as usize);
}

#[test]
fn assembly_table_is_bounded_per_ip_and_in_time() {
    let mut rng = TestRng(14);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let ip_a_port1 = udp("192.0.2.10:40000");
    let t0 = secs(0);

    // MAX_PART_ASSEMBLIES_PER_IP + 1 first parts from one IP (any port or
    // transport): the oldest is evicted.
    let total = MAX_PART_ASSEMBLIES_PER_IP + 1;
    let mut msgs = Vec::new();
    for i in 0..total {
        let ts = Tai64n::from_unix(1_700_000_000, u32::try_from(i).unwrap() + 1).unwrap();
        let sender = u32::try_from(i).unwrap() + 100;
        let parts = craft_init2(&client_keys, &server_keys, sender, ts, &mut rng);
        let from = if i % 2 == 0 {
            ip_a_port1
        } else {
            https("192.0.2.10:443")
        };
        assert!(feed(&mut server, t0, from, &parts[..1], &mut rng).is_empty());
        msgs.push((from, parts));
    }
    let deadline = server.timer_deadline(t0).expect("assembly timer");
    assert_eq!(deadline, secs(HANDSHAKE_PART_TIMEOUT_SECS));

    // The evicted (oldest) message cannot complete.
    let (from, parts) = &msgs[0];
    assert!(feed(&mut server, t0, *from, &parts[1..], &mut rng).is_empty());
    // A part that reaches the server after the timeout cannot complete.
    let late = secs(HANDSHAKE_PART_TIMEOUT_SECS);
    let (from, parts) = &msgs[1];
    assert!(feed(&mut server, late, *from, &parts[1..], &mut rng).is_empty());

    // Within the timeout, the newest message still completes.
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let ts = Tai64n::from_unix(1_700_000_100, 0).unwrap();
    let parts = craft_init2(&client_keys, &server_keys, 7, ts, &mut rng);
    assert!(feed(&mut server, t0, ip_a_port1, &parts[..1], &mut rng).is_empty());
    let just_in_time = secs(HANDSHAKE_PART_TIMEOUT_SECS) - Duration::from_millis(1);
    let resp = sent_bytes(&feed(
        &mut server,
        just_in_time,
        ip_a_port1,
        &parts[1..],
        &mut rng,
    ));
    assert_eq!(resp.len(), 2);

    // Parts of one message from two addresses never mix.
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let ts = Tai64n::from_unix(1_700_000_200, 0).unwrap();
    let parts = craft_init2(&client_keys, &server_keys, 8, ts, &mut rng);
    assert!(feed(&mut server, t0, ip_a_port1, &parts[..1], &mut rng).is_empty());
    assert!(feed(&mut server, t0, udp("192.0.2.99:1"), &parts[1..], &mut rng).is_empty());
}

#[test]
fn assembly_entries_expire_on_tick() {
    let mut rng = TestRng(15);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let c_addr = udp("192.0.2.10:40000");
    let t0 = secs(0);
    let ts = Tai64n::from_unix(1_700_000_000, 1).unwrap();
    let parts = craft_init2(&client_keys, &server_keys, 1, ts, &mut rng);
    assert!(feed(&mut server, t0, c_addr, &parts[..1], &mut rng).is_empty());
    assert_eq!(
        server.timer_deadline(t0),
        Some(secs(HANDSHAKE_PART_TIMEOUT_SECS))
    );
    let t = secs(HANDSHAKE_PART_TIMEOUT_SECS);
    // A slow send must still schedule the endpoint-wide assembly timeout.
    let Err(actions) = server.prepare_send(t0, unix_at(t0), PeerId(0), &[b"a", b"b"], &mut rng)
    else {
        panic!("no confirmed session");
    };
    assert_eq!(actions, vec![Action::ScheduleTick { at: t }; 2]);
    assert!(sent_bytes(&server.tick(t, unix_at(t), &mut rng)).is_empty());
    assert_eq!(server.timer_deadline(t), None, "the entry is gone");
}

#[test]
fn setting_a_pq_key_switches_the_next_handshake_to_v2() {
    let mut rng = TestRng(16);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let s_addr = udp("203.0.113.1:51820");
    let obfs = derive_obfs_key(&server_keys.x25519_pub);
    let mut client = client_endpoint(&client_keys, &server_keys, s_addr, false);
    let t0 = secs(0);

    let v1 = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"s", &mut rng));
    assert_eq!(describe(&obfs, &v1[0]).0, "init");
    client.set_peer_pq_public_key(PeerId(0), server_keys.pq_pub.clone());
    let status = client.handshake_status(t0, PeerId(0)).unwrap();
    assert_eq!(status.pending_attempts, 0, "the v0.1 attempt is dropped");
    let v2 = sent_bytes(&client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"s", &mut rng));
    assert_eq!(v2.len(), 2);
    assert_eq!(describe(&obfs, &v2[0]).0, "init2a");
    // Unknown peers are ignored.
    client.set_peer_pq_public_key(PeerId(5), None);
    assert_eq!(client.peer_is_post_quantum(PeerId(5)), None);
}

#[test]
fn pq_handshake_over_https_transport() {
    let mut rng = TestRng(17);
    let client_keys = Keys::new(&mut rng, true);
    let server_keys = Keys::new(&mut rng, true);
    let s_addr = https("203.0.113.1:443");
    let c_addr = https("192.0.2.10:40000");
    let mut client = client_endpoint(&client_keys, &server_keys, s_addr, true);
    let mut server = server_endpoint(&server_keys, &[(&client_keys, true)]);
    let t0 = secs(0);

    let init = client.send_ip_packet(t0, unix_at(t0), PeerId(0), b"w", &mut rng);
    for a in &init {
        if let Action::SendDatagram { addr, .. } = a {
            assert_eq!(*addr, s_addr, "both parts on the same transport");
        }
    }
    let resp = server.handle_datagram(t0, unix_at(t0), c_addr, &sent_bytes(&init)[0], &mut rng);
    assert!(resp.is_empty());
    let resp = server.handle_datagram(t0, unix_at(t0), c_addr, &sent_bytes(&init)[1], &mut rng);
    for a in &resp {
        if let Action::SendDatagram { addr, .. } = a {
            assert_eq!(*addr, c_addr);
        }
    }
    let data = sent_bytes(&feed(&mut client, t0, s_addr, &sent_bytes(&resp), &mut rng));
    let got = feed(&mut server, t0, c_addr, &data, &mut rng);
    assert_eq!(delivered(&got), vec![(PeerId(0), b"w".to_vec())]);
}
#[test]
fn managed_slots_preserve_an_unrelated_session_and_revoke_the_old_credential() {
    use alpha_core::endpoint::ResponderPeer;
    let (mut client, mut server, keys, server_keys, mut rng) = pq_pair(123);
    let entry = |k: &Keys| {
        Some(ResponderPeer {
            public_key: k.x25519_pub,
            pq_public_key: k.pq_pub.clone().unwrap(),
        })
    };
    let other = Keys::new(&mut rng, true);
    let c = udp("192.0.2.10:40000");
    let s = udp("203.0.113.1:51820");
    let now = secs(1);
    let init = sent_bytes(&client.send_ip_packet(now, unix_at(now), PeerId(0), b"one", &mut rng));
    let resp = sent_bytes(&feed(&mut server, now, c, &init, &mut rng));
    let data = sent_bytes(&feed(&mut client, now, s, &resp, &mut rng));
    assert_eq!(
        delivered(&feed(&mut server, now, c, &data, &mut rng)).len(),
        1
    );
    assert!(!client.replace_responder_peers(vec![entry(&other)]));
    assert!(server.replace_responder_peers(vec![entry(&keys), None, entry(&other)]));
    assert!(!server.replace_responder_peers(vec![entry(&other), entry(&other)]));
    assert_eq!(server.peer_addr(PeerId(0)), Some(c));
    assert!(delivered(&feed(&mut server, now, c, &data, &mut rng)).is_empty());
    let send = |client: &mut Endpoint, rng: &mut TestRng| {
        sent_bytes(&client.send_ip_packet(now, unix_at(now), PeerId(0), b"two", rng))
    };
    let data = send(&mut client, &mut rng);
    assert_eq!(
        delivered(&feed(&mut server, now, c, &data, &mut rng)).len(),
        1
    );
    let pending = send(&mut client, &mut rng);
    assert!(server.replace_responder_peers(vec![None, None, entry(&other)]));
    assert!(server.peer_addr(PeerId(0)).is_none());
    assert!(delivered(&feed(&mut server, now, c, &pending, &mut rng)).is_empty());
    let mut previous = client_endpoint(&keys, &server_keys, s, true);
    let later = secs(2);
    let retired =
        sent_bytes(&previous.send_ip_packet(later, unix_at(later), PeerId(0), b"old", &mut rng));
    assert!(sent_bytes(&feed(&mut server, later, c, &retired, &mut rng)).is_empty());
}

#[test]
fn replacing_only_a_managed_pq_key_clears_the_old_slot() {
    use alpha_core::endpoint::ResponderPeer;
    let (_, mut server, keys, _, mut rng) = pq_pair(901);
    let changed = Keys::new(&mut rng, true);
    server.set_peer_addr(PeerId(0), udp("192.0.2.12:40123"));
    assert!(server.replace_responder_peers(vec![Some(ResponderPeer {
        public_key: keys.x25519_pub,
        pq_public_key: changed.pq_pub.unwrap(),
    })]));
    assert!(server.peer_addr(PeerId(0)).is_none());
}
