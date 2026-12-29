use super::*;
use alpha_cli::config::parse_and_validate_config;
use alpha_core::{
    constants::REJECT_AFTER_SECS, EndpointConfig, EndpointRole, PeerConfig, StaticKeyPair,
};
use base64::{engine::general_purpose::STANDARD, Engine};

// A minimum IPv4/UDP datagram between the two test addresses.
pub(crate) const PACKET: [u8; 28] = [
    69, 0, 0, 28, 0, 0, 64, 0, 64, 17, 38, 21, 10, 92, 0, 2, 10, 93, 0, 2, 24, 43, 24, 44, 0, 8, 0,
    0,
];

fn wall(now: Duration) -> Tai64n {
    Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).unwrap()
}

pub(crate) fn hosts() -> (Bridge, Endpoint, Endpoint) {
    let pair = |subnet, listener| {
        let client = StaticKeyPair::generate(&mut OsRng);
        let server = StaticKeyPair::generate(&mut OsRng);
        let config = parse_and_validate_config(&format!(
            r#"
            [interface]
            private_key_file = "{subnet}.key"
            address = ["10.{subnet}.0.1/24"]
            listen_port = 51821
            [[peer]]
            public_key = "{}"
            allowed_ips = ["10.{subnet}.0.2/32"]
            {listener}
            "#,
            STANDARD.encode(client.public_bytes())
        ))
        .unwrap();
        let endpoint = |role, key, remote| {
            Endpoint::new(
                EndpointConfig::new(role, key),
                vec![PeerConfig {
                    public_key: remote,
                    psk: None,
                    keepalive_secs: None,
                    endpoint: None,
                }],
            )
        };
        let server_public = server.public_bytes();
        let client_public = client.public_bytes();
        (
            config,
            endpoint(EndpointRole::Responder, server, client_public),
            endpoint(EndpointRole::Initiator, client, server_public),
        )
    };
    let (incoming, udp, router) = pair(92, "");
    let (outgoing, https, exit) = pair(
        93,
        r#"[https]
        listen = "[2001:db8::1]:18443"
        cert_file = "cert.pem"
        key_file = "key.pem""#,
    );
    let policy = Policy::new(&incoming, &outgoing).unwrap();
    (Bridge::new(udp, https, policy), router, exit)
}

fn remote(udp: bool) -> PeerAddr {
    if udp {
        PeerAddr::Udp("192.0.2.5:4567".parse().unwrap())
    } else {
        PeerAddr::Https("[2001:db8::2]:4567".parse().unwrap())
    }
}

pub(crate) fn sent(actions: Vec<Action>) -> Frame {
    actions
        .into_iter()
        .find_map(|action| match action {
            Action::SendDatagram { addr, bytes } => Some((addr.socket_addr(), bytes)),
            _ => None,
        })
        .expect("expected an encrypted datagram")
}

// Return the client's first keepalive without delivering it, so tests can
// distinguish a completed handshake at the client from responder confirmation.
fn handshake(bridge: &mut Bridge, client: &mut Endpoint, udp: bool, now: Duration) -> Frame {
    let src = remote(udp);
    let init = client.start_handshake_via(now, wall(now), PeerId(0), src, &mut OsRng);
    let result = bridge.forward(udp, &mut [sent(init)], now, wall(now));
    assert_eq!(result.touched, (!udp).then(|| src.socket_addr()));
    let (_, response) = sent(result.control);
    sent(client.handle_datagram(now, wall(now), src, &response, &mut OsRng))
}

fn connect(bridge: &mut Bridge, client: &mut Endpoint, udp: bool, now: Duration) {
    let first = handshake(bridge, client, udp, now);
    let result = bridge.forward(udp, &mut [first], now, wall(now));
    assert_eq!(result.count, 0);
    assert_eq!(result.touched, (!udp).then(|| remote(udp).socket_addr()));
}

#[test]
fn forwards_only_valid_packets_in_order_over_the_opposite_session() {
    let (mut bridge, mut router, mut exit) = hosts();
    let now = Duration::ZERO;
    connect(&mut bridge, &mut router, true, now);
    connect(&mut bridge, &mut exit, false, now);
    for udp in [true, false] {
        let (source, target) = if udp {
            (&mut router, &mut exit)
        } else {
            (&mut exit, &mut router)
        };
        let mut packet = PACKET;
        if !udp {
            packet.swap(13, 17);
        }
        let mut encrypt = |bytes: &[u8]| {
            sent(source.send_ip_packet(now, wall(now), PeerId(0), bytes, &mut OsRng))
        };
        let first = encrypt(&packet);
        let mut damaged = encrypt(&packet);
        *damaged.1.last_mut().unwrap() ^= 1;
        let mut wrong = packet;
        wrong.swap(13, 17);
        packet[21] += 1;
        let mut frames = [
            first.clone(),
            damaged,
            first,
            encrypt(&wrong),
            encrypt(&packet),
        ];
        let sent = bridge.forward(udp, &mut frames, now, wall(now));
        assert_eq!(sent.target, Some(remote(!udp)));
        assert_eq!(sent.count, 2);
        assert!(sent.control.is_empty());
        for ((_, bytes), port) in frames.iter().take(sent.count).zip([43, 44]) {
            let actions = target.handle_datagram(now, wall(now), remote(!udp), bytes, &mut OsRng);
            assert!(actions.iter().any(|action| matches!(action,
                Action::DeliverIpPacket {bytes, ..} if bytes[8] == 63 && bytes[21] == port
            )));
        }
        assert!(frames[sent.count..]
            .iter()
            .all(|(_, bytes)| bytes.iter().all(|&x| x == 0)));
    }
}

#[test]
fn no_transit_before_confirmation_or_after_expiry_and_no_replay_refresh() {
    let (mut bridge, mut router, mut exit) = hosts();
    let now = Duration::ZERO;
    connect(&mut bridge, &mut router, true, now);
    let first = handshake(&mut bridge, &mut exit, false, now);
    let mut data = [sent(router.send_ip_packet(
        now,
        wall(now),
        PeerId(0),
        &PACKET,
        &mut OsRng,
    ))];
    let result = bridge.forward(true, &mut data, now, wall(now));
    assert_eq!(result.count, 0);
    assert!(result
        .control
        .iter()
        .all(|a| !matches!(a, Action::SendDatagram { .. })));
    assert!(data[0].1.is_empty());
    let confirmed = bridge.forward(false, &mut [first.clone()], now, wall(now));
    assert!(confirmed.touched.is_some());
    assert!(confirmed.control.is_empty());
    let replay = bridge.forward(false, &mut [first], now, wall(now));
    assert!(replay.touched.is_none());

    let later = Duration::from_secs(REJECT_AFTER_SECS + 1);
    assert_eq!(bridge.wake_after(later), Duration::ZERO);
    bridge.tick(later, wall(later));
    assert_eq!(bridge.wake_after(later), Duration::from_secs(1));
    connect(&mut bridge, &mut router, true, later);
    let mut data = [sent(router.send_ip_packet(
        later,
        wall(later),
        PeerId(0),
        &PACKET,
        &mut OsRng,
    ))];
    let result = bridge.forward(true, &mut data, later, wall(later));
    assert_eq!(result.count, 0);
    assert!(data[0].1.is_empty());
    connect(&mut bridge, &mut exit, false, later);
    let mut data = [sent(router.send_ip_packet(
        later,
        wall(later),
        PeerId(0),
        &PACKET,
        &mut OsRng,
    ))];
    assert_eq!(bridge.forward(true, &mut data, later, wall(later)).count, 1);
}
