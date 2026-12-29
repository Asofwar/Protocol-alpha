use super::*;

use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket as StdUdpSocket};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use crate::clock::tests::Sleeper;
use crate::config::parse_and_validate_config;
use crate::journal::{HttpsFailure, Journal};

#[cfg(target_os = "linux")]
#[test]
fn pin_routable_https_answers_before_installing_routes() {
    let v4 = "192.0.2.9:443".parse().unwrap();
    let v6 = "[2001:db8::9]:443".parse().unwrap();
    let answers = vec![v4, v6];
    assert_eq!(
        select_https_addresses(answers.clone(), |addr| addr.is_ipv4()),
        [v4]
    );
    assert_eq!(
        select_https_addresses(answers.clone(), |addr| addr.is_ipv6()),
        [v6]
    );
    // Keep the pinned addresses for retry while the uplink is still down.
    assert_eq!(select_https_addresses(answers.clone(), |_| false), answers);
    assert_eq!(select_https_addresses(answers.clone(), |_| true), answers);
}

/// Test-only static keys (`CLAUDE.md` §6.11).
pub(super) const CLIENT_KEY: [u8; 32] = [0x51; 32];
pub(super) const SERVER_KEY: [u8; 32] = [0x52; 32];
const TEST_PSK: [u8; 32] = [0x53; 32];

const WAIT: Duration = Duration::from_secs(15);

pub(super) fn public_b64(secret: [u8; 32]) -> String {
    STANDARD.encode(StaticKeyPair::from_secret_bytes(secret).public_bytes())
}

/// A TUN device made of two channels: the test writes what the "system"
/// sends into the tunnel and reads what the tunnel delivers.
struct ChannelTun {
    from_system: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    to_system: mpsc::Sender<Vec<u8>>,
    clean_on_disconnect: AtomicBool,
}

struct TunEnds {
    send: mpsc::Sender<Vec<u8>>,
    recv: mpsc::Receiver<Vec<u8>>,
}

fn channel_tun() -> (Arc<ChannelTun>, TunEnds) {
    let (send, from_system) = mpsc::channel(64);
    let (to_system, recv) = mpsc::channel(64);
    let tun = ChannelTun {
        from_system: AsyncMutex::new(from_system),
        to_system,
        clean_on_disconnect: AtomicBool::new(false),
    };
    (Arc::new(tun), TunEnds { send, recv })
}

impl TunIo for ChannelTun {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self.from_system.lock().await.recv().await.ok_or_else(|| {
            self.clean_on_disconnect
                .store(buf.iter().all(|&b| b == 0), Ordering::Relaxed);
            io::Error::from(io::ErrorKind::BrokenPipe)
        })?;
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Ok(len)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.to_system
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(packet.len())
    }
}

/// A minimal IPv4/UDP packet with a correct total length.
pub(super) fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&4000u16.to_be_bytes());
    p[22..24].copy_from_slice(&4001u16.to_be_bytes());
    p[24..26].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// Whether this host has IPv6 on loopback (`::1`). Some containers have no
/// IPv6 at all; the CI runners have it, so there (`CI` set) a missing `::1`
/// fails the test instead of skipping its IPv6 part.
pub(super) fn ipv6_loopback_available() -> bool {
    match StdUdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(_) => true,
        Err(err) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "no IPv6 loopback in CI: {err}"
            );
            eprintln!("no IPv6 loopback here ({err}), IPv6 part not run");
            false
        }
    }
}

/// Valid for the config parser. The listening socket requests a port from
/// the OS before a client is given its destination.
pub(super) const TEST_LISTEN_PORT: u16 = 51820;

/// A temporary socket would leave the port up for grabs between its drop
/// and the server's bind. Wait for the actual server to own it instead.
pub(super) async fn start_on_ephemeral_port<T>(
    mut setup: TunnelSetup,
    start: impl FnOnce(TunnelSetup) -> T,
) -> (T, u16) {
    let (bound, ready) = tokio::sync::oneshot::channel();
    setup.bind.set_port(0);
    setup.bound_port = Some(bound);
    let server = start(setup);
    let port = timeout(WAIT, ready)
        .await
        .expect("server did not bind in time")
        .expect("server stopped before bind");
    (server, port)
}

async fn spawn_server(
    setup: TunnelSetup,
    tun: Arc<ChannelTun>,
    control: Arc<Control>,
) -> (Running, u16) {
    start_on_ephemeral_port(setup, |setup| spawn(setup, tun, control)).await
}

#[tokio::test]
async fn concurrent_servers_report_their_own_bound_ports() {
    let (tun_a, _ends_a) = channel_tun();
    let (tun_b, _ends_b) = channel_tun();
    let a = Control::new();
    let b = Control::new();
    let ((first, port_a), (second, port_b)) = tokio::join!(
        spawn_server(server_setup(TEST_LISTEN_PORT, false), tun_a, Arc::clone(&a)),
        spawn_server(server_setup(TEST_LISTEN_PORT, true), tun_b, Arc::clone(&b)),
    );
    assert_ne!(port_a, port_b);
    for port in [port_a, port_b] {
        assert_ne!(port, 0);
        assert!(StdUdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    }
    a.stop();
    b.stop();
    assert_eq!(timeout(WAIT, first).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, second).await.unwrap().unwrap(), Ok(()));
}

pub(super) fn server_setup(port: u16, psk: bool) -> TunnelSetup {
    let psk_line = if psk { "psk_file = \"/unused\"\n" } else { "" };
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\nlisten_port = {port}\naddress = [\"10.77.0.1/24\"]\n\n\
         [[peer]]\npublic_key = \"{client}\"\n{psk_line}allowed_ips = [\"10.77.0.2/32\"]\n",
        client = public_b64(CLIENT_KEY),
    ))
    .unwrap();
    let psks = vec![psk.then(|| PresharedKey::from_bytes(TEST_PSK))];
    TunnelSetup::from_config(&config, StaticKeyPair::from_secret_bytes(SERVER_KEY), psks)
        .unwrap()
        .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

pub(super) fn client_setup(port: u16, psk: bool) -> TunnelSetup {
    let psk_line = if psk { "psk_file = \"/unused\"\n" } else { "" };
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{server}\"\n{psk_line}endpoint = \"127.0.0.1:{port}\"\n\
         allowed_ips = [\"10.77.0.0/24\"]\nkeepalive = 5\n",
        server = public_b64(SERVER_KEY),
    ))
    .unwrap();
    let psks = vec![psk.then(|| PresharedKey::from_bytes(TEST_PSK))];
    TunnelSetup::from_config(&config, StaticKeyPair::from_secret_bytes(CLIENT_KEY), psks)
        .unwrap()
        .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

type Running = tokio::task::JoinHandle<Result<(), String>>;

fn spawn(setup: TunnelSetup, tun: Arc<ChannelTun>, control: Arc<Control>) -> Running {
    tokio::spawn(async move { run(setup, &*tun, &control).await.map_err(|e| e.to_string()) })
}

async fn next_packet(ends: &mut TunEnds) -> Vec<u8> {
    timeout(WAIT, ends.recv.recv())
        .await
        .expect("no packet through the tunnel")
        .expect("tunnel closed")
}

async fn next_event(events: &mut broadcast::Receiver<TunnelEvent>) -> TunnelEvent {
    timeout(WAIT, events.recv())
        .await
        .expect("no event")
        .expect("events closed")
}

#[tokio::test]
async fn tx_excludes_packets_waiting_for_a_session() {
    let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let setup = client_setup(listener.local_addr().unwrap().port(), false);
    let (tun, ends) = channel_tun();
    let control = Control::new();
    let client = spawn(setup, tun, Arc::clone(&control));
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"local-counter-control",
    );
    ends.send.send(packet).await.unwrap();
    // The Init proves the TUN packet was read. No Resp means it stays queued.
    timeout(
        WAIT,
        listener.recv_from(&mut [0; alpha_core::constants::MAX_HANDSHAKE_PAYLOAD]),
    )
    .await
    .unwrap()
    .unwrap();
    control.stop();
    timeout(WAIT, client).await.unwrap().unwrap().unwrap();
    assert_eq!(control.stats().tx_bytes, 0);
}

pub(super) fn https_test_queue(
    remote: SocketAddr,
) -> (Arc<HttpsClient>, mpsc::Receiver<bytes::Bytes>) {
    let peer = peer(&format!("https_endpoint = \"{remote}\""));
    let settings = https_client_settings(&peer, &SERVER_PUB).unwrap().unwrap();
    let (inbound, _) = std::sync::mpsc::sync_channel(1);
    let client = start_client_with_journal(settings, inbound, None);
    let (tx, rx) = mpsc::channel(1);
    client.set_test_queue(remote, tx);
    (client, rx)
}

#[tokio::test]
async fn tx_excludes_rejected_messages_and_counts_a_retry_once() {
    let remote = "127.0.0.1:443".parse().unwrap();
    let (https, mut queue) = https_test_queue(remote);
    let setup = client_setup(51820, false);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun, _ends) = channel_tun();
    let control = Control::new();
    let out = Outputs {
        udp: &udp,
        udp_v6: false,
        https: Some(&https),
        tun: &*tun,
        routing: &setup.routing,
        control: &control,
    };
    let datagram = |addr, n| {
        (
            Action::SendDatagram {
                addr,
                bytes: vec![0; 128],
            },
            n,
        )
    };
    let addr = PeerAddr::Https(remote);
    let mut next = Instant::now();
    let actions = vec![
        datagram(addr, 31),
        datagram(addr, 42),                                        // queue full
        datagram(PeerAddr::Udp("[::1]:443".parse().unwrap()), 53), // IPv4 socket
    ];
    out.dispatch(actions, &setup.clock, &mut next).await;
    assert_eq!(control.stats().tx_bytes, 31);
    queue.try_recv().unwrap();
    out.dispatch(vec![datagram(addr, 42)], &setup.clock, &mut next)
        .await;
    assert_eq!(control.stats().tx_bytes, 31 + 42);
}

#[tokio::test]
async fn packets_cross_a_loopback_tunnel_both_ways() {
    for psk in [false, true] {
        let (server_tun, mut server_ends) = channel_tun();
        let (client_tun, mut client_ends) = channel_tun();
        let server_ctl = Control::new();
        let client_ctl = Control::new();
        let mut events = client_ctl.subscribe();
        let (server, port) = spawn_server(
            server_setup(TEST_LISTEN_PORT, psk),
            server_tun,
            Arc::clone(&server_ctl),
        )
        .await;
        let client = spawn(client_setup(port, psk), client_tun, Arc::clone(&client_ctl));

        assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);

        let up = ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            b"ping",
        );
        client_ends.send.send(up.clone()).await.unwrap();
        assert_eq!(next_packet(&mut server_ends).await, up);

        let down = ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(10, 77, 0, 2),
            b"pong!",
        );
        server_ends.send.send(down.clone()).await.unwrap();
        assert_eq!(next_packet(&mut client_ends).await, down);

        assert_eq!(
            next_event(&mut events).await,
            TunnelEvent::Up {
                transport: Transport::Udp
            }
        );
        let stats = client_ctl.stats();
        assert_eq!(stats.tx_bytes, up.len() as u64);
        assert_eq!(stats.rx_bytes, down.len() as u64);
        assert_eq!(stats.transport, Some(Transport::Udp));
        assert_eq!(stats.endpoint, Some(format!("udp://127.0.0.1:{port}")));
        assert!(stats.last_handshake.is_some());
        assert_eq!(server_ctl.stats().rx_bytes, up.len() as u64);

        client_ctl.stop();
        server_ctl.stop();
        assert_eq!(
            next_event(&mut events).await,
            TunnelEvent::Stopped { error: None }
        );
        assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
        assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    }
}

/// The same promise as in the loop on OS threads
/// (`threads::tests::first_packet_after_a_long_sleep_arrives_at_once`).
#[tokio::test]
async fn first_packet_after_a_long_sleep_arrives_at_once() {
    let sleeper = Sleeper::default();
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, false),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let mut setup = client_setup(port, false);
    setup.clock = sleeper.clock();
    let client = spawn(setup, client_tun, Arc::clone(&client_ctl));
    let packet = |payload: &[u8]| {
        ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            payload,
        )
    };
    let before = packet(b"before sleep");
    client_ends.send.send(before.clone()).await.unwrap();
    assert_eq!(next_packet(&mut server_ends).await, before);

    server_ctl.stop();
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    let (server_tun, mut server_ends) = channel_tun();
    let server_ctl = Control::new();
    let server = spawn(
        server_setup(port, false),
        server_tun,
        Arc::clone(&server_ctl),
    );
    sleeper.sleep_secs(600);

    let after = packet(b"after sleep");
    client_ends.send.send(after.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(8), server_ends.recv.recv())
        .await
        .expect("the client kept the session it had before the sleep");
    assert_eq!(got, Some(after));

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

/// The same promise as in the loop on OS threads
/// (`threads::tests::network_change_shakes_hands_again_at_once`).
#[tokio::test]
async fn network_change_shakes_hands_again_at_once() {
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, false),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let client = spawn(
        client_setup(port, false),
        client_tun,
        Arc::clone(&client_ctl),
    );
    let packet = |payload: &[u8]| {
        ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            payload,
        )
    };
    let before = packet(b"at home");
    client_ends.send.send(before.clone()).await.unwrap();
    assert_eq!(next_packet(&mut server_ends).await, before);

    server_ctl.stop();
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    let (server_tun, mut server_ends) = channel_tun();
    let server_ctl = Control::new();
    let server = spawn(
        server_setup(port, false),
        server_tun,
        Arc::clone(&server_ctl),
    );
    client_ctl.network_changed();
    let after = packet(b"in the cafe");
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        client_ends.send.send(after.clone()).await.unwrap();
        match timeout(Duration::from_millis(200), server_ends.recv.recv()).await {
            Ok(got) => {
                assert_eq!(got, Some(after));
                break;
            }
            Err(_) => assert!(Instant::now() < deadline, "the client kept the old session"),
        }
    }

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

#[test]
fn negative_an_idle_tunnel_sends_nothing_after_a_network_change() {
    let mut setup = client_setup(1, false);
    let actions = handshake_after_move(
        &mut setup.endpoint,
        PeerId(0),
        Duration::from_secs(1),
        current_tai64n().unwrap(),
    );
    assert!(actions.is_empty());
}

#[test]
fn a_tunnel_is_stalled_while_two_inits_have_no_answer() {
    let control = Control::new();
    let mut tracker = StatusTracker::new(Some(PeerId(0)));
    let mut observe = |pending_attempts| {
        let status = HandshakeStatus {
            has_session: false,
            session_started_at: None,
            pending_attempts,
            pending_via: None,
        };
        let now = Duration::from_secs(1);
        tracker.observe(Some(status), None, now, SystemTime::now(), &control);
        control.is_stalled()
    };
    assert!(!observe(0));
    assert!(!observe(1), "one Init may simply be lost");
    assert!(observe(2));
    assert!(!observe(0));
}

/// `auto` starts with UDP (`SPEC.md` §12.8), so a name that does not
/// resolve must not keep the tunnel down (`ROADMAP.md` T-24.7).
#[tokio::test]
async fn auto_starts_over_udp_without_an_address_of_the_https_server() {
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let (server_ctl, (client_ctl, journal)) = (Control::new(), with_journal());
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, false),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    // Longer than a DNS label may be: the lookup fails without a question
    // to the network.
    let host = format!("{}.invalid", "x".repeat(64));
    let config = |transport: &str| {
        let mut config = parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
             [[peer]]\npublic_key = \"{server}\"\nendpoint = \"127.0.0.1:{port}\"\n\
             https_endpoint = \"vpn.example.invalid\"\ntransport = \"{transport}\"\n\
             allowed_ips = [\"10.77.0.0/24\"]\n",
            server = public_b64(SERVER_KEY),
        ))
        .unwrap();
        config.peers[0].https_endpoint.as_mut().unwrap().host = host.clone();
        config
    };
    let setup = |transport| {
        let keys = StaticKeyPair::from_secret_bytes(CLIENT_KEY);
        TunnelSetup::from_config(&config(transport), keys, vec![None])
    };
    let mut client_setup = setup("auto").expect("auto needs no HTTPS address to start");
    assert_eq!(client_setup.server_addrs(), [IpAddr::from([127, 0, 0, 1])]);
    let late = client_setup.late_https_addrs().expect("the name is open");
    assert_eq!(late.host, host);

    let client = spawn(client_setup, client_tun, Arc::clone(&client_ctl));
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"over UDP",
    );
    client_ends.send.send(packet.clone()).await.unwrap();
    assert_eq!(next_packet(&mut server_ends).await, packet);
    let no_address = Event::HttpsNoAddress { host: host.clone() };
    assert!(noted(&journal).contains(&no_address));
    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));

    // Without UDP there is nothing to start with.
    let err = setup("https").err().expect("https needs an address");
    assert!(err.to_string().contains("cannot resolve https_endpoint"));
}

/// Test-only ML-KEM seeds (`CLAUDE.md` §6.11).
const CLIENT_PQ_SEED: [u8; 64] = [0x54; 64];
const SERVER_PQ_SEED: [u8; 64] = [0x55; 64];

fn pq_pair(seed: [u8; 64]) -> PqStaticKeyPair {
    PqStaticKeyPair::from_seed(&alpha_core::PqSeed::from_bytes(seed))
}

fn pq_public_b64(seed: [u8; 64]) -> String {
    STANDARD.encode(pq_pair(seed).public_key().as_bytes())
}

/// A post-quantum server (`client_pq`: whether it has the client's key).
fn pq_server_setup(port: u16, client_pq: bool) -> TunnelSetup {
    let pq_line = if client_pq {
        format!("pq_public_key = \"{}\"\n", pq_public_b64(CLIENT_PQ_SEED))
    } else {
        String::new()
    };
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\npq_private_key_file = \"/unused\"\n\
         listen_port = {port}\naddress = [\"10.77.0.1/24\"]\n\n\
         [[peer]]\npublic_key = \"{client}\"\n{pq_line}allowed_ips = [\"10.77.0.2/32\"]\n",
        client = public_b64(CLIENT_KEY),
    ))
    .unwrap();
    TunnelSetup::from_config_with_pq(
        &config,
        StaticKeyPair::from_secret_bytes(SERVER_KEY),
        Some(pq_pair(SERVER_PQ_SEED)),
        vec![None],
    )
    .unwrap()
    .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn pq_client_config(port: u16) -> Config {
    parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\npq_private_key_file = \"/unused\"\n\
         address = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{server}\"\npq_public_key = \"{server_pq}\"\n\
         endpoint = \"127.0.0.1:{port}\"\nallowed_ips = [\"10.77.0.0/24\"]\nkeepalive = 5\n",
        server = public_b64(SERVER_KEY),
        server_pq = pq_public_b64(SERVER_PQ_SEED),
    ))
    .unwrap()
}

fn pq_client_setup(port: u16) -> TunnelSetup {
    TunnelSetup::from_config_with_pq(
        &pq_client_config(port),
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        Some(pq_pair(CLIENT_PQ_SEED)),
        vec![None],
    )
    .unwrap()
    .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

#[tokio::test]
async fn packets_cross_a_post_quantum_loopback_tunnel() {
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, mut client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let server_setup = pq_server_setup(TEST_LISTEN_PORT, true);
    assert_eq!(
        server_setup.endpoint.peer_is_post_quantum(PeerId(0)),
        Some(true)
    );
    let (server, port) = spawn_server(server_setup, server_tun, Arc::clone(&server_ctl)).await;
    let client_setup = pq_client_setup(port);
    assert_eq!(
        client_setup.endpoint.peer_is_post_quantum(PeerId(0)),
        Some(true)
    );
    let client = spawn(client_setup, client_tun, Arc::clone(&client_ctl));

    let up = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"pq-ping",
    );
    client_ends.send.send(up.clone()).await.unwrap();
    assert_eq!(next_packet(&mut server_ends).await, up);
    let down = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 1),
        Ipv4Addr::new(10, 77, 0, 2),
        b"pq-pong",
    );
    server_ends.send.send(down.clone()).await.unwrap();
    assert_eq!(next_packet(&mut client_ends).await, down);

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

#[tokio::test]
async fn negative_server_without_client_pq_key_never_comes_up() {
    // The client insists on v0.2; the server does not know its ML-KEM key,
    // so it drops the Init2 and the tunnel never comes up (`SPEC.md` §4.7.4).
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let (server, port) = spawn_server(
        pq_server_setup(TEST_LISTEN_PORT, false),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let client = spawn(pq_client_setup(port), client_tun, Arc::clone(&client_ctl));

    let up = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"nope",
    );
    client_ends.send.send(up).await.unwrap();
    assert!(
        timeout(Duration::from_millis(1500), server_ends.recv.recv())
            .await
            .is_err()
    );
    assert!(client_ctl.stats().last_handshake.is_none());

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

#[test]
fn negative_pq_peer_needs_a_local_pq_key() {
    // `from_config` has no ML-KEM key, so a peer with one cannot be served.
    let err = TunnelSetup::from_config(
        &pq_client_config(1),
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .err()
    .expect("setup must fail");
    assert!(err.to_string().contains("ML-KEM"), "{err}");
}

#[tokio::test]
async fn negative_packets_outside_allowed_ips_are_dropped() {
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, false),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let client = spawn(
        client_setup(port, false),
        client_tun,
        Arc::clone(&client_ctl),
    );

    // Spoofed source: the server allows only 10.77.0.2 from this client.
    let spoofed = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 9),
        Ipv4Addr::new(10, 77, 0, 1),
        b"spoof",
    );
    // Not routed to any peer at the client: never leaves.
    let unrouted = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        b"elsewhere",
    );
    let good = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"good",
    );
    client_ends.send.send(spoofed).await.unwrap();
    client_ends.send.send(unrouted).await.unwrap();
    client_ends.send.send(good.clone()).await.unwrap();
    // Only the good packet arrives, and it arrives after the others were
    // handled, so nothing else is queued before it.
    assert_eq!(next_packet(&mut server_ends).await, good);
    assert!(server_ends.recv.try_recv().is_err());
    // The client counts what it sent into the tunnel, not the unrouted one.
    assert_eq!(server_ctl.stats().rx_bytes, good.len() as u64);

    client_ctl.stop();
    server_ctl.stop();
    timeout(WAIT, client).await.unwrap().unwrap().unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn negative_wrong_server_key_never_comes_up() {
    let (server_tun, _server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let client_ctl = Control::new();
    let mut events = client_ctl.subscribe();
    // The server expects a PSK the client does not have: every Init fails
    // silently (`SPEC.md` §6.6) and the client keeps retrying.
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, true),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let client = spawn(
        client_setup(port, false),
        client_tun,
        Arc::clone(&client_ctl),
    );
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"lost",
    );
    client_ends.send.send(packet).await.unwrap();
    // REKEY_TIMEOUT is 5 s: the second Init is a retry.
    assert_eq!(
        next_event(&mut events).await,
        TunnelEvent::HandshakeRetry { attempt: 2 }
    );
    let stats = client_ctl.stats();
    assert_eq!(stats.transport, None);
    assert_eq!(stats.last_handshake, None);
    assert_eq!(stats.rx_bytes, 0);

    client_ctl.stop();
    server_ctl.stop();
    timeout(WAIT, client).await.unwrap().unwrap().unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn bind_failure_ends_with_an_error_event() {
    let taken = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let (tun, _ends) = channel_tun();
    let control = Control::new();
    let mut events = control.subscribe();
    let err = run(server_setup(port, false), &*tun, &control)
        .await
        .unwrap_err();
    let Ok(TunnelEvent::Stopped { error: Some(msg) }) = events.try_recv() else {
        panic!("Stopped with an error expected");
    };
    assert_eq!(msg, err.to_string());
    drop(taken);
}

#[tokio::test]
async fn tun_read_wipes_unrouted_packet_before_reuse() {
    let setup = server_setup(TEST_LISTEN_PORT, false)
        .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let packet = ipv4_packet(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(192, 0, 2, 1),
        &[0x5a; 300],
    );
    assert!(setup.routing.lookup_destination(&packet).is_none());
    let (tun, ends) = channel_tun();
    ends.send.send(packet).await.unwrap();
    drop(ends);
    let control = Control::new();
    let err = timeout(WAIT, run(setup, &*tun, &control))
        .await
        .unwrap()
        .unwrap_err();
    assert!(err.to_string().contains("TUN device failed"));
    assert!(tun.clean_on_disconnect.load(Ordering::Relaxed));
}

#[tokio::test]
async fn closed_tun_ends_the_loop_with_an_error() {
    let (tun, ends) = channel_tun();
    let control = Control::new();
    let mut events = control.subscribe();
    drop(ends);
    let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let setup = client_setup(silent.local_addr().unwrap().port(), false);
    let err = timeout(WAIT, run(setup, &*tun, &control))
        .await
        .expect("the loop must not spin on a dead TUN")
        .unwrap_err();
    assert!(err.to_string().contains("TUN device failed"), "{err}");
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);
    assert!(matches!(
        next_event(&mut events).await,
        TunnelEvent::Stopped { error: Some(_) }
    ));
}

#[tokio::test]
async fn tun_read_wipes_cancelled_and_failed_reads() {
    enum Device {
        Pending,
        Interrupted,
        TooLong,
    }

    impl TunIo for Device {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(0x5a);
            match self {
                Self::Pending => std::future::pending().await,
                Self::Interrupted => Err(io::ErrorKind::Interrupted.into()),
                Self::TooLong => Ok(buf.len() + 1),
            }
        }

        async fn send(&self, _: &[u8]) -> io::Result<usize> {
            unreachable!()
        }
    }

    let mut buf = [1; 64];
    tokio::select! {
        biased;
        _ = TunRead::recv(&Device::Pending, &mut buf) => panic!("read finished"),
        () = std::future::ready(()) => {}
    }
    assert!(buf.iter().all(|&b| b == 0));

    for (device, expected) in [
        (Device::Interrupted, io::ErrorKind::Interrupted),
        (Device::TooLong, io::ErrorKind::InvalidData),
    ] {
        assert!(matches!(
            TunRead::recv(&device, &mut buf).await,
            Err(err) if err.kind() == expected
        ));
        assert!(buf.iter().all(|&b| b == 0));
    }
}

#[test]
fn stop_before_start_is_remembered() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let control = Control::new();
    control.stop();
    control.stop();
    assert!(control.is_stopping());
    let (tun, _ends) = channel_tun();
    let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let setup = client_setup(silent.local_addr().unwrap().port(), false);
    rt.block_on(async {
        timeout(WAIT, run(setup, &*tun, &control))
            .await
            .unwrap()
            .unwrap();
    });
}

fn status(started: Option<u64>, pending_attempts: u32) -> Option<HandshakeStatus> {
    Some(HandshakeStatus {
        has_session: started.is_some(),
        session_started_at: started.map(Duration::from_secs),
        pending_attempts,
        pending_via: None,
    })
}

fn drain(events: &mut broadcast::Receiver<TunnelEvent>) -> Vec<TunnelEvent> {
    std::iter::from_fn(|| events.try_recv().ok()).collect()
}

#[test]
fn handshake_time_uses_the_session_age_at_first_observation() {
    let control = Control::new();
    let mut tracker = StatusTracker::new(Some(PeerId(0)));
    let addr = Some(PeerAddr::Udp(UDP.parse().unwrap()));
    let mut observe = |elapsed_ms, wall_ms| {
        tracker.observe(
            status(Some(7), 0),
            addr,
            Duration::from_millis(elapsed_ms),
            UNIX_EPOCH + Duration::from_millis(wall_ms),
            &control,
        );
    };

    // The handshake started 875 ms before the first poll.
    observe(7_875, 1_766_188_800_998);
    let expected = UNIX_EPOCH + Duration::from_millis(1_766_188_800_123);
    assert_eq!(control.stats().last_handshake, Some(expected));
    // Neither a backward nor a forward clock adjustment moves that handshake.
    observe(8_000, 1_766_188_798_123);
    assert_eq!(control.stats().last_handshake, Some(expected));
    observe(9_000, 1_766_188_805_123);
    assert_eq!(control.stats().last_handshake, Some(expected));
}

#[test]
fn tracker_reports_handshakes_transports_and_loss() {
    let control = Control::new();
    let mut events = control.subscribe();
    let mut tracker = StatusTracker::new(Some(PeerId(0)));
    let udp = Some(PeerAddr::Udp("198.51.100.1:51820".parse().unwrap()));
    let https = Some(PeerAddr::Https("198.51.100.1:443".parse().unwrap()));
    let t = |s: u64| UNIX_EPOCH + Duration::from_secs(s);

    let mut observe = |started, pending, addr, at| {
        tracker.observe(
            status(started, pending),
            addr,
            Duration::from_secs(at),
            t(at),
            &control,
        );
    };
    observe(None, 1, udp, 1);
    assert!(drain(&mut events).is_empty());
    observe(None, 2, udp, 6);
    assert_eq!(
        drain(&mut events),
        [TunnelEvent::HandshakeRetry { attempt: 2 }]
    );
    assert_eq!(control.stats().transport, None);

    observe(Some(7), 0, udp, 7);
    assert_eq!(
        drain(&mut events),
        [TunnelEvent::Up {
            transport: Transport::Udp
        }]
    );
    let stats = control.stats();
    assert_eq!(stats.last_handshake, Some(t(7)));
    assert_eq!(stats.transport, Some(Transport::Udp));
    assert_eq!(stats.endpoint.as_deref(), Some("udp://198.51.100.1:51820"));

    // A rekey: one Init, then done. No event, but a new handshake time.
    observe(Some(7), 1, udp, 130);
    observe(Some(131), 0, udp, 131);
    assert!(drain(&mut events).is_empty());
    assert_eq!(control.stats().last_handshake, Some(t(131)));

    // The supervisor moves the peer to HTTPS and handshakes there.
    observe(Some(131), 1, https, 140);
    observe(Some(141), 0, https, 141);
    assert_eq!(
        drain(&mut events),
        [TunnelEvent::TransportChanged {
            from: Transport::Udp,
            to: Transport::Https
        }]
    );
    assert_eq!(control.stats().transport, Some(Transport::Https));

    // The session expires with no new handshake.
    observe(None, 1, https, 400);
    assert_eq!(drain(&mut events), [TunnelEvent::Connecting]);
    assert_eq!(control.stats().transport, None);
    assert_eq!(control.stats().last_handshake, Some(t(141)));
}

/// A control block with a journal to read.
pub(super) fn with_journal() -> (Arc<Control>, Arc<Journal>) {
    let journal = Arc::new(Journal::new());
    let control = Control::with_journal(TunnelJournal::new(Arc::clone(&journal), "test"));
    (control, journal)
}

/// Every event of the journal, oldest first.
pub(super) fn noted(journal: &Journal) -> Vec<Event> {
    let mut entries = journal.read(0).entries;
    entries.sort_by_key(|e| e.seq);
    entries.into_iter().map(|e| e.event).collect()
}

const UDP: &str = "198.51.100.1:51820";
const HTTPS: &str = "198.51.100.1:443";

fn no_answer(transport: Transport, server: &str) -> Event {
    let server = server.into();
    Event::NoAnswer { transport, server }
}

fn connected(transport: Transport, server: &str) -> Event {
    let server = server.into();
    Event::Connected { transport, server }
}

/// Feeds a tracker one state per step and returns what the journal got in
/// each of them.
struct Story {
    tracker: StatusTracker,
    control: Arc<Control>,
    journal: Arc<Journal>,
    at: u64,
}

impl Story {
    fn new() -> Self {
        let (control, journal) = with_journal();
        Self {
            tracker: StatusTracker::new(Some(PeerId(0))),
            control,
            journal,
            at: 0,
        }
    }

    /// A step with a working connection to `addr`.
    fn step(&mut self, started: Option<u64>, attempts: u32, addr: PeerAddr) -> Vec<Event> {
        self.tracker.https = match addr {
            PeerAddr::Udp(_) => None,
            PeerAddr::Https(remote) => Some(remote),
        };
        self.see(status(started, attempts), addr)
    }

    fn see(&mut self, status: Option<HandshakeStatus>, addr: PeerAddr) -> Vec<Event> {
        self.see_quietly(status, addr);
        self.news()
    }

    /// Like [`Self::see`]; what is new stays in the journal.
    fn see_quietly(&mut self, status: Option<HandshakeStatus>, addr: PeerAddr) {
        self.at += 1;
        let now = Duration::from_secs(self.at);
        self.tracker
            .observe(status, Some(addr), now, UNIX_EPOCH + now, &self.control);
    }

    /// A step over HTTPS while the connection is down.
    fn cut(&mut self, started: Option<u64>, attempts: u32) -> Vec<Event> {
        self.tracker.https = None;
        self.see(status(started, attempts), addrs().1)
    }

    /// The second Init of a handshake is sent and stays without an answer
    /// for a step.
    fn stalls(&mut self, started: Option<u64>, addr: PeerAddr) -> Vec<Event> {
        assert_eq!(self.step(started, 1, addr), []);
        assert_eq!(self.step(started, 2, addr), [], "maybe just sent");
        self.step(started, 2, addr)
    }

    fn news(&self) -> Vec<Event> {
        let events = noted(&self.journal);
        self.journal.clear();
        events
    }
}

fn addrs() -> (PeerAddr, PeerAddr) {
    (
        PeerAddr::Udp(UDP.parse().unwrap()),
        PeerAddr::Https(HTTPS.parse().unwrap()),
    )
}

#[test]
fn journal_tells_of_a_blocked_udp_and_the_way_back() {
    let (udp, https) = addrs();
    let mut story = Story::new();
    assert_eq!(story.step(None, 1, udp), []);
    // The supervisor turns to HTTPS at once: there is no later step.
    story.tracker.falls_back = true;
    assert_eq!(story.step(None, 2, udp), [no_answer(Transport::Udp, UDP)]);
    story.tracker.falls_back = false;
    assert_eq!(story.step(None, 3, udp), [], "told once per handshake");
    assert_eq!(story.step(None, 1, https), []);
    assert_eq!(
        story.step(Some(5), 0, https),
        [connected(Transport::Https, HTTPS)]
    );
    // Rekeys are no news.
    assert_eq!(story.step(Some(125), 0, https), []);
    // The probe of UDP gets no answer, HTTPS goes on working.
    let mut probe = status(Some(125), 1).unwrap();
    probe.pending_via = Some(udp);
    assert_eq!(story.see(Some(probe), https), []);
    probe.pending_attempts = 2;
    assert_eq!(story.see(Some(probe), https), []);
    assert_eq!(story.step(Some(245), 0, https), []);
    // The next one does.
    assert_eq!(
        story.step(Some(300), 0, udp),
        [Event::Moved {
            from: Transport::Https,
            to: Transport::Udp,
            server: UDP.into(),
        }]
    );
}

#[test]
fn journal_tells_of_a_lost_connection_and_its_return() {
    let (udp, _) = addrs();
    let mut story = Story::new();
    assert_eq!(
        story.step(Some(1), 0, udp),
        [connected(Transport::Udp, UDP)]
    );
    // The server is silent, first with the old session still there.
    assert_eq!(story.stalls(Some(1), udp), [no_answer(Transport::Udp, UDP)]);
    assert_eq!(
        story.step(None, 9, udp),
        [Event::Lost {
            transport: Transport::Udp
        }]
    );
    assert_eq!(story.step(None, 0, udp), []);
    assert_eq!(
        story.step(Some(7), 0, udp),
        [connected(Transport::Udp, UDP)]
    );
    // It answers after a while within one session.
    assert_eq!(story.stalls(Some(7), udp), [no_answer(Transport::Udp, UDP)]);
    assert_eq!(story.step(Some(7), 0, udp), [], "given up, not answered");
    assert_eq!(
        story.step(Some(10), 0, udp),
        [connected(Transport::Udp, UDP)]
    );
    // The session ends in the same second as the server is known silent.
    story.step(Some(10), 1, udp);
    assert_eq!(
        story.step(None, 2, udp),
        [
            no_answer(Transport::Udp, UDP),
            Event::Lost {
                transport: Transport::Udp
            }
        ]
    );
}

/// One Init got lost and the answer to the second one is on its way.
#[test]
fn negative_a_lost_packet_is_no_news() {
    let (udp, https) = addrs();
    for addr in [udp, https] {
        let mut story = Story::new();
        story.step(Some(1), 0, addr);
        for rekey in 1..5 {
            let old = Some(rekey * 120);
            story.step(old, 0, addr);
            assert_eq!(story.step(old, 1, addr), []);
            assert_eq!(story.step(old, 2, addr), []);
        }
    }
}

#[test]
fn negative_an_idle_tunnel_is_no_news() {
    let (udp, _) = addrs();
    let mut story = Story::new();
    story.step(Some(1), 0, udp);
    for round in 1..5 {
        assert_eq!(story.step(None, 0, udp), []);
        assert_eq!(story.step(None, 1, udp), []);
        assert_eq!(story.step(Some(round * 1_000), 0, udp), []);
    }
}

#[test]
fn journal_tells_of_another_network() {
    let (udp, _) = addrs();
    let mut story = Story::new();
    story.step(Some(1), 0, udp);
    story.control.offline();
    assert_eq!(story.news(), [Event::Offline]);
    // Nothing can be sent then: no news.
    story.control.send_failed(&io::ErrorKind::AddrInUse.into());
    assert_eq!(story.step(Some(1), 0, udp), []);
    // It is not the server's fault either.
    assert_eq!(story.stalls(Some(1), udp), []);
    assert_eq!(story.step(Some(1), 3, udp), []);
    assert_eq!(
        story.step(None, 9, udp),
        [Event::Lost {
            transport: Transport::Udp
        }]
    );
    story.control.network_changed();
    story.tracker.network_changed(&story.control);
    assert_eq!(story.news(), [Event::NetworkChanged]);
    // On the new network a silent server is told of again.
    assert_eq!(story.stalls(None, udp), [no_answer(Transport::Udp, UDP)]);
    assert_eq!(
        story.step(Some(9), 0, udp),
        [connected(Transport::Udp, UDP)]
    );
}

/// On HTTPS the session goes on over the connection of the new network:
/// there is no handshake to tell of its return.
#[test]
fn journal_tells_of_another_network_on_https() {
    let (_, https) = addrs();
    let up = [connected(Transport::Https, HTTPS)];
    let mut story = Story::new();
    assert_eq!(story.step(Some(1), 0, https), up);
    story.tracker.network_changed(&story.control);
    assert_eq!(story.news(), [Event::NetworkChanged]);
    // The old connection is being replaced.
    assert_eq!(story.cut(Some(1), 0), []);
    assert_eq!(story.cut(Some(1), 0), []);
    assert_eq!(story.step(Some(1), 0, https), up);
    // Told once: neither the next step nor the next rekey is news.
    assert_eq!(story.step(Some(1), 0, https), []);
    assert_eq!(story.step(Some(121), 0, https), []);

    // After a long sleep the session is over; the next one is news.
    assert_eq!(story.cut(None, 0), []);
    assert_eq!(story.step(None, 1, https), []);
    assert_eq!(story.step(Some(900), 0, https), up);
}

/// The first handshake succeeded, but HTTPS already reported a disconnect
/// before the once-a-second tracker got to sample that session.
#[test]
fn negative_a_late_handshake_sample_does_not_undo_an_https_cut() {
    let (_, https) = addrs();
    let mut story = Story::new();
    assert_eq!(story.cut(Some(1), 0), []);
    // A new TCP connection alone is not proof the server kept the session.
    assert_eq!(story.step(Some(1), 0, https), []);
    assert_eq!(
        story.step(Some(3), 0, https),
        [connected(Transport::Https, HTTPS)]
    );
    assert_eq!(story.step(Some(3), 0, https), []);
}

/// The HTTPS client tells of a cut and of the new connection. The server
/// may have started anew: that the old session has time left does not mean
/// that the tunnel works.
#[test]
fn negative_a_short_cut_is_left_to_the_https_client() {
    let (_, https) = addrs();
    let mut story = Story::new();
    story.step(Some(1), 0, https);
    assert_eq!(story.cut(Some(1), 0), []);
    assert_eq!(story.step(Some(1), 0, https), []);
    assert_eq!(story.step(Some(1), 1, https), []);
    assert_eq!(story.step(Some(30), 0, https), []);
    // Neither are connections news that come and go while the tunnel is
    // idle; the end of that is.
    for _ in 0..3 {
        assert_eq!(story.cut(None, 0), []);
        assert_eq!(story.step(None, 0, https), []);
    }
    assert_eq!(
        story.step(Some(900), 0, https),
        [connected(Transport::Https, HTTPS)]
    );
}

/// Something on the way cuts the connection once a minute, day and night.
#[test]
fn cuts_of_a_working_tunnel_do_not_push_the_rest_out() {
    let (_, https) = addrs();
    let mut story = Story::new();
    story.step(Some(1), 0, https);
    story.control.note(Event::NetworkChanged);
    for minute in 1..2_000 {
        let started = Some(minute / 2 * 120);
        story.control.note(Event::HttpsLost {
            server: HTTPS.into(),
            reason: None,
            framing: None,
            retry_ms: None,
        });
        story.tracker.https = None;
        story.see_quietly(status(started, 0), https);
        if minute % 3 == 0 {
            story.control.note(Event::HttpsFailed {
                reason: HttpsFailure::Timeout,
                certificate_issue: None,
                status: None,
                detail: None,
            });
        }
        story.control.note(Event::HttpsConnected {
            server: HTTPS.into(),
            framing: "h2".into(),
        });
        story.tracker.https = Some(HTTPS.parse().unwrap());
        story.see_quietly(status(started, 0), https);
    }
    let told = noted(&story.journal);
    assert_eq!(told[0], Event::NetworkChanged);
    assert!(told.len() < 60, "{}", told.len());
}

#[test]
fn journal_tells_of_another_address_of_the_https_server() {
    const OTHER: &str = "198.51.100.2:443";
    let (_, https) = addrs();
    let other = PeerAddr::Https(OTHER.parse().unwrap());
    let up = [connected(Transport::Https, OTHER)];
    let mut story = Story::new();
    story.step(Some(1), 0, https);
    assert_eq!(story.step(Some(1), 0, other), up);
    assert_eq!(story.step(Some(121), 0, other), []);
}

/// The server takes connections but does not know this client any more: the
/// old session is no reason to call that connected.
#[test]
fn negative_a_new_connection_to_a_silent_server_is_not_connected() {
    let (_, https) = addrs();
    let other = PeerAddr::Https("198.51.100.2:443".parse().unwrap());
    let lost = [Event::Lost {
        transport: Transport::Https,
    }];
    for next in [https, other] {
        let mut story = Story::new();
        story.step(Some(1), 0, https);
        assert_eq!(
            story.stalls(Some(1), https),
            [no_answer(Transport::Https, HTTPS)]
        );
        story.tracker.network_changed(&story.control);
        assert_eq!(story.news(), [Event::NetworkChanged]);
        assert_eq!(story.cut(Some(1), 2), []);
        assert_eq!(story.step(Some(1), 3, next), []);
        // The handshake was given up, the session has some time left.
        assert_eq!(story.step(Some(1), 0, next), []);
        assert_eq!(story.step(None, 0, next), lost);
    }
}

/// Without a connection the handshake is not even sent: the journal has the
/// reason from the HTTPS client.
#[test]
fn negative_a_handshake_without_an_https_connection_is_not_unanswered() {
    let (_, https) = addrs();
    let silent = [no_answer(Transport::Https, HTTPS)];
    let mut story = Story::new();
    story.step(Some(1), 0, https);
    assert_eq!(story.cut(Some(1), 1), []);
    assert_eq!(story.cut(Some(1), 2), []);
    // It is trouble all the same.
    assert_eq!(
        story.cut(None, 3),
        [Event::Lost {
            transport: Transport::Https
        }]
    );
    assert_eq!(
        story.step(Some(9), 0, https),
        [connected(Transport::Https, HTTPS)]
    );
    // With a connection the server is the one that is silent.
    assert_eq!(story.stalls(Some(9), https), silent);
    assert_eq!(story.step(Some(9), 3, https), [], "told once per handshake");

    // The connection comes back in the middle of a handshake: the server
    // has not seen what was sent before, and maybe not the Init of that
    // second either.
    let mut story = Story::new();
    story.step(Some(1), 0, https);
    assert_eq!(story.cut(Some(1), 1), []);
    assert_eq!(story.cut(Some(1), 2), []);
    assert_eq!(story.step(Some(1), 3, https), []);
    assert_eq!(story.step(Some(1), 4, https), []);
    assert_eq!(story.step(Some(1), 5, https), []);
    assert_eq!(story.step(Some(1), 5, https), silent);
    assert_eq!(story.step(Some(1), 6, https), []);
    // The next handshake is told of again.
    assert_eq!(story.step(None, 0, https).len(), 1);
    assert_eq!(story.stalls(None, https), silent);
}

#[test]
fn negative_send_errors_of_the_old_network_are_not_noted() {
    let (udp, _) = addrs();
    let mut story = Story::new();
    story.control.offline();
    story.control.send_failed(&io::ErrorKind::AddrInUse.into());
    story.control.network_changed();
    assert_eq!(story.step(None, 0, udp), [Event::Offline]);
    // The next one is about this network.
    story.control.send_failed(&io::ErrorKind::AddrInUse.into());
    assert_eq!(story.step(None, 0, udp).len(), 1);
}

#[test]
fn send_errors_are_noted_once_a_second() {
    let (udp, _) = addrs();
    let mut story = Story::new();
    for _ in 0..1_000 {
        story.control.send_failed(&io::ErrorKind::AddrInUse.into());
    }
    let error = io::Error::from(io::ErrorKind::AddrInUse).to_string();
    let failed = Event::SendFailed { error };
    assert_eq!(story.news(), []);
    assert_eq!(story.step(None, 0, udp), std::slice::from_ref(&failed));
    assert_eq!(story.step(None, 0, udp), []);
    story.control.send_failed(&io::ErrorKind::AddrInUse.into());
    assert_eq!(story.step(None, 0, udp), [failed]);
}

#[tokio::test]
async fn journal_of_a_loopback_tunnel() {
    let (server_tun, mut server_ends) = channel_tun();
    let (client_tun, client_ends) = channel_tun();
    let server_ctl = Control::new();
    let (client_ctl, journal) = with_journal();
    let mut events = client_ctl.subscribe();
    let (server, port) = spawn_server(
        server_setup(TEST_LISTEN_PORT, true),
        server_tun,
        Arc::clone(&server_ctl),
    )
    .await;
    let client = spawn(
        client_setup(port, true),
        client_tun,
        Arc::clone(&client_ctl),
    );
    let secret = "packet contents";
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        secret.as_bytes(),
    );
    client_ends.send.send(packet).await.unwrap();
    next_packet(&mut server_ends).await;
    while !matches!(next_event(&mut events).await, TunnelEvent::Up { .. }) {}
    client_ctl.stop();
    server_ctl.stop();
    timeout(WAIT, client).await.unwrap().unwrap().unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
    let address = format!("127.0.0.1:{port}");
    assert_eq!(
        noted(&journal),
        [
            Event::Connecting {
                udp: Some(address.clone()),
                https: None,
            },
            connected(Transport::Udp, &address),
        ]
    );
    let text = serde_json::to_string(&journal.read(0)).unwrap();
    assert!(!text.contains(secret));
    assert!(!text.contains(&STANDARD.encode(CLIENT_KEY)));
    assert!(!text.contains(&public_b64(SERVER_KEY)));
}

#[test]
fn tracker_ignores_servers_and_unknown_peers() {
    let control = Control::new();
    let mut events = control.subscribe();
    let mut server_side = StatusTracker::new(None);
    server_side.observe(
        status(Some(0), 0),
        None,
        Duration::ZERO,
        UNIX_EPOCH,
        &control,
    );
    let mut client = StatusTracker::new(Some(PeerId(3)));
    client.observe(None, None, Duration::ZERO, UNIX_EPOCH, &control);
    assert!(drain(&mut events).is_empty());
    assert_eq!(control.stats(), TunnelStats::default());
}

#[test]
fn setup_reports_routes_and_role() {
    let client = client_setup(51820, false);
    assert_eq!(client.role(), EndpointRole::Initiator);
    assert_eq!(client.server, Some(PeerId(0)));
    assert_eq!(client.server_addrs(), [IpAddr::from(Ipv4Addr::LOCALHOST)]);
    assert_eq!(client.allowed_ips()[0][0].to_string(), "10.77.0.0/24");
    assert_eq!(client.mtu(), alpha_core::constants::DEFAULT_TUN_MTU);
    let server = server_setup(51820, false);
    assert_eq!(server.role(), EndpointRole::Responder);
    assert_eq!(server.server, None);
    assert_eq!(server.bind_addr().port(), 51820);
}

/// A client config whose single peer has `endpoint_lines` (endpoint,
/// https_endpoint, transport).
fn client_config_with(endpoint_lines: &str) -> Config {
    source_port_config("", endpoint_lines).unwrap()
}

fn source_port_config(interface: &str, peer: &str) -> Result<Config, crate::config::ConfigError> {
    parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n{interface}\n\
         [[peer]]\npublic_key = \"{}\"\n{peer}\nallowed_ips = [\"10.77.0.0/24\"]\n",
        public_b64(SERVER_KEY),
    ))
}

#[test]
fn udp_source_port_preserves_client_role_and_address_family() {
    let udp =
        source_port_config("udp_source_port = 51822", "endpoint = \"192.0.2.1:51820\"").unwrap();
    let setup = TunnelSetup::from_config(
        &udp,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .unwrap();
    assert_eq!(setup.role(), EndpointRole::Initiator);
    assert_eq!(setup.bind_addr(), "0.0.0.0:51822".parse().unwrap());
    let auto = source_port_config(
        "udp_source_port = 65535",
        "endpoint = \"[2001:db8::1]:51820\"\nhttps_endpoint = \"192.0.2.1:443\"",
    )
    .unwrap();
    assert_eq!(udp_bind_addr(&auto), "[::]:65535".parse().unwrap());
}

#[test]
fn udp_source_port_in_use_never_falls_back_to_an_ephemeral_port() {
    let occupied = StdUdpSocket::bind("0.0.0.0:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let cfg = source_port_config(
        &format!("udp_source_port = {port}"),
        "endpoint = \"192.0.2.1:51820\"",
    )
    .unwrap();
    let err = crate::udp_family::bind_tunnel_udp(udp_bind_addr(&cfg), EndpointRole::Initiator)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
}

#[test]
fn udp_source_port_requires_a_udp_client_and_a_nonzero_port() {
    let udp = "endpoint = \"192.0.2.1:51820\"";
    let https = "https_endpoint = \"192.0.2.1:443\"";
    let https_only = format!("{udp}\n{https}\ntransport = \"https\"");
    for (interface, peer) in [
        ("udp_source_port = 0", udp),
        ("udp_source_port = 51822\nlisten_port = 51820", udp),
        ("udp_source_port = 51822", https),
        ("udp_source_port = 51822", &https_only),
        ("udp_source_port = 51822", ""),
    ] {
        let error = source_port_config(interface, peer).unwrap_err();
        assert!(error.to_string().contains("interface.udp_source_port"));
    }
    assert!(source_port_config("udp_source_port = 65536", udp).is_err());
}

#[test]
fn client_binds_the_address_family_of_its_server() {
    let v4 = client_config_with("endpoint = \"192.0.2.1:51820\"");
    assert_eq!(udp_bind_addr(&v4), "0.0.0.0:0".parse().unwrap());
    let v6 = client_config_with("endpoint = \"[2001:db8::1]:51820\"");
    assert_eq!(udp_bind_addr(&v6), "[::]:0".parse().unwrap());
    let setup = TunnelSetup::from_config(
        &v6,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .unwrap();
    assert_eq!(setup.bind_addr(), "[::]:0".parse().unwrap());
    // `auto` may use UDP, so the UDP address decides.
    let auto = client_config_with(
        "endpoint = \"[2001:db8::1]:51820\"\nhttps_endpoint = \"192.0.2.1:443\"",
    );
    assert_eq!(udp_bind_addr(&auto), "[::]:0".parse().unwrap());
}

#[test]
fn server_binds_dual_stack_and_https_only_client_ipv4() {
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\nlisten_port = 51820\naddress = [\"10.77.0.1/24\"]\n\n\
         [[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.77.0.2/32\"]\n",
        public_b64(CLIENT_KEY),
    ))
    .unwrap();
    // One socket for clients of both families (`udp_family`).
    assert_eq!(udp_bind_addr(&config), "[::]:51820".parse().unwrap());
    // `https` never uses the UDP address.
    let https = client_config_with(
        "endpoint = \"[2001:db8::1]:51820\"\nhttps_endpoint = \"192.0.2.1:443\"\ntransport = \"https\"",
    );
    assert_eq!(udp_bind_addr(&https), "0.0.0.0:0".parse().unwrap());
}

#[test]
fn negative_setup_needs_one_psk_slot_per_peer() {
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{}\"\nendpoint = \"127.0.0.1:1\"\nallowed_ips = [\"10.77.0.0/24\"]\n",
        public_b64(SERVER_KEY),
    ))
    .unwrap();
    assert!(TunnelSetup::from_config(
        &config,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![]
    )
    .is_err());
}

// The HTTPS settings tests moved here with `https_client_settings` from
// `platform/mod.rs`.
const SERVER_PUB: [u8; 32] = [0x66; 32];

fn peer(extra: &str) -> PeerFileConfig {
    let pk = STANDARD.encode(SERVER_PUB);
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"0.0.0.0/0\"]\n{extra}\n"
    ))
    .unwrap();
    config.peers.into_iter().next().unwrap()
}

#[test]
fn https_settings_for_auto_and_https_peers() {
    let auto = peer("endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"203.0.113.1\"");
    let settings = https_client_settings(&auto, &SERVER_PUB).unwrap().unwrap();
    assert_eq!(settings.host, "203.0.113.1");
    assert_eq!(settings.port, 443);
    // An IP host resolves to itself, without DNS (tests stay offline).
    assert_eq!(settings.addrs, vec!["203.0.113.1:443".parse().unwrap()]);
    assert_eq!(settings.ws_path, ws_path(&SERVER_PUB));

    let https = peer("https_endpoint = \"[2001:db8::1]:8443\"\nhttps_path = \"/own\"");
    let settings = https_client_settings(&https, &SERVER_PUB).unwrap().unwrap();
    assert_eq!(settings.addrs, vec!["[2001:db8::1]:8443".parse().unwrap()]);
    assert_eq!(settings.ws_path, "/own");
}

#[test]
fn https_tcp_bbr_is_opt_in_per_client_peer() {
    for (extra, enabled) in [
        ("", false),
        ("\nhttps_tcp_bbr = false", false),
        ("\nhttps_tcp_bbr = true", true),
        (
            "\nendpoint = \"203.0.113.1:51820\"\nhttps_tcp_bbr = true",
            true,
        ),
    ] {
        let p = peer(&format!("https_endpoint = \"[2001:db8::1]:443\"{extra}"));
        let settings = https_client_settings(&p, &SERVER_PUB).unwrap().unwrap();
        assert_eq!(settings.tcp_bbr, enabled);
    }
}

#[test]
fn https_settings_carry_the_configured_framing() {
    use crate::transport::https_client::HttpsFraming;
    let base = "https_endpoint = \"203.0.113.1\"";
    for (extra, want) in [
        ("", HttpsFraming::Auto),
        ("\nhttps_framing = \"auto\"", HttpsFraming::Auto),
        ("\nhttps_framing = \"h2\"", HttpsFraming::H2),
        ("\nhttps_framing = \"websocket\"", HttpsFraming::WebSocket),
    ] {
        let p = peer(&format!("{base}{extra}"));
        let settings = https_client_settings(&p, &SERVER_PUB).unwrap().unwrap();
        assert_eq!(settings.framing, want, "{extra:?}");
    }
}

#[test]
fn negative_no_https_settings_for_udp_peers() {
    let udp = peer("endpoint = \"203.0.113.1:51820\"");
    assert!(https_client_settings(&udp, &SERVER_PUB).unwrap().is_none());
    let forced_udp = peer(
        "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"203.0.113.1\"\n\
         transport = \"udp\"",
    );
    assert!(https_client_settings(&forced_udp, &SERVER_PUB)
        .unwrap()
        .is_none());
}

#[test]
fn negative_missing_ca_file_is_an_error() {
    let bad =
        peer("https_endpoint = \"203.0.113.1\"\nhttps_ca_file = \"/nonexistent/alpha-ca.pem\"");
    assert!(https_client_settings(&bad, &SERVER_PUB).is_err());
}

/// A temporary directory removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::AtomicUsize;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("alpha-client-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A responder reached only over the HTTPS transport: the real HTTPS server
/// of `transport::https` and an `Endpoint`, pumped by a test task.
pub(super) struct HttpsServer {
    pub(super) port: u16,
    pub(super) ca_file: std::path::PathBuf,
    pub(super) delivered: mpsc::Receiver<Vec<u8>>,
    _dir: TempDir,
    _pump: tokio::task::JoinHandle<()>,
}

pub(super) async fn start_https_server() -> HttpsServer {
    use crate::transport::https::{server_tls_config, start_server, HttpsServerSettings};

    let dir = TempDir::new("https");
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = dir.0.join("cert.pem");
    let key = dir.0.join("key.pem");
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let server_static = StaticKeyPair::from_secret_bytes(SERVER_KEY);
    let settings = HttpsServerSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: server_tls_config(&cert, &key).unwrap(),
        ws_path: ws_path(&server_static.public_bytes()),
        site_dir: None,
        http2: false,
        tcp_bbr: false,
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let hub = start_server(settings, tx).await.unwrap();
    let port = hub.local_addr().port();

    let (msg_tx, mut msgs) = mpsc::channel(64);
    std::thread::spawn(move || {
        while let Ok(msg) = rx.recv() {
            if msg_tx.blocking_send(msg).is_err() {
                break;
            }
        }
    });
    let mut endpoint = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: StaticKeyPair::from_secret_bytes(CLIENT_KEY).public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );
    let (deliver, delivered) = mpsc::channel(64);
    let start = Instant::now();
    let pump = tokio::spawn(async move {
        while let Some((src, bytes)) = msgs.recv().await {
            let unix_now = current_tai64n().unwrap();
            let actions = endpoint.handle_datagram(
                start.elapsed(),
                unix_now,
                PeerAddr::Https(src),
                &bytes,
                &mut OsRng,
            );
            for action in actions {
                match action {
                    Action::SendDatagram {
                        addr: PeerAddr::Https(dst),
                        bytes,
                    } => {
                        hub.send(dst, &bytes);
                    }
                    Action::DeliverIpPacket { bytes, .. } => {
                        let _ = deliver.send(bytes).await;
                    }
                    _ => {}
                }
            }
        }
    });
    HttpsServer {
        port,
        ca_file: cert,
        delivered,
        _dir: dir,
        _pump: pump,
    }
}

#[tokio::test]
async fn client_runs_over_the_https_transport() {
    let mut server = start_https_server().await;
    // A literal TOML string: Windows temp paths contain backslashes.
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{server}\"\nhttps_endpoint = \"localhost:{port}\"\n\
         https_ca_file = '{ca}'\ntransport = \"https\"\nallowed_ips = [\"10.77.0.0/24\"]\n",
        server = public_b64(SERVER_KEY),
        port = server.port,
        ca = server.ca_file.display(),
    ))
    .unwrap();
    let setup = TunnelSetup::from_config(
        &config,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .unwrap()
    .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    assert!(setup
        .server_addrs()
        .contains(&IpAddr::from(Ipv4Addr::LOCALHOST)));

    let (tun, ends) = channel_tun();
    let (control, journal) = with_journal();
    let mut events = control.subscribe();
    let client = spawn(setup, tun, Arc::clone(&control));
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);

    // The queued packet should cross as soon as HTTPS opens (§12.7),
    // before the next periodic supervisor check.
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        b"over https",
    );
    ends.send.send(packet.clone()).await.unwrap();
    let got = timeout(SUPERVISOR_PERIOD * 3 / 4, server.delivered.recv())
        .await
        .expect("HTTPS startup waited for the supervisor timer")
        .unwrap();
    assert_eq!(got, packet);
    assert_eq!(
        next_event(&mut events).await,
        TunnelEvent::Up {
            transport: Transport::Https
        }
    );
    let stats = control.stats();
    assert_eq!(stats.tx_bytes, packet.len() as u64);
    assert_eq!(stats.transport, Some(Transport::Https));
    assert!(stats
        .endpoint
        .as_deref()
        .is_some_and(|e| e.starts_with("https://")));
    let address = format!("127.0.0.1:{}", server.port);
    assert_eq!(
        noted(&journal),
        [
            Event::Connecting {
                udp: None,
                https: Some(format!("localhost:{}", server.port)),
            },
            Event::HttpsConnected {
                server: address.clone(),
                framing: "websocket".into(),
            },
            connected(Transport::Https, &address),
        ]
    );
    let secret_path = ws_path(&StaticKeyPair::from_secret_bytes(SERVER_KEY).public_bytes());
    let text = serde_json::to_string(&journal.read(0)).unwrap();
    assert!(!text.contains(secret_path.trim_start_matches('/')));

    control.stop();
    timeout(WAIT, client).await.unwrap().unwrap().unwrap();
}

#[test]
fn mixed_udp_peers_reach_both_families_in_either_order() {
    if !ipv6_loopback_available() {
        return;
    }
    for v4_first in [false, true] {
        let four = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let six = StdUdpSocket::bind("[::1]:0").unwrap();
        let a = four.local_addr().unwrap();
        let b = six.local_addr().unwrap();
        let mut peers = vec![
            (a, public_b64(SERVER_KEY), "10.77.1.0/24"),
            (b, public_b64([0x63; 32]), "10.77.2.0/24"),
        ];
        if !v4_first {
            peers.reverse();
        }
        let mut text =
            String::from("[interface]\nprivate_key_file=\"/unused\"\naddress=[\"10.77.0.2/32\"]\n");
        for (addr, pubkey, allowed) in peers {
            text.push_str(&format!("[[peer]]\npublic_key=\"{pubkey}\"\nendpoint=\"{addr}\"\nallowed_ips=[\"{allowed}\"]\n"));
        }
        let cfg = parse_and_validate_config(&text).unwrap();
        let setup = TunnelSetup::from_config(
            &cfg,
            StaticKeyPair::from_secret_bytes(CLIENT_KEY),
            vec![None, None],
        )
        .unwrap();
        let sock = udp_family::bind_tunnel_udp(setup.bind_addr(), setup.role()).unwrap();
        let v6 = udp_family::is_ipv6_socket(&sock);
        for receiver in [&four, &six] {
            let dest = udp_family::for_socket(receiver.local_addr().unwrap(), v6);
            assert_eq!(sock.send_to(&[1u8], dest).unwrap(), 1);
            receiver
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf = [0u8; 1];
            assert_eq!(receiver.recv_from(&mut buf).unwrap().0, 1);
            assert_eq!(buf, [1]);
        }
    }
}

fn wall_time(t: u64) -> Tai64n {
    Tai64n::from_unix(1_700_000_000 + t, 0).unwrap()
}

pub(super) fn establish_https_session(client: &mut Endpoint, server: &mut Endpoint, t: u64) {
    let at = Duration::from_secs(t);
    let peer = PeerId(0);
    let address = PeerAddr::Https("192.0.2.1:443".parse().unwrap());
    let source = PeerAddr::Https("192.0.2.2:43000".parse().unwrap());
    client.set_peer_addr(peer, address);
    let initial = client.start_handshake_via(at, wall_time(t), peer, address, &mut OsRng);
    let mut replies = 0;
    for a in initial {
        let Action::SendDatagram { bytes, .. } = a else {
            continue;
        };
        for response in server.handle_datagram(at, wall_time(t), source, &bytes, &mut OsRng) {
            let Action::SendDatagram { bytes, .. } = response else {
                continue;
            };
            replies += 1;
            for ack in client.handle_datagram(at, wall_time(t), address, &bytes, &mut OsRng) {
                if let Action::SendDatagram { bytes, .. } = ack {
                    let _ = server.handle_datagram(at, wall_time(t), source, &bytes, &mut OsRng);
                }
            }
        }
    }
    assert_eq!(replies, 1);
    let status = client.handshake_status(at, peer).unwrap();
    assert!(status.has_session && status.pending_attempts == 0);
}

fn sample_handshake(client: &Endpoint, tracker: &mut StatusTracker, ctl: &Control, t: u64) -> u32 {
    let at = Duration::from_secs(t);
    let peer = PeerId(0);
    let status = client.handshake_status(at, peer).unwrap();
    assert!(status.has_session);
    let attempts = status.pending_attempts;
    tracker.observe(
        Some(status),
        client.peer_addr(peer),
        at,
        UNIX_EPOCH + at,
        ctl,
    );
    attempts
}

#[test]
fn failed_udp_probe_is_not_a_new_handshake() {
    let mut client = client_setup(51820, false).endpoint;
    let mut server = server_setup(51820, false).endpoint;
    let ctl = Control::new();
    let mut tracker = StatusTracker::new(Some(PeerId(0)));
    establish_https_session(&mut client, &mut server, 240);
    assert_eq!(sample_handshake(&client, &mut tracker, &ctl, 240), 0);
    let via = PeerAddr::Udp("192.0.2.1:51820".parse().unwrap());
    let _ = client.start_handshake_via(
        Duration::from_secs(300),
        wall_time(300),
        PeerId(0),
        via,
        &mut OsRng,
    );
    // Do not deliver either UDP probe. The previous HTTPS session remains valid.
    let mut trace = Vec::new();
    for t in 300..=314 {
        let _ = client.tick(Duration::from_secs(t), wall_time(t), &mut OsRng);
        let attempts = sample_handshake(&client, &mut tracker, &ctl, t);
        if trace.last() != Some(&attempts) {
            trace.push(attempts);
        }
    }
    assert_eq!(trace, vec![1, 2, 0]);
    assert_eq!(
        ctl.stats().last_handshake,
        Some(UNIX_EPOCH + Duration::from_secs(240))
    );
}

#[test]
fn handshake_finished_between_ticks() {
    let mut client = client_setup(51820, false).endpoint;
    let mut server = server_setup(51820, false).endpoint;
    let ctl = Control::new();
    let mut tracker = StatusTracker::new(Some(PeerId(0)));
    establish_https_session(&mut client, &mut server, 240);
    assert_eq!(sample_handshake(&client, &mut tracker, &ctl, 240), 0);
    assert_eq!(sample_handshake(&client, &mut tracker, &ctl, 299), 0);
    establish_https_session(&mut client, &mut server, 300);
    assert_eq!(sample_handshake(&client, &mut tracker, &ctl, 301), 0);
    assert_eq!(
        ctl.stats().last_handshake,
        Some(UNIX_EPOCH + Duration::from_secs(300))
    );
}
