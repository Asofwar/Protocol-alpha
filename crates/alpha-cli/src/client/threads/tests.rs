use super::*;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket as StdUdpSocket};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc as std_mpsc;

use tokio::sync::broadcast;

use alpha_core::StaticKeyPair;

use crate::client::tests::{
    client_setup, ipv4_packet, ipv6_loopback_available, noted, public_b64, server_setup,
    start_https_server, start_on_ephemeral_port, with_journal, CLIENT_KEY, SERVER_KEY,
    TEST_LISTEN_PORT,
};
use crate::client::{Transport, TunnelStats};
use crate::clock::tests::Sleeper;
use crate::config::parse_and_validate_config;
use crate::journal::Event;

const WAIT: Duration = Duration::from_secs(15);

/// Limit on the recovery after a sleep: well under `DEAD_PEER_SECS`, room
/// for one lost Init on a busy machine.
const AFTER_SLEEP: Duration = Duration::from_secs(8);

/// A TUN device made of two std channels: the test writes what the
/// "system" sends into the tunnel and reads what the tunnel delivers.
struct ChannelTun {
    from_system: Mutex<std_mpsc::Receiver<Vec<u8>>>,
    to_system: Mutex<std_mpsc::Sender<Vec<u8>>>,
    closed: AtomicBool,
    /// `recv` fails with this once the test sets it: a device that broke.
    broken: AtomicBool,
    clean_on_disconnect: AtomicBool,
}

struct TunEnds {
    send: std_mpsc::Sender<Vec<u8>>,
    recv: std_mpsc::Receiver<Vec<u8>>,
}

fn channel_tun() -> (Arc<ChannelTun>, TunEnds) {
    let (send, from_system) = std_mpsc::channel();
    let (to_system, recv) = std_mpsc::channel();
    let tun = ChannelTun {
        from_system: Mutex::new(from_system),
        to_system: Mutex::new(to_system),
        closed: AtomicBool::new(false),
        broken: AtomicBool::new(false),
        clean_on_disconnect: AtomicBool::new(false),
    };
    (Arc::new(tun), TunEnds { send, recv })
}

impl ChannelTun {
    fn take(&self, packet: Vec<u8>, buf: &mut [u8]) -> usize {
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        len
    }
}

impl BlockingTun for ChannelTun {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if self.broken.load(Ordering::SeqCst) {
                return Err(io::Error::other("adapter removed"));
            }
            let next = self
                .from_system
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(20));
            match next {
                Ok(packet) => return Ok(self.take(packet, buf)),
                Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                    self.clean_on_disconnect
                        .store(buf.iter().all(|&b| b == 0), Ordering::Relaxed);
                    return Err(ErrorKind::BrokenPipe.into());
                }
            }
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.from_system.lock().unwrap().try_recv() {
            Ok(packet) => Ok(self.take(packet, buf)),
            Err(_) => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.to_system
            .lock()
            .unwrap()
            .send(packet.to_vec())
            .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))?;
        Ok(packet.len())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

type Running = tokio::task::JoinHandle<Result<(), String>>;

fn spawn(setup: TunnelSetup, tun: Arc<ChannelTun>, control: Arc<Control>) -> Running {
    tokio::spawn(async move {
        run_threaded(setup, tun, &control)
            .await
            .map_err(|e| e.to_string())
    })
}

// Stop-only tests have no client to tell the port to.
fn unobserved_server() -> TunnelSetup {
    server_setup(TEST_LISTEN_PORT, false).with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

async fn spawn_server(
    setup: TunnelSetup,
    tun: Arc<ChannelTun>,
    control: Arc<Control>,
) -> (Running, u16) {
    start_on_ephemeral_port(setup, |setup| spawn(setup, tun, control)).await
}

/// Next packet the tunnel delivered to the "system", waiting off the
/// runtime's threads.
async fn next_packet(ends: &mut TunEnds) -> Vec<u8> {
    tokio::task::block_in_place(|| ends.recv.recv_timeout(WAIT))
        .expect("no packet through the tunnel")
}

/// No packet delivered within `wait`.
async fn no_packet(ends: &mut TunEnds, wait: Duration) {
    let got = tokio::task::block_in_place(|| ends.recv.recv_timeout(wait));
    assert!(got.is_err(), "unexpected packet delivered: {got:?}");
}

async fn next_event(events: &mut broadcast::Receiver<TunnelEvent>) -> TunnelEvent {
    timeout(WAIT, events.recv())
        .await
        .expect("no event")
        .expect("events closed")
}

fn up_packet(payload: &[u8]) -> Vec<u8> {
    ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(10, 77, 0, 1),
        payload,
    )
}

fn down_packet(payload: &[u8]) -> Vec<u8> {
    ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 1),
        Ipv4Addr::new(10, 77, 0, 2),
        payload,
    )
}

/// A UDP relay between the client and the server that keeps the last
/// datagram the client sent, so a test can replay or tamper with it.
struct Relay {
    addr: SocketAddr,
    last_from_client: Arc<Mutex<Option<Vec<u8>>>>,
}

fn relay(server_port: u16) -> Relay {
    let sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, server_port));
    let last_from_client = Arc::new(Mutex::new(None));
    let last = Arc::clone(&last_from_client);
    thread::spawn(move || {
        let mut client = None;
        let mut buf = vec![0u8; 65_535];
        while let Ok((len, src)) = sock.recv_from(&mut buf) {
            let datagram = &buf[..len];
            if src == server {
                if let Some(client) = client {
                    let _ = sock.send_to(datagram, client);
                }
            } else {
                client = Some(src);
                *last.lock().unwrap() = Some(datagram.to_vec());
                let _ = sock.send_to(datagram, server);
            }
        }
    });
    Relay {
        addr,
        last_from_client,
    }
}

/// Client setup whose server endpoint is `endpoint`.
fn client_setup_via(endpoint: SocketAddr) -> TunnelSetup {
    let mut setup = client_setup(endpoint.port(), false);
    if let Some(server) = setup.server {
        setup
            .endpoint
            .set_peer_addr(server, PeerAddr::Udp(endpoint));
    }
    setup
}

fn assert_counters(stats: &TunnelStats, tx: usize, rx: usize) {
    assert_eq!(stats.tx_bytes, tx as u64);
    assert_eq!(stats.rx_bytes, rx as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_excludes_packets_waiting_for_a_session() {
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let setup = client_setup(listener.local_addr().unwrap().port(), false);
    let (tun, ends) = channel_tun();
    let control = Control::new();
    let client = spawn(setup, tun, Arc::clone(&control));
    ends.send.send(up_packet(b"local-counter-control")).unwrap();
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
    assert_counters(&control.stats(), 0, 0);
}

fn test_sender(setup: TunnelSetup, https: Option<Arc<HttpsClient>>) -> Shared<ChannelTun> {
    let (tun, _ends) = channel_tun();
    Shared {
        endpoint: Mutex::new(setup.endpoint),
        routing: setup.routing,
        udp: StdUdpSocket::bind("127.0.0.1:0").unwrap(),
        udp_v6: false,
        https,
        tun,
        control: Control::new(),
        clock: setup.clock,
        mtu: setup.mtu,
        timer: Timer::new(),
        stopping: AtomicBool::new(false),
        batch_sends: AtomicBool::new(false),
        gro: false,
    }
}

#[test]
fn tx_udp_fallback_skips_a_refused_datagram_and_continues() {
    let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = socket.local_addr().unwrap();
    let shared = test_sender(client_setup(dst.port(), false), None);
    let oversized = vec![0; batch::MAX_BYTES + 1];
    let accepted = shared.send_batched(dst, &[&[0; 80], &oversized, &[0; 90]], &[31, 42, 53]);
    assert_eq!(accepted, 31 + 53);
}

#[tokio::test]
async fn tx_counts_only_the_sealed_prefix_accepted_by_https() {
    let mut setup = client_setup(51820, false);
    let mut server = server_setup(51820, false).endpoint;
    crate::client::tests::establish_https_session(&mut setup.endpoint, &mut server, 0);
    let peer = PeerId(0);
    let Some(PeerAddr::Https(remote)) = setup.endpoint.peer_addr(peer) else {
        panic!("expected an HTTPS session");
    };
    let (https, mut queue) = crate::client::tests::https_test_queue(remote);
    let shared = test_sender(setup, Some(https));
    let send = || {
        let sizes = [31, 42, 53];
        let mut bufs = sizes.map(|len| vec![0; SEAL_HEADROOM + len]);
        let packets = bufs.each_ref().map(|buf| &buf[SEAL_HEADROOM..]);
        let prepared = shared
            .endpoint()
            .prepare_send_with_tx(
                Duration::ZERO,
                current_tai64n().unwrap(),
                peer,
                &packets,
                &mut OsRng,
            )
            .unwrap();
        // The first seal fails. Only the second packet fits the queue.
        bufs[0].clear();
        let run = [(peer, 0), (peer, 1), (peer, 2)];
        seal_and_send(
            &shared,
            prepared,
            &run,
            &mut bufs,
            &sizes,
            &mut TunWriter::default(),
        );
    };
    send();
    assert_counters(&shared.control.stats(), 42, 0);
    send(); // Still full.
    assert_counters(&shared.control.stats(), 42, 0);
    queue.try_recv().unwrap();
    send();
    assert_counters(&shared.control.stats(), 84, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packets_cross_a_threaded_loopback_tunnel_both_ways() {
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

        let up = up_packet(b"ping");
        client_ends.send.send(up.clone()).unwrap();
        assert_eq!(next_packet(&mut server_ends).await, up);

        let down = down_packet(b"pong!");
        server_ends.send.send(down.clone()).unwrap();
        assert_eq!(next_packet(&mut client_ends).await, down);

        assert_eq!(
            next_event(&mut events).await,
            TunnelEvent::Up {
                transport: Transport::Udp
            }
        );
        let stats = client_ctl.stats();
        assert_counters(&stats, up.len(), down.len());
        assert_eq!(stats.transport, Some(Transport::Udp));
        assert_eq!(stats.endpoint, Some(format!("udp://127.0.0.1:{port}")));
        assert!(stats.last_handshake.is_some());

        client_ctl.stop();
        server_ctl.stop();
        assert_eq!(
            next_event(&mut events).await,
            TunnelEvent::Stopped { error: None }
        );
        assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
        assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
        // Counted after the write that woke next_packet(), on the server's thread.
        assert_eq!(server_ctl.stats().rx_bytes, up.len() as u64);
    }
}

/// The server drops a session after `REJECT_AFTER_SECS`, so a client that
/// slept longer must not send into it: the first packet starts a handshake
/// (`ROADMAP.md` T-24.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    let before = up_packet(b"before sleep");
    client_ends.send.send(before.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, before);

    // A new server on the same port knows no sessions, like one that
    // dropped the old session while the client slept.
    server_ctl.stop();
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    let (server_tun, server_ends) = channel_tun();
    let server_ctl = Control::new();
    let server = spawn(
        server_setup(port, false),
        server_tun,
        Arc::clone(&server_ctl),
    );
    sleeper.sleep_secs(600);

    let after = up_packet(b"after sleep");
    client_ends.send.send(after.clone()).unwrap();
    // Without the clock the client notices only after DEAD_PEER_SECS (15 s).
    let got = tokio::task::block_in_place(|| server_ends.recv.recv_timeout(AFTER_SLEEP));
    assert_eq!(got, Ok(after));

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

/// On another network the server must learn the client's new address at
/// once, not when the client notices its silence after `DEAD_PEER_SECS`
/// (`ROADMAP.md` T-24.4). The new server here stands for one that cannot
/// reach the old address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    let before = up_packet(b"at home");
    client_ends.send.send(before.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, before);

    server_ctl.stop();
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    let (server_tun, server_ends) = channel_tun();
    let server_ctl = Control::new();
    let server = spawn(
        server_setup(port, false),
        server_tun,
        Arc::clone(&server_ctl),
    );
    client_ctl.network_changed();
    let after = up_packet(b"in the cafe");
    let deadline = Instant::now() + AFTER_SLEEP;
    loop {
        client_ends.send.send(after.clone()).unwrap();
        let wait = Duration::from_millis(200);
        match tokio::task::block_in_place(|| server_ends.recv.recv_timeout(wait)) {
            Ok(got) => {
                assert_eq!(got, after);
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

/// A client whose server has an IPv6 address binds an IPv6 socket and
/// reaches it (`ROADMAP.md` T-23.8): batched sends and reads work there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packets_cross_a_tunnel_to_an_ipv6_server() {
    if !ipv6_loopback_available() {
        return;
    }
    let (server_tun, mut server_ends) = channel_tun();
    let server_ctl = Control::new();
    let server_setup = server_setup(TEST_LISTEN_PORT, false)
        .with_bind_addr(SocketAddr::from((Ipv6Addr::LOCALHOST, TEST_LISTEN_PORT)));
    let (server, port) = spawn_server(server_setup, server_tun, Arc::clone(&server_ctl)).await;
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{}\"\nendpoint = \"[::1]:{port}\"\n\
         allowed_ips = [\"10.77.0.0/24\"]\nkeepalive = 5\n",
        public_b64(SERVER_KEY),
    ))
    .unwrap();
    // No bind override: the setup itself must pick an IPv6 socket.
    let client_setup = TunnelSetup::from_config(
        &config,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .unwrap();
    assert_eq!(client_setup.bind_addr(), "[::]:0".parse().unwrap());

    let (client_tun, mut client_ends) = channel_tun();
    let client_ctl = Control::new();
    let client = spawn(client_setup, client_tun, Arc::clone(&client_ctl));

    // The first packet waits for the handshake.
    let first = up_packet(b"first over IPv6");
    client_ends.send.send(first.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, first);
    // Then a burst, so that batched sends and coalesced reads get a run.
    let ups: Vec<Vec<u8>> = (0..32u8).map(|i| up_packet(&[i; 1000])).collect();
    for up in &ups {
        client_ends.send.send(up.clone()).unwrap();
    }
    for up in &ups {
        assert_eq!(&next_packet(&mut server_ends).await, up);
    }
    let down = down_packet(b"pong over IPv6");
    server_ends.send.send(down.clone()).unwrap();
    assert_eq!(next_packet(&mut client_ends).await, down);
    // The endpoint stat is refreshed by the once-a-second tracker, so poll.
    let want = Some(format!("udp://[::1]:{port}"));
    timeout(WAIT, async {
        while client_ctl.stats().endpoint != want {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the endpoint stat shows the IPv6 server");

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_arrives_whole_and_in_order() {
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

    // The first packet waits for the handshake.
    let first = up_packet(b"first");
    client_ends.send.send(first.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, first);

    // More than one TUN batch, queued before the reader wakes up: drained
    // with `try_recv`, planned together and sealed in their buffers.
    let burst: Vec<Vec<u8>> = (0..3 * TUN_BATCH)
        .map(|i| up_packet(format!("packet {i:04} {}", "x".repeat(i % 700)).as_bytes()))
        .collect();
    for packet in &burst {
        client_ends.send.send(packet.clone()).unwrap();
    }
    for packet in &burst {
        assert_eq!(&next_packet(&mut server_ends).await, packet);
    }
    // Equal packets with a shorter tail: long runs for one batched send
    // (`batch.rs`) where the system has them, cut back into the same
    // datagrams.
    let equal: Vec<Vec<u8>> = (0..2 * TUN_BATCH)
        .map(|i| {
            let fill = if i + 1 == 2 * TUN_BATCH { 100 } else { 1200 };
            up_packet(format!("equal {i:04} {}", "y".repeat(fill)).as_bytes())
        })
        .collect();
    for packet in &equal {
        client_ends.send.send(packet.clone()).unwrap();
    }
    for packet in &equal {
        assert_eq!(&next_packet(&mut server_ends).await, packet);
    }
    let sent: usize = burst.iter().chain(&equal).map(Vec::len).sum::<usize>() + first.len();

    // ChannelTun::send wakes the reader before deliver() can count the
    // successful write. Join both workers before reading the final counters.
    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    assert_eq!(client_ctl.stats().tx_bytes, sent as u64);
    assert_eq!(server_ctl.stats().rx_bytes, sent as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negative_replayed_tampered_and_foreign_datagrams_are_not_delivered() {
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
    let relay = relay(port);
    let client = spawn(
        client_setup_via(relay.addr),
        client_tun,
        Arc::clone(&client_ctl),
    );

    let up = up_packet(b"only once");
    client_ends.send.send(up.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, up);
    let data = relay
        .last_from_client
        .lock()
        .unwrap()
        .clone()
        .expect("relay saw the data packet");

    let attacker = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    // A replay from another address, a replay from the relay's address, a
    // copy with one flipped ciphertext bit, a truncated copy and noise.
    let mut tampered = data.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let truncated = data[..data.len() - 1].to_vec();
    for datagram in [&data, &tampered, &truncated, &vec![0x42; 300]] {
        attacker.send_to(datagram, server_addr).unwrap();
    }
    let relay_side = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    relay_side.send_to(&data, relay.addr).unwrap();

    no_packet(&mut server_ends, Duration::from_millis(500)).await;
    // Silence on invalid input (`SPEC.md` §6.6).
    let mut buf = [0u8; 2048];
    assert!(
        attacker.recv_from(&mut buf).is_err(),
        "server answered junk"
    );

    // The session still works after the junk.
    let again = up_packet(b"still fine");
    client_ends.send.send(again.clone()).unwrap();
    assert_eq!(next_packet(&mut server_ends).await, again);

    client_ctl.stop();
    server_ctl.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_eq!(timeout(WAIT, server).await.unwrap().unwrap(), Ok(()));
    // Only the two genuine packets were counted. ChannelTun::send wakes the
    // reader before deliver() counts the write, so check after the workers end.
    let genuine = (up.len() + again.len()) as u64;
    assert_eq!(server_ctl.stats().rx_bytes, genuine);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negative_a_broken_tun_device_ends_the_tunnel_with_an_error() {
    let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let (client_tun, _client_ends) = channel_tun();
    let client_ctl = Control::new();
    let mut events = client_ctl.subscribe();
    let client = spawn(
        client_setup(port, false),
        Arc::clone(&client_tun),
        Arc::clone(&client_ctl),
    );
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);

    client_tun.broken.store(true, Ordering::SeqCst);
    let result = timeout(WAIT, client).await.unwrap().unwrap();
    let err = result.expect_err("a broken device must end the tunnel");
    assert!(err.contains("TUN device failed"), "{err}");
    assert_eq!(
        next_event(&mut events).await,
        TunnelEvent::Stopped { error: Some(err) }
    );
}

#[cfg(target_os = "windows")]
#[test]
fn udp_idle_wait_leaves_the_socket_ready_for_the_next_packet() {
    let rx = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let tx = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    tune_udp(&rx).unwrap();
    // A timed-out blocking Winsock receive can consume a datagram arriving
    // at that deadline. The timeout belongs to the readiness wait instead.
    assert_eq!(rx.read_timeout().unwrap(), None);
    let mut buf = [0; 64];
    let start = std::time::Instant::now();
    let err = batch::recv_coalesced(&rx, &mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(start.elapsed() >= STOP_POLL / 2);
    tx.send_to(&[1; 23], rx.local_addr().unwrap()).unwrap();
    let (len, addr, _) = batch::recv_coalesced(&rx, &mut buf).unwrap();
    assert_eq!(len, 23);
    assert_eq!(addr, tx.local_addr().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_tunnel_stops_promptly() {
    let (tun, _ends) = channel_tun();
    let ctl = Control::new();
    let running = spawn(unobserved_server(), tun, Arc::clone(&ctl));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let asked = std::time::Instant::now();
    ctl.stop();
    assert_eq!(timeout(WAIT, running).await.unwrap().unwrap(), Ok(()));
    // The UDP reader notices within one STOP_POLL.
    assert!(
        asked.elapsed() < JOIN_WAIT,
        "stop took {:?}",
        asked.elapsed()
    );
}

/// A batch that never reaches the TUN (queue closed, write failed) must not
/// leave decrypted packets in its buffer; a range that does not fit the
/// buffer is skipped rather than panicking.
#[test]
fn negative_an_rx_batch_that_is_never_written_is_wiped() {
    let mut buf = vec![0xAAu8; 64];
    buf[10..20].fill(0x11);
    buf[30..40].fill(0x22);
    let mut batch = RxBatch {
        buf,
        packets: vec![
            (PeerId(0), 10..20),
            (PeerId(0), 30..40),
            (PeerId(0), 60..80),
        ],
    };
    batch.wipe();
    assert!(batch.packets.is_empty());
    assert!(batch.buf[10..20].iter().all(|&b| b == 0));
    assert!(batch.buf[30..40].iter().all(|&b| b == 0));
    assert!(batch.buf[..10].iter().all(|&b| b == 0xAA));
    assert!(batch.buf[20..30].iter().all(|&b| b == 0xAA));
    assert!(batch.buf[40..].iter().all(|&b| b == 0xAA));
}

#[test]
fn recycled_batch_keeps_both_allocations_and_no_packets() {
    let (recycle, free) = std::sync::mpsc::sync_channel(1);
    let batch = RxBatch {
        buf: vec![7; MAX_UDP_BUF],
        packets: vec![(PeerId(1), 1..80), (PeerId(3), 80..96)],
    };
    let storage = (batch.buf.as_ptr(), batch.packets.as_ptr());
    batch.recycle(&recycle);
    let mut batch = free.try_recv().unwrap();
    assert_eq!(storage, (batch.buf.as_ptr(), batch.packets.as_ptr()));
    assert!(batch.packets.is_empty());
    assert!(batch.buf[1..96].iter().all(|&b| b == 0));
    batch.packets.push((PeerId(4), 960..1010));
    batch.recycle(&recycle);
    let batch = free.try_recv().unwrap();
    assert_eq!(storage, (batch.buf.as_ptr(), batch.packets.as_ptr()));
    assert!(batch.packets.is_empty());
    assert!(batch.buf[960..1010].iter().all(|&b| b == 0));
    drop(free);
    batch.recycle(&recycle);
}

/// A device whose `recv` ignores `close`: it returns only when the test
/// drops `release`.
struct DeafTun {
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl BlockingTun for DeafTun {
    fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
        let _ = self.release.lock().unwrap().recv();
        Err(ErrorKind::BrokenPipe.into())
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        Ok(packet.len())
    }

    fn close(&self) {}
}

#[test]
fn negative_a_tun_read_that_stop_does_not_wake_keeps_no_one_waiting() {
    let (release, released) = std_mpsc::channel::<()>();
    let tun = Arc::new(DeafTun {
        release: Mutex::new(released),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let control = Control::new();
    let started = std::time::Instant::now();
    let result = runtime.block_on(async {
        let stopper = Arc::clone(&control);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stopper.stop();
        });
        run_threaded(unobserved_server(), tun, &control).await
    });
    assert!(result.is_ok(), "{:?}", result.err().map(|e| e.to_string()));
    assert!(
        started.elapsed() < WAIT,
        "stop took {:?}",
        started.elapsed()
    );

    // Dropping the runtime must not wait for the stuck TUN reader, or a
    // client whose device ignores the stop would never exit.
    let (dropped, dropped_rx) = std_mpsc::channel();
    let dropper = thread::spawn(move || {
        drop(runtime);
        let _ = dropped.send(());
    });
    let in_time = dropped_rx.recv_timeout(Duration::from_secs(5));
    drop(release);
    dropper.join().unwrap();
    assert!(
        in_time.is_ok(),
        "the runtime waited for the stuck TUN reader"
    );
}

/// Client of the HTTPS server at `localhost:port` with this CA file.
fn https_client_setup(port: u16, ca: &std::path::Path) -> TunnelSetup {
    https_setup(port, ca, "https", None)
}

fn https_setup(port: u16, ca: &std::path::Path, transport: &str, udp: Option<&str>) -> TunnelSetup {
    let endpoint = udp.map_or_else(String::new, |addr| format!("endpoint = \"{addr}\"\n"));
    // A literal TOML string: Windows temp paths contain backslashes.
    let config = parse_and_validate_config(&format!(
        "[interface]\nprivate_key_file = \"/unused\"\naddress = [\"10.77.0.2/32\"]\n\n\
         [[peer]]\npublic_key = \"{server}\"\nhttps_endpoint = \"localhost:{port}\"\n{endpoint}\
         https_ca_file = '{ca}'\ntransport = \"{transport}\"\nallowed_ips = [\"10.77.0.0/24\"]\n",
        server = public_b64(SERVER_KEY),
        ca = ca.display(),
    ))
    .unwrap();
    TunnelSetup::from_config(
        &config,
        StaticKeyPair::from_secret_bytes(CLIENT_KEY),
        vec![None],
    )
    .unwrap()
    .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

/// A TCP relay whose open connections can go silent without closing, as
/// they look to a client that slept while the server closed them.
struct TcpRelay {
    port: u16,
    /// Connections accepted before the last `silence` carry nothing.
    era: Arc<AtomicUsize>,
}

impl TcpRelay {
    fn start(server_port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let era = Arc::new(AtomicUsize::new(0));
        let current = Arc::clone(&era);
        thread::spawn(move || {
            for client in listener.incoming() {
                let client = client.unwrap();
                let server = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
                let born = current.load(Ordering::SeqCst);
                for (mut from, mut to) in [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ] {
                    let current = Arc::clone(&current);
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(len @ 1..) = from.read(&mut buf) {
                            if current.load(Ordering::SeqCst) == born
                                && to.write_all(&buf[..len]).is_err()
                            {
                                break;
                            }
                        }
                    });
                }
            }
        });
        Self { port, era }
    }

    fn silence(&self) {
        self.era.fetch_add(1, Ordering::SeqCst);
    }
}

/// `first_packet_after_a_long_sleep_arrives_at_once` over HTTPS: the client
/// also replaces the TCP connection that died while it slept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_tunnel_works_soon_after_a_long_sleep() {
    let mut server = start_https_server().await;
    let relay = TcpRelay::start(server.port);
    let sleeper = Sleeper::default();
    let mut setup = https_client_setup(relay.port, &server.ca_file);
    setup.clock = sleeper.clock();
    let (tun, ends) = channel_tun();
    let control = Control::new();
    let mut events = control.subscribe();
    let client = spawn(setup, tun, Arc::clone(&control));
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);
    assert!(matches!(
        next_event(&mut events).await,
        TunnelEvent::Up { .. }
    ));

    relay.silence();
    sleeper.sleep_secs(600);
    let packet = up_packet(b"after sleep");
    ends.send.send(packet.clone()).unwrap();
    let got = timeout(AFTER_SLEEP, server.delivered.recv())
        .await
        .expect("the client kept the dead connection");
    assert_eq!(got, Some(packet));

    control.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
}

/// `network_change_shakes_hands_again_at_once` over HTTPS: the connection
/// of the old network is replaced and the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_tunnel_works_soon_after_a_network_change() {
    let mut server = start_https_server().await;
    let relay = TcpRelay::start(server.port);
    let (tun, ends) = channel_tun();
    let (control, journal) = with_journal();
    let mut events = control.subscribe();
    let client = spawn(
        https_client_setup(relay.port, &server.ca_file),
        tun,
        Arc::clone(&control),
    );
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);
    assert!(matches!(
        next_event(&mut events).await,
        TunnelEvent::Up { .. }
    ));

    relay.silence();
    control.network_changed();
    let packet = up_packet(b"in the cafe");
    let deadline = Instant::now() + AFTER_SLEEP;
    loop {
        ends.send.send(packet.clone()).unwrap();
        match timeout(Duration::from_millis(200), server.delivered.recv()).await {
            Ok(got) => {
                assert_eq!(got, Some(packet));
                break;
            }
            Err(_) => assert!(
                Instant::now() < deadline,
                "the client kept the dead connection"
            ),
        }
    }
    // The journal follows with the next step of the supervisor.
    let address = format!("127.0.0.1:{}", relay.port);
    let up = [
        Event::HttpsConnected {
            server: address.clone(),
            framing: "websocket".into(),
        },
        Event::Connected {
            transport: Transport::Https,
            server: address,
        },
    ];
    while noted(&journal).last() != up.last() || noted(&journal).len() < 6 {
        assert!(Instant::now() < deadline, "{:?}", noted(&journal));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let told = noted(&journal);
    assert_eq!(told[1..3], up);
    assert_eq!(told[3], Event::NetworkChanged);
    assert_eq!(told[4..], up);

    control.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
}

/// UDP is blocked: the journal gives the reason for HTTPS before it tells
/// how HTTPS goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_of_a_fallback_to_https() {
    let server = start_https_server().await;
    let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = silent.local_addr().unwrap().to_string();
    let setup = https_setup(server.port, &server.ca_file, "auto", Some(&udp));

    let (tun, ends) = channel_tun();
    let (control, journal) = with_journal();
    let mut events = control.subscribe();
    let client = spawn(setup, tun, Arc::clone(&control));
    ends.send.send(up_packet(b"hello")).unwrap();
    while !matches!(next_event(&mut events).await, TunnelEvent::Up { .. }) {}
    control.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));

    let https = format!("127.0.0.1:{}", server.port);
    assert_eq!(
        noted(&journal),
        [
            Event::Connecting {
                udp: Some(udp.clone()),
                https: Some(format!("localhost:{}", server.port)),
            },
            Event::NoAnswer {
                transport: Transport::Udp,
                server: udp,
            },
            Event::HttpsOn,
            Event::HttpsConnected {
                server: https.clone(),
                framing: "websocket".into(),
            },
            Event::Connected {
                transport: Transport::Https,
                server: https,
            },
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_runs_over_the_https_transport_on_threads() {
    let mut server = start_https_server().await;
    let setup = https_client_setup(server.port, &server.ca_file);

    let (tun, ends) = channel_tun();
    let control = Control::new();
    let mut events = control.subscribe();
    let client = spawn(setup, tun, Arc::clone(&control));
    assert_eq!(next_event(&mut events).await, TunnelEvent::Connecting);
    // Delivery through the reader thread must not wait for a timer tick.
    let packet = up_packet(b"over https");
    ends.send.send(packet.clone()).unwrap();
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
    assert_eq!(control.stats().transport, Some(Transport::Https));

    control.stop();
    assert_eq!(timeout(WAIT, client).await.unwrap().unwrap(), Ok(()));
    assert_counters(&control.stats(), packet.len(), 0);
}

#[test]
fn timer_start_preserves_the_deadline_of_an_already_running_packet_thread() {
    // A worker scheduled a one-second keepalive before the task armed its
    // first periodic tick. Starting the task must not postpone that packet.
    let timer = Timer::new();
    timer.schedule(Duration::from_secs(1));
    timer.start(Duration::from_millis(20));
    assert_eq!(timer.deadline(), Duration::from_secs(1));

    let idle = Timer::new();
    idle.start(Duration::from_millis(20));
    assert_eq!(idle.deadline(), Duration::from_millis(1020));
}

#[test]
fn timer_keeps_the_earliest_tick_until_reset() {
    let timer = Timer::new();
    timer.reset(Duration::from_secs(5));
    timer.schedule(Duration::from_secs(7));
    assert_eq!(timer.deadline(), Duration::from_secs(5));
    timer.schedule(Duration::from_secs(2));
    assert_eq!(timer.deadline(), Duration::from_secs(2));
    timer.reset(Duration::from_secs(9));
    assert_eq!(timer.deadline(), Duration::from_secs(9));
}

// Peer 0 has the first keepalive. Only peer 1 carries the test traffic.
fn timer_peers(count: usize) -> (Shared<ChannelTun>, Endpoint) {
    use alpha_core::{EndpointConfig, EndpointRole, PeerConfig};

    let peer = |public_key, seconds| PeerConfig {
        public_key,
        psk: None,
        endpoint: None,
        keepalive_secs: Some(seconds),
    };
    let idle = StaticKeyPair::generate(&mut OsRng);
    let active = StaticKeyPair::from_secret_bytes(CLIENT_KEY);
    let server = StaticKeyPair::from_secret_bytes(SERVER_KEY);
    let mut peers = vec![
        peer(idle.public_bytes(), 1),
        peer(active.public_bytes(), 25),
    ];
    for _ in 2..count {
        peers.push(peer(StaticKeyPair::generate(&mut OsRng).public_bytes(), 25));
    }
    let mut idle = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, idle),
        vec![peer(server.public_bytes(), 25)],
    );
    let mut client = client_setup(51820, false).endpoint;
    let mut setup = server_setup(51820, false);
    setup.endpoint = Endpoint::new(EndpointConfig::new(EndpointRole::Responder, server), peers);
    let mut routes = vec![Vec::new(); count];
    routes[1].push("10.77.0.2/32".parse().unwrap());
    setup.routing = RoutingTable::new(routes);
    for sender in [&mut idle, &mut client] {
        crate::client::tests::establish_https_session(sender, &mut setup.endpoint, 0);
    }
    assert_eq!(
        setup.endpoint.timer_deadline(Duration::ZERO),
        Some(Duration::from_secs(1))
    );
    (test_sender(setup, None), client)
}

fn send_tun_once(shared: &mut Shared<ChannelTun>, packet: Vec<u8>) {
    let (tun, ends) = channel_tun();
    shared.tun = tun;
    ends.send.send(packet).unwrap();
    drop(ends); // End the blocking reader after this batch.
    let err = tun_reader(shared).unwrap_err();
    assert!(err.to_string().contains("TUN device failed"));
}

#[test]
fn tun_read_wipes_unrouted_packet_before_reuse() {
    let mut shared = test_sender(unobserved_server(), None);
    let packet = ipv4_packet(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(192, 0, 2, 1),
        &[0x5a; 300],
    );
    assert!(shared.routing.lookup_destination(&packet).is_none());
    send_tun_once(&mut shared, packet);
    assert!(shared.tun.clean_on_disconnect.load(Ordering::Relaxed));
}

#[test]
fn tun_read_wipes_partial_batch_on_stop_or_error() {
    let mut shared = test_sender(unobserved_server(), None);
    let (tun, ends) = channel_tun();
    shared.tun = tun;
    let read_len = SEAL_HEADROOM + 100;
    let mut bufs = vec![vec![0xa5; read_len]; 3];
    let mut sizes = [0; TUN_BATCH];

    // First packet read, stop observed when polling the next slot.
    ends.send.send(down_packet(b"pending")).unwrap();
    shared.stopping.store(true, Ordering::SeqCst);
    assert_eq!(
        read_tun_batch(&shared, &mut bufs, &mut sizes, read_len).unwrap(),
        0
    );
    assert!(sizes[0] > 0);
    assert!(bufs[..2].iter().flatten().all(|&b| b == 0));
    assert_eq!(bufs[2], vec![0xa5; read_len]);

    // A device error ends the reader without returning a packet.
    shared.stopping.store(false, Ordering::SeqCst);
    shared.tun.broken.store(true, Ordering::SeqCst);
    bufs[0].fill(0x5a);
    assert!(read_tun_batch(&shared, &mut bufs, &mut sizes, read_len).is_err());
    assert!(bufs[0].iter().all(|&b| b == 0));
}

#[test]
fn timer_short_table_still_schedules_all_peers() {
    let (shared, _) = timer_peers(2);
    // No other thread has scheduled the idle peer's earlier deadline yet.
    shared
        .timer
        .schedule_data(&shared.endpoint(), Duration::ZERO, PeerId(1));
    assert_eq!(shared.timer.deadline(), Duration::from_secs(1));
}

#[test]
fn timer_tx_preserves_the_earlier_tick_of_another_peer() {
    let (mut shared, _) = timer_peers(3);
    let first = Duration::from_secs(1);
    send_tun_once(&mut shared, down_packet(b"tx"));
    let own = shared
        .endpoint()
        .data_timer_deadline(Duration::ZERO, [PeerId(1)])
        .unwrap();
    assert!(own > first);
    assert_eq!(shared.timer.deadline(), own);

    shared.timer.schedule(first);
    send_tun_once(&mut shared, down_packet(b"tx again"));
    assert_eq!(shared.timer.deadline(), first);
}

#[test]
fn timer_rx_keeps_the_pending_tick_and_ignores_replays() {
    let (shared, mut client) = timer_peers(3);
    let src = shared.endpoint().peer_addr(PeerId(1)).unwrap();
    let wall = current_tai64n().unwrap();
    let packet = up_packet(b"rx");
    let actions = client.send_ip_packet(Duration::ZERO, wall, PeerId(0), &packet, &mut OsRng);
    let mut wire = actions
        .into_iter()
        .find_map(|action| match action {
            Action::SendDatagram { bytes, .. } => Some(bytes),
            _ => None,
        })
        .unwrap();
    let mut replay = wire.clone();

    // A tick has scanned all peers, but its ScheduleTick is still in flight.
    let tick = shared.endpoint().tick(Duration::ZERO, wall, &mut OsRng);
    let (id, ip) = shared.open(src, &mut wire).unwrap();
    assert_eq!(id, PeerId(1));
    wire[ip].zeroize();
    let own = shared
        .endpoint()
        .data_timer_deadline(Duration::ZERO, [id])
        .unwrap();
    assert_eq!(shared.timer.deadline(), own);
    shared.dispatch(tick);
    assert_eq!(shared.timer.deadline(), Duration::from_secs(1));

    let sentinel = Duration::from_secs(60);
    shared.timer.reset(sentinel);
    assert!(shared.open(src, &mut replay).is_none());
    assert_eq!(shared.timer.deadline(), sentinel);
}

#[test]
fn timer_recovers_other_peers_after_a_skipped_tick_until_the_next_sweep() {
    let (shared, _) = timer_peers(3);
    let now = Duration::from_millis(500);
    let periodic = now + Duration::from_secs(1);
    let first = Duration::from_secs(1);
    let timer = &shared.timer;

    // A packet racing the reset must see that the sweep was skipped. The
    // guard keeps the reset and flag update indivisible to packet threads.
    let ready = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        let mut endpoint = shared.endpoint();
        timer.schedule_data(&endpoint, now, PeerId(1));
        scope.spawn(|| {
            ready.wait();
            timer.schedule_data(&shared.endpoint(), now, PeerId(1));
        });
        ready.wait();
        assert!(timer.tick(&mut endpoint, now, None).is_empty());
        assert_eq!(timer.deadline(), periodic);
    });
    assert_eq!(timer.deadline(), first);

    // The next successful sweep restores the per-peer path. Delay dispatch
    // until a packet has run, as the task can release the lock before I/O.
    let actions = timer.tick(&mut shared.endpoint(), now, current_tai64n());
    timer.schedule_data(&shared.endpoint(), now, PeerId(1));
    assert_eq!(timer.deadline(), periodic);
    shared.dispatch(actions);
    assert_eq!(timer.deadline(), first);
}

#[test]
fn timer_slow_send_still_schedules_the_handshake_retry() {
    let mut setup = client_setup(51820, false);
    setup
        .endpoint
        .set_peer_addr(PeerId(0), PeerAddr::Https("192.0.2.1:443".parse().unwrap()));
    let mut shared = test_sender(setup, None);
    send_tun_once(&mut shared, up_packet(b"queued"));
    assert!(shared.tun.clean_on_disconnect.load(Ordering::Relaxed));
    let retry = shared.endpoint().timer_deadline(Duration::ZERO).unwrap();
    assert_eq!(shared.timer.deadline(), retry);
}

#[test]
fn packet_refs_keep_only_the_current_run_in_order() {
    let mut slots = [&[][..]; TUN_BATCH];
    let packets: Vec<_> = (0..TUN_BATCH).map(|i| [i as u8]).collect();
    let all = packet_refs(&mut slots, packets.iter().map(|p| p.as_slice()));
    assert_eq!(all, packets.as_slice());
    let some = packet_refs(
        &mut slots,
        [1, 4].into_iter().map(|i| packets[i].as_slice()),
    );
    assert_eq!(some, [&[1][..], &[4][..]]);
    assert!(packet_refs(&mut slots, std::iter::empty()).is_empty());
}

#[test]
fn negative_packet_at_rejects_lengths_past_the_buffer() {
    let bufs = vec![vec![0u8; SEAL_HEADROOM + 10]];
    assert_eq!(packet_at(&bufs, 0, 10).map(<[u8]>::len), Some(10));
    assert!(packet_at(&bufs, 0, 11).is_none());
    assert!(packet_at(&bufs, 1, 1).is_none());
    assert!(packet_at(&bufs, 0, usize::MAX).is_none());
}
