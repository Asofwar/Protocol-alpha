use super::*;

use std::net::{Ipv4Addr, SocketAddr};

use serde_json::Value;

use crate::profile::{public_key_of, PeerView, Profile, ProfileView};

/// Test-only static keys (`CLAUDE.md` §6.11): fixed bytes, never used
/// outside these tests.
const DEVICE_KEY: [u8; 32] = [0x61; 32];
const SERVER_KEY: [u8; 32] = [0x62; 32];

/// Upper bound for anything a test waits for; a passing test waits far less.
const WAIT: Duration = Duration::from_secs(15);

fn parse(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

/// The profile the app would pass: one UDP server on loopback.
fn client_view(port: u16, server_secret: [u8; 32]) -> ProfileView {
    ProfileView {
        addresses: vec!["10.77.0.2/32".parse().unwrap()],
        dns: Vec::new(),
        mtu: None,
        padding: None,
        included_apps: Vec::new(),
        excluded_apps: Vec::new(),
        peer: PeerView {
            public_key: public_key_of(&server_secret).unwrap(),
            pq_public_key: None,
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            https_endpoint: None,
            https_path: None,
            https_ca_der: None,
            transport: None,
            allowed_ips: vec!["10.77.0.0/24".parse().unwrap()],
            keepalive: None,
        },
    }
}

fn client_setup(port: u16) -> TunnelSetup {
    let profile = Profile::new(client_view(port, SERVER_KEY), &DEVICE_KEY, None, None).unwrap();
    let config = profile.to_config().unwrap();
    TunnelSetup::from_config(&config, profile.static_key(), vec![profile.psk()]).unwrap()
}

#[test]
fn event_json_matches_the_documented_format() {
    let cases = [
        (TunnelEvent::Connecting, json!({ "type": "connecting" })),
        (
            TunnelEvent::Up {
                transport: Transport::Udp,
            },
            json!({ "type": "up", "transport": "udp" }),
        ),
        (
            TunnelEvent::Up {
                transport: Transport::Https,
            },
            json!({ "type": "up", "transport": "https" }),
        ),
        (
            TunnelEvent::TransportChanged {
                from: Transport::Udp,
                to: Transport::Https,
            },
            json!({ "type": "transport_changed", "from": "udp", "to": "https" }),
        ),
        (
            TunnelEvent::HandshakeRetry { attempt: 3 },
            json!({ "type": "handshake_retry", "attempt": 3 }),
        ),
        (
            TunnelEvent::Stopped { error: None },
            json!({ "type": "stopped", "error": null }),
        ),
        (
            TunnelEvent::Stopped {
                error: Some("TUN device failed".into()),
            },
            json!({ "type": "stopped", "error": "TUN device failed" }),
        ),
    ];
    for (event, expected) in cases {
        assert_eq!(parse(&event_json(&event)), expected, "{event:?}");
    }
}

#[test]
fn stats_json_matches_the_documented_format() {
    assert_eq!(
        parse(&stats_json(&TunnelStats::default())),
        json!({
            "rx_bytes": 0,
            "tx_bytes": 0,
            "last_handshake_ms": null,
            "transport": null,
            "endpoint": null,
        })
    );
    let stats = TunnelStats {
        rx_bytes: u64::MAX,
        tx_bytes: 1500,
        last_handshake: Some(UNIX_EPOCH + Duration::from_millis(1_766_188_800_123)),
        transport: Some(Transport::Https),
        endpoint: Some("https://192.0.2.1:443".into()),
    };
    assert_eq!(
        parse(&stats_json(&stats)),
        json!({
            "rx_bytes": u64::MAX,
            "tx_bytes": 1500,
            "last_handshake_ms": 1_766_188_800_123_u64,
            "transport": "https",
            "endpoint": "https://192.0.2.1:443",
        })
    );
}

#[test]
fn event_queue_drops_the_oldest_but_keeps_stopped() {
    let queue = EventQueue::new();
    let total = u32::try_from(EVENT_QUEUE_CAP).unwrap() + 10;
    for attempt in 0..total {
        queue.push_event(&TunnelEvent::HandshakeRetry { attempt });
    }
    queue.finish(Some("gone".into()));
    // Later events and a second `stopped` are ignored.
    queue.push_event(&TunnelEvent::Connecting);
    queue.finish(None);

    let mut got = Vec::new();
    while let Some(event) = queue.pop(Duration::ZERO) {
        got.push(parse(&event));
    }
    assert_eq!(got.len(), EVENT_QUEUE_CAP);
    // 74 retries and `stopped` through 64 places: the first 11 are gone.
    assert_eq!(got[0], json!({ "type": "handshake_retry", "attempt": 11 }));
    assert_eq!(
        got[EVENT_QUEUE_CAP - 2],
        json!({ "type": "handshake_retry", "attempt": total - 1 })
    );
    assert_eq!(
        got[EVENT_QUEUE_CAP - 1],
        json!({ "type": "stopped", "error": "gone" })
    );

    // A finished, drained queue answers at once.
    let start = Instant::now();
    assert_eq!(queue.pop(WAIT), None);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn event_queue_leaves_stopped_to_finish() {
    let queue = EventQueue::new();
    queue.push_event(&TunnelEvent::Stopped { error: None });
    assert_eq!(queue.pop(Duration::ZERO), None);
    queue.push_event(&TunnelEvent::Connecting);
    assert_eq!(
        queue.pop(Duration::ZERO).map(|e| parse(&e)),
        Some(json!({ "type": "connecting" }))
    );
}

#[test]
fn event_queue_waits_up_to_the_timeout_and_wakes_on_push() {
    let queue = Arc::new(EventQueue::new());
    let start = Instant::now();
    assert_eq!(queue.pop(Duration::from_millis(50)), None);
    assert!(start.elapsed() >= Duration::from_millis(50));

    let pusher = {
        let queue = Arc::clone(&queue);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            queue.push_event(&TunnelEvent::Connecting);
        })
    };
    let start = Instant::now();
    assert!(queue.pop(WAIT).is_some());
    assert!(start.elapsed() < Duration::from_secs(5));
    pusher.join().unwrap();

    // A timeout too long to add to `Instant::now()` still works.
    queue.push_event(&TunnelEvent::Connecting);
    assert!(queue.pop(Duration::MAX).is_some());
}

#[test]
fn negative_unknown_handles_are_ignored() {
    for handle in [0, -1, i64::MIN, i64::MAX] {
        stop_tunnel(handle);
        assert_eq!(tunnel_stats(handle), None);
        let start = Instant::now();
        assert_eq!(next_event(handle, WAIT), None);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

/// A device whose first read panics, standing in for a bug in the loop.
struct PanicTun;

impl BlockingTun for PanicTun {
    fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("test device fails");
    }

    fn send(&self, packet: &[u8]) -> io::Result<usize> {
        Ok(packet.len())
    }

    fn close(&self) {}
}

#[test]
fn negative_panic_in_the_tunnel_thread_ends_with_internal_error() {
    // Nothing listens on this port: the loop never gets that far.
    let handle = launch(client_setup(9), None, || Ok(PanicTun)).unwrap();
    let mut last = None;
    while let Some(event) = next_event(handle, WAIT) {
        last = Some(parse(&event));
    }
    // A panic on a packet thread is reported as an internal error, without
    // the panic's own message.
    let last = last.expect("events");
    assert_eq!(last["type"], "stopped");
    let error = last["error"].as_str().expect("an error");
    assert!(error.starts_with(INTERNAL_ERROR), "{error}");
    assert!(!error.contains("test device fails"), "{error}");
    assert!(tunnel_stats(handle).is_some());
    stop_tunnel(handle);
    assert_eq!(tunnel_stats(handle), None);
}

#[test]
fn negative_a_failing_device_leaves_nothing_behind() {
    let err = launch(client_setup(9), None, || {
        Err::<PanicTun, _>(io::Error::other("no device"))
    })
    .unwrap_err();
    assert!(matches!(err, StartError::Setup(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "cannot start the tunnel: TUN descriptor: no device"
    );
}

/// Tunnels on real descriptors: `UnixDatagram` pairs stand in for the
/// `VpnService` descriptor (one packet per read or write, no header) and a
/// second tunnel on loopback is the server.
#[cfg(unix)]
mod fd {
    mod ios;
    use super::*;

    use std::net::UdpSocket;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;

    use alpha_cli::config::parse_and_validate_config;
    use alpha_core::{PqSeed, PqStaticKeyPair, PresharedKey, StaticKeyPair};
    use nix::fcntl::{fcntl, FcntlArg, OFlag};

    use crate::profile::pq_public_key_of;

    /// Test-only keys and ML-KEM-768 seeds (`CLAUDE.md` §6.11), like the
    /// ones above.
    const OTHER_KEY: [u8; 32] = [0x63; 32];
    const TEST_PSK: [u8; 32] = [0x64; 32];
    const DEVICE_PQ_SEED: [u8; 64] = [0x65; 64];
    const SERVER_PQ_SEED: [u8; 64] = [0x66; 64];

    /// [`client_view`] with the server's ML-KEM public key: the handshake is
    /// the post-quantum v0.2 (`SPEC.md` §4.7.4).
    fn pq_client_view(port: u16) -> ProfileView {
        let mut view = client_view(port, SERVER_KEY);
        view.peer.pq_public_key = Some(pq_public_key_of(&SERVER_PQ_SEED).unwrap());
        view
    }

    /// The queue of a running tunnel, as a `nextEvent` call that is already
    /// waiting holds it: it outlives `stop_tunnel`.
    fn queue_of(handle: i64) -> Arc<EventQueue> {
        tunnels()
            .get(&handle)
            .map(|t| Arc::clone(&t.events))
            .expect("tunnel registered")
    }

    /// A socket pair: the tunnel gets one end as its TUN descriptor, the
    /// test plays the system on the other.
    fn tun_pair() -> (OwnedFd, UnixDatagram) {
        let (system, tunnel) = UnixDatagram::pair().unwrap();
        system.set_read_timeout(Some(WAIT)).unwrap();
        (OwnedFd::from(tunnel), system)
    }

    fn free_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// The other end of a closed descriptor refuses datagrams.
    fn assert_closed(system: &UnixDatagram) {
        assert!(
            system.send(b"x").is_err(),
            "the tunnel's descriptor is still open"
        );
    }

    /// A minimal IPv4/UDP packet with a correct total length.
    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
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

    fn recv_packet(system: &UnixDatagram) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        let len = system.recv(&mut buf).expect("no packet through the tunnel");
        buf.truncate(len);
        buf
    }

    /// A server tunnel on `127.0.0.1:port` that knows the device key.
    fn start_server(port: u16, psk: bool) -> (i64, UnixDatagram) {
        start_server_with(port, psk, false)
    }

    /// [`start_server`]; with `pq` the server also has its own ML-KEM key
    /// and the device's ML-KEM public key, so it accepts only the
    /// post-quantum handshake v0.2 from the device (`SPEC.md` §4.7.4).
    fn start_server_with(port: u16, psk: bool, pq: bool) -> (i64, UnixDatagram) {
        let psk_line = if psk { "psk_file = \"/unused\"\n" } else { "" };
        let (pq_own, pq_device) = if pq {
            (
                "pq_private_key_file = \"/unused\"\n".to_owned(),
                format!(
                    "pq_public_key = \"{}\"\n",
                    pq_public_key_of(&DEVICE_PQ_SEED).unwrap()
                ),
            )
        } else {
            (String::new(), String::new())
        };
        let config = parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/unused\"\n{pq_own}listen_port = {port}\n\
             address = [\"10.77.0.1/24\", \"fd00:77::1/64\"]\n\n[[peer]]\npublic_key = \"{device}\"\n\
             {pq_device}{psk_line}allowed_ips = [\"10.77.0.2/32\", \"fd00:77::2/128\"]\n",
            device = public_key_of(&DEVICE_KEY).unwrap(),
        ))
        .unwrap();
        let psks = vec![psk.then(|| PresharedKey::from_bytes(TEST_PSK))];
        let local_pq = pq.then(|| PqStaticKeyPair::from_seed(&PqSeed::from_bytes(SERVER_PQ_SEED)));
        let setup = TunnelSetup::from_config_with_pq(
            &config,
            StaticKeyPair::from_secret_bytes(SERVER_KEY),
            local_pq,
            psks,
        )
        .unwrap()
        .with_bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let (fd, system) = tun_pair();
        let handle = launch(setup, None, move || FdTun::new(fd)).unwrap();
        wait_until_bound(port);
        (handle, system)
    }

    /// Waits until the server's UDP socket exists, so the first Init is not
    /// lost to a race (which would cost a 5 s retry). Until then the port
    /// answers with ICMP "port unreachable", reported by the next receive;
    /// afterwards the server drops the junk byte in silence (`SPEC.md` §6.6).
    fn wait_until_bound(port: u16) {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.connect(("127.0.0.1", port)).unwrap();
        probe
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let deadline = Instant::now() + WAIT;
        let mut buf = [0u8; 64];
        while Instant::now() < deadline {
            let _ = probe.send(b"x");
            match probe.recv(&mut buf) {
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return,
            }
        }
        panic!("the server never bound its port");
    }

    fn next(handle: i64) -> Value {
        parse(&next_event(handle, WAIT).expect("no event"))
    }

    fn stats(handle: i64) -> Value {
        parse(&tunnel_stats(handle).expect("tunnel registered"))
    }

    /// Sends a packet up through the client and one down through the
    /// server, checks both arrive, and returns them.
    fn exchange_packets(
        client_system: &UnixDatagram,
        server_system: &UnixDatagram,
    ) -> (Vec<u8>, Vec<u8>) {
        let up = ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            b"ping",
        );
        client_system.send(&up).unwrap();
        assert_eq!(recv_packet(server_system), up);
        let down = ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(10, 77, 0, 2),
            b"pong!",
        );
        server_system.send(&down).unwrap();
        assert_eq!(recv_packet(client_system), down);
        (up, down)
    }

    /// Checks that a client the server ignores (`SPEC.md` §6.6) only
    /// retries its handshake and never comes up, then stops it.
    fn assert_handshake_only_retries(client: i64, client_system: &UnixDatagram) {
        assert_eq!(next(client), json!({ "type": "connecting" }));
        let packet = ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            b"lost",
        );
        client_system.send(&packet).unwrap();
        // REKEY_TIMEOUT is 5 s: the second Init is the first retry.
        assert_eq!(
            next(client),
            json!({ "type": "handshake_retry", "attempt": 2 })
        );
        let stats = stats(client);
        assert_eq!(stats["rx_bytes"], json!(0));
        assert_eq!(stats["transport"], Value::Null);
        assert_eq!(stats["last_handshake_ms"], Value::Null);

        let events = queue_of(client);
        stop_tunnel(client);
        let mut rest = Vec::new();
        while let Some(event) = events.pop(WAIT) {
            rest.push(parse(&event));
        }
        let (last, before_last) = rest.split_last().unwrap();
        assert_eq!(*last, json!({ "type": "stopped", "error": null }));
        assert!(
            before_last.iter().all(|e| e["type"] == "handshake_retry"),
            "{rest:?}"
        );
    }

    fn with_probe(port: u16, v6: bool) -> (i64, UnixDatagram) {
        let mut view = client_view(port, SERVER_KEY);
        view.peer.allowed_ips = vec![if v6 { "::/0" } else { "0.0.0.0/0" }.parse().unwrap()];
        if v6 {
            view.addresses = vec!["fd00:77::2/128".parse().unwrap()];
        }
        let (fd, system) = tun_pair();
        let profile = Profile::new(view, &DEVICE_KEY, None, None).unwrap();
        (start_tunnel(fd, &profile).unwrap(), system)
    }

    #[test]
    fn probe_uses_alpha_for_both_families_and_rejects_plaintext() {
        use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

        for v6 in [false, true] {
            let port = free_udp_port();
            let (server, system) = start_server(port, false);
            let (client, phone) = with_probe(port, v6);
            assert!(check_exit(client, !v6).is_none());
            let worker = std::thread::spawn(move || check_exit(client, v6));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                system.set_nonblocking(true).unwrap();
                phone.set_nonblocking(true).unwrap();
                let link = tokio::net::UnixDatagram::from_std(system).unwrap();
                let (stream, mut peer) = duplex(4096);
                let observed = std::cell::Cell::new(false);
                let handshake = async {
                    // A genuine TLS ClientHello crossed the encrypted tunnel.
                    let mut head = [0; 6];
                    peer.read_exact(&mut head).await.unwrap();
                    assert_eq!(head[0], 22);
                    observed.set(true);
                    assert_eq!(head[5], 1);
                    // The host TUN does not receive the replies intended for
                    // the probe. Check while it still waits for the response:
                    // once it closes, a late ACK is no longer intercepted.
                    assert_eq!(
                        phone.recv(&mut [0; 64]).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    peer.write_all(b"HTTP/1.1 200 OK\r\n\r\nip=192.0.2.1\nloc=SE\n")
                        .await
                        .unwrap();
                    let _ = peer.read_to_end(&mut Vec::new()).await;
                };
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::select! {
                        _ = crate::egress::test_server(&link, v6, stream) => {}
                        _ = handshake => {}
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "v6={v6} hello={} done={}",
                        observed.get(),
                        worker.is_finished()
                    )
                });
                assert!(observed.get());
            });
            assert!(worker.join().unwrap().is_none());
            stop_tunnel(client);
            stop_tunnel(server);
        }
    }

    #[test]
    fn probe_is_exclusive_preserves_other_flows_and_stops_with_the_profile() {
        assert!(probe::Probe::new(&client_view(1024, SERVER_KEY)).is_none());
        let port = free_udp_port();
        let (server, system) = start_server(port, false);
        let (client, phone) = with_probe(port, false);
        let worker = std::thread::spawn(move || check_exit(client, false));
        let syn = recv_packet(&system);
        let tcp = smoltcp::wire::TcpPacket::new_checked(&syn[20..]).unwrap();
        assert!(tcp.syn());
        assert_eq!(tcp.dst_port(), 443);
        let here = Ipv4Addr::new(10, 77, 0, 2);
        let there = Ipv4Addr::new(1, 1, 1, 1);
        assert_eq!(syn[16..20], there.octets());
        assert!(check_exit(client, false).is_none());
        let mut reply = syn.clone();
        reply[12..16].copy_from_slice(&there.octets());
        reply[16..20].copy_from_slice(&here.octets());
        reply[20..22].copy_from_slice(&443u16.to_be_bytes());
        reply[22..24].copy_from_slice(&tcp.src_port().to_be_bytes());
        assert!(crate::egress::is_reply(&reply, here.into(), tcp.src_port()));
        reply[23] ^= 1;
        system.send(&reply).unwrap();
        assert_eq!(recv_packet(&phone), reply);
        exchange_packets(&phone, &system);
        let since = std::time::Instant::now();
        stop_tunnel(client);
        assert!(worker.join().unwrap().is_none());
        assert!(since.elapsed() < Duration::from_secs(3));
        assert!(check_exit(client, false).is_none());
        stop_tunnel(server);
    }

    #[test]
    fn fd_tun_moves_one_packet_per_call() {
        let (fd, system) = tun_pair();
        let tun = FdTun::new(fd).unwrap();
        let flags = OFlag::from_bits_retain(fcntl(tun.file.as_fd(), FcntlArg::F_GETFL).unwrap());
        assert!(flags.contains(OFlag::O_NONBLOCK));

        let mut buf = [0u8; 64];
        // Nothing queued: `try_recv` does not wait.
        let err = tun.try_recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        system.send(b"first packet").unwrap();
        system.send(b"second").unwrap();
        let len = tun.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"first packet");
        let len = tun.try_recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"second");
        assert_eq!(tun.send(b"down").unwrap(), 4);
        assert_eq!(recv_packet(&system), b"down");

        // A packet that arrives while `recv` waits wakes it.
        let sender = std::thread::spawn({
            let system = system.try_clone().unwrap();
            move || {
                std::thread::sleep(Duration::from_millis(50));
                system.send(b"late").unwrap();
            }
        });
        let len = tun.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"late");
        sender.join().unwrap();

        // An empty read is the end of the device, not a packet.
        system.send(b"").unwrap();
        let err = tun.recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        drop(tun);
        assert_closed(&system);
    }

    #[test]
    fn negative_close_wakes_a_waiting_read_and_a_waiting_write() {
        let (fd, system) = tun_pair();
        let tun = Arc::new(FdTun::new(fd).unwrap());

        // A read with nothing queued waits until `close`.
        let reader = std::thread::spawn({
            let tun = Arc::clone(&tun);
            move || {
                let mut buf = [0u8; 64];
                tun.recv(&mut buf)
            }
        });
        // A write to a full device waits until `close` as well.
        let packet = [0x45u8; 1024];
        while tun
            .file
            .try_clone()
            .map(|f| {
                use std::io::Write;
                (&f).write(&packet)
            })
            .unwrap()
            .is_ok()
        {}
        let writer = std::thread::spawn({
            let tun = Arc::clone(&tun);
            move || tun.send(&packet)
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!reader.is_finished() && !writer.is_finished());

        let asked = Instant::now();
        tun.close();
        let read = reader.join().unwrap();
        let written = writer.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(1));
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        // Every later wait fails at once too.
        let mut buf = [0u8; 64];
        assert_eq!(
            tun.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        drop(tun);
        drop(system);
    }

    #[test]
    fn packets_cross_the_tunnel_and_events_follow() {
        for psk in [false, true] {
            let port = free_udp_port();
            let (server, server_system) = start_server(port, psk);
            let (fd, client_system) = tun_pair();
            let client = start_tunnel_from_parts(
                fd,
                &client_view(port, SERVER_KEY).to_json().unwrap(),
                &DEVICE_KEY,
                psk.then_some(&TEST_PSK[..]),
                None,
                None,
            )
            .unwrap();
            assert!(client > 0 && server > 0 && client != server);
            assert_eq!(next(client), json!({ "type": "connecting" }));

            let (up, down) = exchange_packets(&client_system, &server_system);
            assert_eq!(next(client), json!({ "type": "up", "transport": "udp" }));

            // The receive counter moves right after the packet is written.
            let deadline = Instant::now() + WAIT;
            while stats(client)["rx_bytes"] != json!(down.len()) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let stats = stats(client);
            assert_eq!(stats["rx_bytes"], json!(down.len()));
            assert_eq!(stats["tx_bytes"], json!(up.len()));
            assert_eq!(stats["transport"], json!("udp"));
            assert_eq!(stats["endpoint"], json!(format!("udp://127.0.0.1:{port}")));
            // The wall clock can jump during the exchange. Compare the app's
            // timestamp with the one published by this live tunnel.
            let published = tunnels()[&client].control.stats();
            let handshake = published.last_handshake.unwrap();
            let millis = handshake.duration_since(UNIX_EPOCH).unwrap().as_millis();
            assert!(millis > 0);
            assert_eq!(stats["last_handshake_ms"], json!(millis));

            let events = queue_of(client);
            stop_tunnel(client);
            assert_eq!(
                events.pop(WAIT).map(|e| parse(&e)),
                Some(json!({ "type": "stopped", "error": null }))
            );
            assert_eq!(events.pop(WAIT), None);
            assert_eq!(next_event(client, WAIT), None);
            assert_eq!(tunnel_stats(client), None);
            assert_closed(&client_system);
            // Idempotent.
            stop_tunnel(client);

            stop_tunnel(server);
            assert_closed(&server_system);
        }
    }

    /// The journal of the process (`crate::journal`): what the app and the
    /// client loop note, one after the other.
    #[test]
    fn the_journal_of_the_app_tells_of_a_tunnel() {
        use base64::Engine as _;

        use crate::journal;

        assert_eq!(journal::read(0), None);
        assert!(journal::of_tunnel("home").is_none());
        // Without a journal nothing is noted, and nothing fails.
        journal::note(Some("home"), r#"{"code":"stopped"}"#);
        journal::clear();

        let dir = std::env::temp_dir().join(format!("alpha-android-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        journal::open(dir.join("journal"));
        journal::open(dir.join("another"));
        journal::note(Some("home"), r#"{"code":"start","restored":true}"#);
        // Not events: left out.
        for event in [
            "",
            "{}",
            "[]",
            r#"{"code":"no such code"}"#,
            r#"{"code":"failed"}"#,
        ] {
            journal::note(Some("home"), event);
        }

        let port = free_udp_port();
        let (server, server_system) = start_server(port, true);
        let (fd, client_system) = tun_pair();
        let view = client_view(port, SERVER_KEY).to_json().unwrap();
        let client = start_tunnel_from_parts(
            fd,
            &view,
            &DEVICE_KEY,
            Some(&TEST_PSK),
            None,
            journal::of_tunnel("home"),
        )
        .unwrap();
        exchange_packets(&client_system, &server_system);
        while next(client)["type"] != "up" {}
        stop_tunnel(client);
        stop_tunnel(server);
        journal::note(Some("home"), r#"{"code":"stopped"}"#);

        let text = journal::read(0).unwrap();
        let page = parse(&text);
        let entries = page["entries"].as_array().unwrap();
        let address = format!("127.0.0.1:{port}");
        let events: Vec<_> = entries.iter().map(|e| e["event"].clone()).collect();
        assert_eq!(
            events,
            [
                json!({ "code": "start", "restored": true }),
                json!({ "code": "connecting", "udp": address }),
                json!({ "code": "connected", "transport": "udp", "server": address }),
                json!({ "code": "stopped" }),
            ]
        );
        assert!(entries.iter().all(|e| e["tunnel"] == "home"));
        for key in [DEVICE_KEY, TEST_PSK] {
            assert!(!text.contains(&base64::engine::general_purpose::STANDARD.encode(key)));
        }
        assert!(dir.join("journal").exists() && !dir.join("another").exists());

        journal::clear();
        let page = parse(&journal::read(page["next"].as_u64().unwrap()).unwrap());
        assert_eq!(page["entries"], json!([]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_quantum_profile_brings_the_tunnel_up() {
        let port = free_udp_port();
        // The server has the device's ML-KEM key, so it accepts the device
        // only over the handshake v0.2 (`SPEC.md` §4.7.4).
        let (server, server_system) = start_server_with(port, true, true);
        let (fd, client_system) = tun_pair();
        let client = start_tunnel_from_parts(
            fd,
            &pq_client_view(port).to_json().unwrap(),
            &DEVICE_KEY,
            Some(&TEST_PSK),
            Some(&DEVICE_PQ_SEED),
            None,
        )
        .unwrap();
        assert_eq!(next(client), json!({ "type": "connecting" }));
        let (_, down) = exchange_packets(&client_system, &server_system);
        assert_eq!(next(client), json!({ "type": "up", "transport": "udp" }));
        let deadline = Instant::now() + WAIT;
        while stats(client)["rx_bytes"] != json!(down.len()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(stats(client)["rx_bytes"], json!(down.len()));
        assert!(stats(client)["last_handshake_ms"].is_u64());

        stop_tunnel(client);
        assert_closed(&client_system);
        stop_tunnel(server);
        assert_closed(&server_system);
    }

    #[test]
    fn negative_wrong_server_key_retries_and_never_comes_up() {
        let port = free_udp_port();
        let (server, _server_system) = start_server(port, false);
        let (fd, client_system) = tun_pair();
        // The server has SERVER_KEY: it cannot open the Init and stays
        // silent (`SPEC.md` §6.6).
        let profile = Profile::new(client_view(port, OTHER_KEY), &DEVICE_KEY, None, None).unwrap();
        let client = start_tunnel(fd, &profile).unwrap();
        assert_handshake_only_retries(client, &client_system);
        stop_tunnel(server);
    }

    #[test]
    fn negative_classic_handshake_from_a_post_quantum_device_is_refused() {
        let port = free_udp_port();
        // The server has the device's ML-KEM key; the profile has the
        // device's seed but not the server's ML-KEM key, so the client
        // speaks v0.1. The server must not fall back to it: it stays
        // silent (`SPEC.md` §4.7.4, downgrade protection).
        let (server, _server_system) = start_server_with(port, false, true);
        let (fd, client_system) = tun_pair();
        let profile = Profile::new(
            client_view(port, SERVER_KEY),
            &DEVICE_KEY,
            None,
            Some(&DEVICE_PQ_SEED),
        )
        .unwrap();
        let client = start_tunnel(fd, &profile).unwrap();
        assert_handshake_only_retries(client, &client_system);
        stop_tunnel(server);
    }

    #[test]
    fn negative_tunnel_that_ends_on_its_own_reports_why() {
        let (fd, system) = tun_pair();
        let client = start_tunnel_from_parts(
            fd,
            &client_view(free_udp_port(), SERVER_KEY).to_json().unwrap(),
            &DEVICE_KEY,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(next(client), json!({ "type": "connecting" }));
        // What a dead TUN device reads as.
        system.send(b"").unwrap();
        let stopped = next(client);
        assert_eq!(stopped["type"], "stopped");
        let error = stopped["error"].as_str().unwrap();
        assert!(error.contains("TUN descriptor closed"), "{error}");

        // The descriptor is closed with the loop, the handle stays until
        // `stop_tunnel`, and the event stream has ended.
        assert_closed(&system);
        let start = Instant::now();
        assert_eq!(next_event(client, WAIT), None);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(tunnel_stats(client).is_some());
        stop_tunnel(client);
        assert_eq!(tunnel_stats(client), None);
    }

    /// One refused start: profile JSON, private key, PSK, ML-KEM seed,
    /// expected message.
    type BadStart<'a> = (
        &'a str,
        &'a [u8],
        Option<&'a [u8]>,
        Option<&'a [u8]>,
        &'a str,
    );

    #[test]
    fn negative_bad_profile_or_keys_are_refused_and_close_the_fd() {
        let view = client_view(free_udp_port(), SERVER_KEY).to_json().unwrap();
        let own_key = client_view(1, DEVICE_KEY).to_json().unwrap();
        let pq_view = pq_client_view(free_udp_port()).to_json().unwrap();
        let cases: [BadStart<'_>; 8] = [
            ("{not json", &DEVICE_KEY, None, None, "invalid profile JSON"),
            (
                "{\"addresses\":[]}",
                &DEVICE_KEY,
                None,
                None,
                "invalid profile JSON",
            ),
            (
                &view,
                &DEVICE_KEY[..31],
                None,
                None,
                "private key must be 32 bytes",
            ),
            (
                &view,
                &DEVICE_KEY,
                Some(&TEST_PSK[..16]),
                None,
                "PSK must be 32 bytes",
            ),
            (&own_key, &DEVICE_KEY, None, None, "own public key"),
            (
                &view,
                &DEVICE_KEY,
                None,
                Some(&DEVICE_PQ_SEED[..63]),
                "ML-KEM private key must be 64 bytes",
            ),
            (
                &pq_view,
                &DEVICE_KEY,
                None,
                Some(&[0x65; 65]),
                "ML-KEM private key must be 64 bytes",
            ),
            // The server's ML-KEM key without the device's own.
            (
                &pq_view,
                &DEVICE_KEY,
                None,
                None,
                "peer.pq_public_key needs interface.pq_private_key",
            ),
        ];
        for (json, key, psk, pq, expected) in cases {
            let (fd, system) = tun_pair();
            let err = start_tunnel_from_parts(fd, json, key, psk, pq, None).unwrap_err();
            assert!(matches!(err, StartError::Profile(_)), "{err:?}");
            let msg = err.to_string();
            assert!(msg.contains(expected), "{msg}");
            assert_closed(&system);
        }
    }

    #[test]
    fn negative_descriptor_that_cannot_be_polled_is_refused() {
        // A regular file is no TUN device: it would read as its end at once.
        let dir = std::env::temp_dir().join(format!("alpha-android-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-a-tun");
        let file = std::fs::File::create(&path).unwrap();
        let profile = Profile::new(client_view(9, SERVER_KEY), &DEVICE_KEY, None, None).unwrap();
        let err = start_tunnel(OwnedFd::from(file), &profile).unwrap_err();
        assert!(matches!(err, StartError::Setup(_)), "{err:?}");
        assert!(err.to_string().contains("TUN descriptor"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
