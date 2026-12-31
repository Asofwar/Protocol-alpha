use std::time::Instant;

use alpha_cli::transport::https_client::{
    client_tls_config_with_ca_file, start_client, HttpsClientSettings, HttpsFraming,
};
use alpha_core::{Endpoint, PeerId};
use rand_core::{OsRng, RngCore};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};

use super::*;
use crate::bridge::tests::{hosts, sent, PACKET};

const LIMIT: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(10);

/// One endpoint of the route with a real clock, as `alpha up` runs it.
struct Host {
    endpoint: Endpoint,
    bridge: PeerAddr,
    start: Instant,
}

impl Host {
    fn new(endpoint: Endpoint, bridge: PeerAddr) -> Self {
        Self {
            endpoint,
            bridge,
            start: Instant::now(),
        }
    }

    fn hello(&mut self) -> Vec<u8> {
        let now = self.start.elapsed();
        let to = self.bridge;
        let endpoint = &mut self.endpoint;
        sent(endpoint.start_handshake_via(now, wall().unwrap(), PeerId(0), to, &mut OsRng)).1
    }

    fn seal(&mut self, packet: &[u8]) -> Vec<u8> {
        let now = self.start.elapsed();
        let endpoint = &mut self.endpoint;
        sent(endpoint.send_ip_packet(now, wall().unwrap(), PeerId(0), packet, &mut OsRng)).1
    }

    fn receive(&mut self, data: &[u8]) -> Vec<Action> {
        let now = self.start.elapsed();
        self.endpoint
            .handle_datagram(now, wall().unwrap(), self.bridge, data, &mut OsRng)
    }

    fn delivered(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        self.receive(data)
            .into_iter()
            .find_map(|action| match action {
                Action::DeliverIpPacket { bytes, .. } => Some(bytes),
                _ => None,
            })
    }
}

/// Self-signed certificate for `127.0.0.1` in files that go away on drop.
struct Cert(std::path::PathBuf);

impl Cert {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("alpha-bridge-{:016x}", OsRng.next_u64()));
        std::fs::create_dir(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        std::fs::write(dir.join("cert"), cert.cert.pem()).unwrap();
        let key = cert.signing_key.serialize_pem();
        alpha_cli::keys::write_secret_file(&dir.join("key"), &key).unwrap();
        Self(dir)
    }
}

impl Drop for Cert {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn next<T>(mut poll: impl FnMut() -> Option<T>) -> T {
    timeout(LIMIT, async {
        loop {
            if let Some(value) = poll() {
                return value;
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .expect("no answer from the bridge")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carries_packets_over_real_sockets_and_stops_on_request() {
    let (bridge, router, exit) = hosts();
    let udp = bind("127.0.0.1:0".parse().unwrap(), Default::default()).unwrap();
    let entry = udp.local_addr().unwrap();
    let cert = Cert::new();
    let (tx, rx) = mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
    let tls = alpha_cli::transport::https::server_tls_config;
    // The policy admits IPv6 listeners only. The adapter does not depend on
    // the address family, so the test also runs where IPv6 is missing.
    let settings = HttpsServerSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: tls(&cert.0.join("cert"), &cert.0.join("key")).unwrap(),
        ws_path: "/test/bridge".into(),
        site_dir: None,
        http2: true,
        tcp_bbr: false,
    };
    let hub = start_server(settings, tx).await.unwrap();
    let listener = hub.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(serve(udp, hub, rx, bridge, async {
        let _ = stopped.await;
    }));

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(entry).unwrap();
    socket.set_nonblocking(true).unwrap();
    let read_udp = || {
        let mut buf = [0; MAX_WS_MESSAGE];
        socket.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    };
    let (tx, from_bridge) = mpsc::sync_channel(64);
    let client = start_client(
        HttpsClientSettings {
            host: "127.0.0.1".into(),
            port: listener.port(),
            addrs: vec![listener],
            late_addrs: None,
            ws_path: "/test/bridge".into(),
            tls: client_tls_config_with_ca_file(&cert.0.join("cert")).unwrap(),
            framing: HttpsFraming::H2,
            tcp_bbr: false,
        },
        tx,
    );
    client.set_enabled(true);
    next(|| client.is_connected().then_some(())).await;

    let mut router = Host::new(router, PeerAddr::Udp(entry));
    let mut exit = Host::new(exit, PeerAddr::Https(listener));
    // Invalid input, including a truncated datagram, gets no answer (SPEC §6.6).
    for junk in [0, 1, 100, MAX_WS_MESSAGE + 1] {
        socket.send(&vec![7; junk]).unwrap();
    }
    sleep(Duration::from_millis(100)).await;
    assert!(read_udp().is_none());

    socket.send(&router.hello()).unwrap();
    let answer = next(read_udp).await;
    socket.send(&sent(router.receive(&answer)).1).unwrap();
    assert!(client.send(&exit.hello()));
    let (_, answer) = next(|| from_bridge.try_recv().ok()).await;
    assert!(client.send(&sent(exit.receive(&answer)).1));

    // The bridge drops data until the other leg is confirmed, so repeat it.
    let got = next(|| {
        socket.send(&router.seal(&PACKET)).unwrap();
        let (_, data) = from_bridge.try_recv().ok()?;
        exit.delivered(&data)
    })
    .await;
    assert_eq!((got[8], &got[12..]), (63, &PACKET[12..]));
    let mut reply = PACKET;
    reply.swap(13, 17);
    assert!(client.send(&exit.seal(&reply)));
    let got = next(|| router.delivered(&read_udp()?)).await;
    assert_eq!((got[8], &got[12..]), (63, &reply[12..]));

    stop.send(()).unwrap();
    timeout(LIMIT, server).await.unwrap().unwrap().unwrap();
    // Both blocking readers notice the stop and release the UDP port.
    next(|| UdpSocket::bind(entry).ok()).await;
}
