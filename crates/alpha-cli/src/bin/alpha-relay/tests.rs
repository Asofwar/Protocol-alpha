use std::fs::{self, DirBuilder, Permissions};
use std::net::SocketAddr;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use alpha_cli::client::udp_batch;
use alpha_cli::journal::{Event, HttpsFailure, Journal, TunnelJournal};
use alpha_cli::keys::write_secret_file;
use alpha_cli::transport::https::{server_tls_config, start_server, HttpsHub, HttpsServerSettings};
use alpha_cli::transport::https_client::{start_client_with_journal, HttpsFraming};
use alpha_core::constants::MAX_WS_MESSAGE;
use rand_core::{OsRng, RngCore};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use super::{relay, settings::Args};

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("alpha-relay-{:016x}", OsRng.next_u64()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["exit.test".into()]).unwrap();
        write_secret_file(&dir.join("ca"), &cert.cert.pem()).unwrap();
        write_secret_file(&dir.join("key"), &cert.signing_key.serialize_pem()).unwrap();
        write_secret_file(&dir.join("path"), "/test/opaque").unwrap();
        Self(dir)
    }

    fn args(&self) -> Args {
        Args {
            buffers: Default::default(),
            udp_bind: "127.0.0.1:48001".parse().unwrap(),
            udp_peer: "127.0.0.1:48002".parse().unwrap(),
            https_peer: "[::1]:48003".parse().unwrap(),
            tls_name: "exit.test".into(),
            path_file: self.0.join("path"),
            ca_file: self.0.join("ca"),
            tcp_bbr: false,
            stats_interval_secs: None,
        }
    }

    async fn server(&self, http2: bool) -> (Arc<HttpsHub>, Receiver<(SocketAddr, Vec<u8>)>) {
        let (tx, rx) = sync_channel(64);
        let server = start_server(
            HttpsServerSettings {
                listen: "[::1]:0".parse().unwrap(),
                tls: server_tls_config(&self.0.join("ca"), &self.0.join("key")).unwrap(),
                ws_path: "/test/opaque".into(),
                site_dir: None,
                http2,
                tcp_bbr: false,
            },
            tx,
        )
        .await
        .unwrap();
        (server, rx)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn only_one_udp_pair_and_one_h2_ipv6_address() {
    let files = Files::new();
    let args = files.args();
    let settings = args.settings().unwrap();
    assert_eq!(settings.framing, HttpsFraming::H2);
    assert_eq!(settings.addrs, [args.https_peer]);
    for bad in [
        "[::]:123",
        "[::ffff:127.0.0.1]:123",
        "[ff02::1]:123",
        "[::1]:0",
        "127.0.0.1:123",
    ] {
        let mut args = files.args();
        args.https_peer = bad.parse().unwrap();
        assert!(args.settings().is_err());
    }
    for bad in [
        "0.0.0.0:123",
        "127.0.0.1:0",
        "255.255.255.255:123",
        "224.0.0.1:123",
        "[::1]:123",
        "127.0.0.1:48001",
    ] {
        let mut args = files.args();
        args.udp_peer = bad.parse().unwrap();
        assert!(args.settings().is_err());
    }
}

#[test]
fn reject_public_files_symlinks_extra_anchors_and_malformed_paths() {
    let files = Files::new();
    let args = files.args();
    fs::set_permissions(&args.path_file, Permissions::from_mode(0o644)).unwrap();
    assert!(args.settings().is_err());
    fs::remove_file(&args.path_file).unwrap();
    let target = files.0.join("target");
    write_secret_file(&target, "/test/opaque").unwrap();
    symlink(target, &args.path_file).unwrap();
    assert!(args.settings().is_err());
    fs::remove_file(&args.path_file).unwrap();
    write_secret_file(&args.path_file, "/private?bad").unwrap();
    let error = args.settings().err().unwrap().to_string();
    assert!(!error.contains("private"));
    fs::write(&args.path_file, "/ok").unwrap();
    let cert = fs::read_to_string(&args.ca_file).unwrap();
    fs::write(&args.ca_file, cert.repeat(2)).unwrap();
    assert!(args.settings().is_err());
    fs::write(&args.ca_file, "").unwrap();
    assert!(args.settings().is_err());
}

async fn next(rx: &Receiver<(SocketAddr, Vec<u8>)>) -> (SocketAddr, Vec<u8>) {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(message) = rx.try_recv() {
                return message;
            }
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn fails_closed_on_untrusted_ca_wrong_name_bad_path_or_missing_h2() {
    let files = Files::new();
    let other = Files::new();
    let (server, _rx) = files.server(true).await;
    let (http1, _rx1) = files.server(false).await;
    for (exit, ca, name, path, reason) in [
        (
            &server,
            &other,
            "exit.test",
            "/test/opaque",
            HttpsFailure::Certificate,
        ),
        (
            &server,
            &files,
            "bad.test",
            "/test/opaque",
            HttpsFailure::Certificate,
        ),
        (&server, &files, "exit.test", "/wrong", HttpsFailure::Status),
        (
            &http1,
            &files,
            "exit.test",
            "/test/opaque",
            HttpsFailure::NoHttp2,
        ),
    ] {
        let mut args = ca.args();
        args.https_peer = exit.local_addr();
        args.tls_name = name.into();
        fs::write(&args.path_file, path).unwrap();
        let events = Arc::new(Journal::new());
        let journal = TunnelJournal::new(events.clone(), "test");
        let (tx, _rx) = sync_channel(1);
        let client = start_client_with_journal(args.settings().unwrap(), tx, Some(journal));
        client.set_enabled(true);
        let event = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(entry) = events.read(0).entries.into_iter().next() {
                    return entry.event;
                }
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(event, Event::HttpsFailed { reason: actual, .. } if actual == reason));
        assert!(!client.is_connected());
    }
}

#[tokio::test]
async fn carries_opaque_messages_only_between_the_fixed_peers() {
    relay_roundtrip(None).await;
}

async fn relay_roundtrip(stats: Option<Arc<super::stats::Stats>>) {
    let files = Files::new();
    let mut args = files.args();
    let (server, rx) = files.server(true).await;
    let router = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let observed = udp.try_clone().unwrap();
    // Exercise already-enabled GRO as well as kernels without that option.
    let _ = udp_batch::enable_gro(&udp);
    let bind = udp.local_addr().unwrap();
    args.udp_bind = bind;
    args.udp_peer = router.local_addr().unwrap();
    args.https_peer = server.local_addr();
    let relay = tokio::spawn(relay::forward(
        udp,
        args.udp_peer,
        args.settings().unwrap(),
        args.buffers,
        stats.clone(),
    ));
    // Retry as UDP would while the TLS handshake is in progress.
    timeout(Duration::from_secs(5), async {
        loop {
            router.send_to(&[1; 1400], bind).await.unwrap();
            sleep(Duration::from_millis(20)).await;
            if let Ok((_, packet)) = rx.try_recv() {
                assert_eq!(packet, vec![1; 1400]);
                break;
            }
        }
    })
    .await
    .unwrap();
    stranger.send_to(&[2; 1400], bind).await.unwrap();
    router
        .send_to(&[3; MAX_WS_MESSAGE + 1], bind)
        .await
        .unwrap();
    router.send_to(&[], bind).await.unwrap();
    router.send_to(&[4; 30], bind).await.unwrap();
    let (client, packet) = loop {
        let msg = next(&rx).await;
        if msg.1 != [1; 1400] {
            break msg;
        }
    };
    assert_eq!(packet, vec![4; 30]);
    let reply = vec![5; MAX_WS_MESSAGE];
    assert!(server.send(client, &reply));
    let mut buf = [0; MAX_WS_MESSAGE];
    let (n, src) = timeout(Duration::from_secs(3), router.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src, bind);
    assert_eq!(&buf[..n], reply);
    assert!(stranger.try_recv(&mut buf).is_err());
    let router = router.into_std().unwrap();
    let packets = [&[6; 1410][..], &[7; 1410], &[8; 29]];
    if udp_batch::send_segments(&router, bind, &packets).is_err() {
        for packet in packets {
            router.send_to(packet, bind).unwrap();
        }
    }
    // A joined read can exceed MAX_WS_MESSAGE. Its short final datagram
    // must be checked on its own, even if the first two are valid.
    router.send_to(&[9; 30], bind).unwrap();
    for packet in [&[6; 1410][..], &[7; 1410], &[9; 30]] {
        assert_eq!(next(&rx).await.1, packet);
    }
    relay.abort();
    assert!(relay.await.unwrap_err().is_cancelled());
    if let Some(stats) = stats {
        let socket = socket2::SockRef::from(&observed);
        let sample = stats.snapshot(0);
        assert_eq!(
            sample["udp_rcvbuf_bytes"],
            socket.recv_buffer_size().unwrap()
        );
        assert_eq!(
            sample["udp_sndbuf_bytes"],
            socket.send_buffer_size().unwrap()
        );
    }
}

#[tokio::test]
async fn stats_cover_both_directions_without_changing_the_payload() {
    let stats = Arc::new(super::stats::Stats::default());
    relay_roundtrip(Some(stats.clone())).await;
    let sample = stats.snapshot(0);
    assert_eq!(sample["udp_sent"], 1);
    assert_eq!(sample["udp_send_failed"], 0);
    // Empty, oversized, and the short final GRO segment.
    assert_eq!(sample["udp_filtered"], 3);
    assert!(sample["https_queued"].as_u64().unwrap() >= 5);
}

#[test]
fn stats_interval_is_optional_and_bounded() {
    use clap::Parser;
    let args = [
        "alpha-relay",
        "--udp-bind",
        "127.0.0.1:1",
        "--udp-peer",
        "127.0.0.1:2",
        "--https-peer",
        "[::1]:3",
        "--tls-name",
        "exit.test",
        "--ca-file",
        "ca",
        "--path-file",
        "path",
    ];
    assert!(Args::try_parse_from(args)
        .unwrap()
        .stats_interval_secs
        .is_none());
    let parse = |n| Args::try_parse_from(args.into_iter().chain(["--stats-interval-secs", n]));
    for n in ["0", "3601", "-1", "1.5"] {
        assert!(parse(n).is_err());
    }
    for n in ["1", "3600"] {
        assert_eq!(parse(n).unwrap().stats_interval_secs, n.parse().ok());
    }
}

#[tokio::test]
async fn stats_distinguish_no_session_from_a_full_queue() {
    use alpha_cli::transport::https_client::start_client;
    use alpha_core::constants::WS_SEND_QUEUE;

    let stats = super::stats::Stats::start(1).unwrap();
    let files = Files::new();
    let (server, _rx) = files.server(true).await;
    let mut args = files.args();
    args.https_peer = server.local_addr();
    let (tx, _inbound) = sync_channel(1);
    let client = start_client(args.settings().unwrap(), tx);
    let packet = [1; 30];
    stats.enqueued(Some(client.send(&packet)));
    let offline = stats.snapshot(0);
    assert_eq!(offline["https_rejected"], 1);
    assert_eq!(offline["https_queue_full"], 0);

    client.set_enabled(true);
    timeout(Duration::from_secs(5), async {
        while !client.is_connected() {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    // On this single-threaded runtime no drain can run until the next await.
    for _ in 0..WS_SEND_QUEUE {
        assert!(client.send(&packet));
    }
    stats.enqueued(Some(client.send(&packet)));
    let full = stats.snapshot(1);
    assert_eq!(full["https_rejected"], 2);
    assert_eq!(full["https_queue_full"], 1);
    assert!(full["outer_tcp_retransmits"].is_u64());
}
