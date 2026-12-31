use super::*;
use clap::Parser;

#[cfg(feature = "routeros")]
#[test]
fn routeros_checks_only_the_current_container_and_one_family() {
    let accepts = |args: &[&str]| {
        crate::Cli::try_parse_from(["alpha", "routeros"].iter().chain(args)).is_ok()
    };
    assert!(accepts(&["client"]));
    assert!(accepts(&["check-exit", "v4"]));
    assert!(accepts(&["check-exit", "v6"]));
    assert!(!accepts(&["server"]));
    assert!(!accepts(&["client", "server.toml"]));
    assert!(!accepts(&["check-exit"]));
    assert!(!accepts(&["check-exit", "both"]));
    assert!(!accepts(&["check-exit", "v4", "--interface", "eth0"]));
    assert!(!accepts(&[
        "check-exit",
        "v6",
        "--url",
        "https://example.invalid"
    ]));
}

#[cfg(feature = "openwrt")]
#[test]
fn openwrt_exit_requires_a_specific_interface_and_one_family() {
    let accepts = |args: &[&str]| {
        crate::Cli::try_parse_from(["alpha", "openwrt", "check-exit"].iter().chain(args)).is_ok()
    };
    assert!(accepts(&["alpha0", "v4"]));
    assert!(accepts(&["alpha0", "v6"]));
    assert!(!accepts(&["alpha0"]));
    assert!(!accepts(&["alpha0", "both"]));
    assert!(!accepts(&[
        "alpha0",
        "v4",
        "--url",
        "https://example.invalid"
    ]));
}

#[cfg(feature = "keenetic")]
#[test]
fn keenetic_exit_requires_a_specific_slot_and_one_family() {
    let accepts = |args: &[&str]| {
        crate::Cli::try_parse_from(["alpha", "keenetic", "check-exit"].iter().chain(args)).is_ok()
    };
    assert!(accepts(&["--slot", "0", "v4"]));
    assert!(accepts(&["--slot", "15", "v6"]));
    assert!(!accepts(&["v4"]));
    assert!(!accepts(&["--slot", "16", "v4"]));
    assert!(!accepts(&["--slot", "1", "both"]));
    assert!(!accepts(&[
        "--slot",
        "1",
        "v4",
        "--url",
        "https://example.invalid"
    ]));
}

fn client() -> crate::config::Config {
    let key = crate::keys::generate_private_key_b64();
    let public = crate::keys::derive_public_key_b64(&key).unwrap();
    crate::config::parse_and_validate_config(&format!(
        r#"
        [interface]
        private_key_file = "unused"
        address = ["10.7.0.4/24", "fd77::5/64"]
        [[peer]]
        public_key = "{public}"
        allowed_ips = ["1.1.1.1/32", "2606:4700:4700::/48"]
        endpoint = "192.0.2.7:51720"
    "#
    ))
    .unwrap()
}

#[test]
fn only_the_selected_family_and_an_allowed_destination_are_eligible() {
    let mut cfg = client();
    assert_eq!(
        target(&cfg, Family::V4),
        Some(("10.7.0.4".parse().unwrap(), "1.1.1.1".parse().unwrap()))
    );
    assert_eq!(
        target(&cfg, Family::V6),
        Some((
            "fd77::5".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap()
        ))
    );
    cfg.interface.address.pop();
    assert!(target(&cfg, Family::V6).is_none());
    cfg.peers[0].allowed_ips[0] = "10.0.0.0/8".parse().unwrap();
    assert!(target(&cfg, Family::V4).is_none());
}

#[test]
fn never_check_a_listener_or_select_a_peer_implicitly() {
    let mut cfg = client();
    cfg.interface.listen_port = Some(51820);
    assert!(target(&cfg, Family::V4).is_none());
    cfg.interface.listen_port = None;
    cfg.peers.push(cfg.peers[0].clone());
    assert!(target(&cfg, Family::V4).is_none());
    cfg.peers.clear();
    assert!(target(&cfg, Family::V4).is_none());
}

#[tokio::test]
async fn panel_queries_only_the_selected_worker() {
    let pid = std::process::id();
    let name = format!("pa{pid}");
    let listener = UnixListener::bind(channel("test", &name)).unwrap();
    if !geteuid().is_root() {
        assert!(check("test", &name, Family::V6, Some(pid)).await.is_none());
        return;
    }
    for expected in [pid + 1, pid] {
        let worker = async {
            let (mut peer, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let request = read_family(&mut peer).await;
            if expected == pid {
                assert_eq!(request, Some(Family::V6));
                peer.write_all(b"ip=2001:db8::4\nloc=GB\n").await.unwrap();
            } else {
                assert_eq!(request, None);
            }
        };
        let (exit, ()) = tokio::join!(check("test", &name, Family::V6, Some(expected)), worker);
        assert_eq!(exit.is_some(), expected == pid);
        if let Some(exit) = exit {
            assert_eq!(exit.ip.to_string(), "2001:db8::4");
            assert_eq!(exit.country, "GB");
        }
    }
}

#[tokio::test]
async fn accept_only_a_single_family_byte_and_no_arguments() {
    for (data, expected) in [
        (&[4][..], Some(Family::V4)),
        (&[6], Some(Family::V6)),
        (&[], None),
        (&[0], None),
        (&[4, 6], None),
        (b"4https://invalid/", None),
    ] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(data).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(read_family(&mut server).await, expected);
    }
}

#[tokio::test]
async fn replies_must_match_the_requested_family_and_disclose_only_the_result() {
    for (result, success) in [
        ("ip=192.0.2.3\nloc=GB\nextra=private", true),
        ("ip=2001:db8::3\nloc=GB\n", false),
        ("ip=192.0.2.3\nloc=GB\nip=192.0.2.4\n", false),
        ("", false),
    ] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let worker = async {
            let mut data = Vec::new();
            server.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, [4]);
            server.write_all(result.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let (reply, ()) = tokio::join!(query(&mut client, Family::V4), worker);
        assert_eq!(reply.is_some(), success);
        if let Some(reply) = reply {
            assert_eq!(
                serde_json::to_value(reply).unwrap(),
                serde_json::json!({"ip":"192.0.2.3","country":"GB"})
            );
        }
    }
}

#[test]
fn only_root_at_both_ends_and_an_active_client_may_probe() {
    assert!(permitted(0, Some(0)));
    assert!(!permitted(0, None));
    assert!(!permitted(0, Some(1000)));
    assert!(!permitted(1000, Some(0)));
    assert!(platform(&super::super::linux::Network::Standalone).is_none());
    #[cfg(feature = "routeros")]
    assert_eq!(
        platform(&super::super::linux::Network::RouterOsClient),
        Some("routeros")
    );
    #[cfg(feature = "keenetic")]
    assert_eq!(
        platform(&super::super::linux::Network::Keenetic {
            registered: true,
            monitor: None,
        }),
        Some("keenetic")
    );
}

#[tokio::test]
async fn reject_a_missing_source_device_rename_or_a_socket_bound_only_by_ip() {
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let index = nix::net::if_::if_nametoindex("lo").unwrap();
    assert!(assigned("lo", index, local));
    assert!(!assigned("lo", index + 1, local));
    assert!(!assigned("lo", index, "192.0.2.9".parse().unwrap()));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((local, 0).into()).unwrap();
    assert!(!pinned(&socket, "lo", local));
}
