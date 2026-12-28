use super::*;
use alpha_cli::config::parse_and_validate_config;
use base64::{engine::general_purpose::STANDARD, Engine};

const ROUTER: [u8; 4] = [10, 92, 0, 2];
const EXIT: [u8; 4] = [10, 93, 0, 2];

fn configs() -> (Config, Config) {
    let leg = |id: u8, listener: &str| {
        parse_and_validate_config(&format!(
            r#"
            [interface]
            private_key_file = "{id}.key"
            address = ["10.{id}.0.1/24"]
            listen_port = 51821
            [[peer]]
            public_key = "{}"
            allowed_ips = ["10.{id}.0.2/32"]
            {listener}
            "#,
            STANDARD.encode([id; 32])
        ))
        .unwrap()
    };
    (
        leg(92, ""),
        leg(
            93,
            r#"[https]
            listen = "[2001:db8::1]:18443"
            cert_file = "cert.pem"
            key_file = "key.pem""#,
        ),
    )
}

#[test]
fn accepts_only_one_explicit_exit_per_direction() {
    let (mut udp, mut https) = configs();
    assert!(Policy::new(&udp, &https).is_ok());
    for invalid in [
        "10.93.0.0/24",
        "::/0",
        "127.0.0.1/32",
        "1.2.3.4/0",
        "10.92.0.2/32",
        "10.93.0.1/32",
        "10.93.0.255/32",
    ] {
        https.peers[0].allowed_ips = vec![invalid.parse().unwrap()];
        assert!(Policy::new(&udp, &https).is_err(), "{invalid}");
    }
    https.peers[0].allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(Policy::new(&udp, &https).is_ok());
    https.peers[0]
        .allowed_ips
        .push("10.93.0.2/32".parse().unwrap());
    assert!(Policy::new(&udp, &https).is_err());
    https.peers[0].allowed_ips.pop();
    for invalid in ["10.92.0.0/24", "0.0.0.0/0", "10.92.0.1/32", "fd00::2/128"] {
        udp.peers[0].allowed_ips = vec![invalid.parse().unwrap()];
        assert!(Policy::new(&udp, &https).is_err(), "{invalid}");
    }
}

#[test]
fn requires_separate_matching_responders() {
    let (udp, https) = configs();
    let reject = |edit: fn(&mut Config, &mut Config)| {
        let (mut a, mut b) = (udp.clone(), https.clone());
        edit(&mut a, &mut b);
        assert!(Policy::new(&a, &b).is_err());
    };
    reject(|a, _| a.interface.listen_port = None);
    reject(|_, b| b.interface.listen_port = None);
    reject(|a, b| a.interface.private_key_file = b.interface.private_key_file.clone());
    reject(|_, b| b.interface.mtu = Some(1200));
    reject(|a, b| a.https = b.https.clone());
    reject(|_, b| b.https = None);
    reject(|_, b| b.https.as_mut().unwrap().http2 = Some(false));
    reject(|a, _| a.peers.clear());
    reject(|_, b| b.peers.push(b.peers[0].clone()));
    reject(|a, _| a.peers[0].endpoint = Some("192.0.2.1:1234".parse().unwrap()));
    reject(|a, b| {
        a.interface.address = vec!["10.92.0.1/7".parse().unwrap()];
        b.interface.address = vec!["172.16.0.1/24".parse().unwrap()];
        b.peers[0].allowed_ips = vec!["172.16.0.2/32".parse().unwrap()];
    });
    for bad in [
        "[::]:443",
        "0.0.0.0:443",
        "[::ffff:192.0.2.5]:443",
        "[ff02::1]:443",
    ] {
        let mut b = https.clone();
        b.https.as_mut().unwrap().listen = Some(bad.parse().unwrap());
        assert!(Policy::new(&udp, &b).is_err(), "{bad}");
    }
}

#[test]
fn forwards_one_hop_and_updates_only_the_ip_header() {
    let (udp, https) = configs();
    let policy = Policy::new(&udp, &https).unwrap();
    for up in [true, false] {
        let mut packet = [
            69, 0, 0, 28, 0, 0, 64, 0, 64, 17, 38, 21, 10, 92, 0, 2, 10, 93, 0, 2, 24, 43, 24, 44,
            0, 8, 0, 0,
        ];
        if !up {
            packet[12..16].copy_from_slice(&EXIT);
            packet[16..20].copy_from_slice(&ROUTER);
        }
        let mut expected = packet;
        assert!(!policy.forward(!up, &mut packet));
        assert_eq!(packet, expected);
        assert!(policy.forward(up, &mut packet));
        expected[8] = 63;
        expected[10] = 39;
        assert_eq!(packet, expected);
    }
}

fn seal(packet: &mut [u8]) {
    packet[10..12].fill(0);
    let mut sum = 0_u16;
    for &word in packet[..20].as_chunks::<2>().0 {
        let (low, carry) = sum.overflowing_add(u16::from_be_bytes(word));
        sum = low + u16::from(carry);
    }
    packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
}

fn datagram(from: [u8; 4], to: [u8; 4]) -> [u8; 28] {
    let mut p = [
        69, 0, 0, 28, 0, 0, 64, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24, 43, 24, 44, 0, 8, 0, 0,
    ];
    p[12..16].copy_from_slice(&from);
    p[16..20].copy_from_slice(&to);
    seal(&mut p);
    p
}

#[test]
fn binds_both_addresses_and_blocks_nonpublic_internet_traffic() {
    let (udp, mut https) = configs();
    let point = Policy::new(&udp, &https).unwrap();
    https.peers[0].allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
    let internet = Policy::new(&udp, &https).unwrap();
    let public = [1, 1, 1, 1];
    let stranger = [10, 92, 0, 3];
    for up in [true, false] {
        let route = |a, b| if up { datagram(a, b) } else { datagram(b, a) };
        assert!(!point.forward(up, &mut route(ROUTER, public)));
        assert!(!point.forward(up, &mut route(stranger, EXIT)));
        assert!(!internet.forward(up, &mut route(stranger, public)));
        assert!(internet.forward(up, &mut route(ROUTER, public)));
        for denied in [
            EXIT,
            [0, 1, 2, 3],
            [100, 64, 1, 2],
            [127, 0, 0, 1],
            [169, 254, 169, 254],
            [172, 31, 255, 1],
            [192, 168, 1, 1],
            [192, 0, 2, 1],
            [198, 19, 15, 1],
            [203, 0, 113, 1],
            [224, 0, 0, 1],
            [255; 4],
        ] {
            assert!(
                !internet.forward(up, &mut route(ROUTER, denied)),
                "{denied:?}"
            );
        }
    }
}

#[test]
fn drops_expired_fragmented_corrupt_or_unsupported_packets_unchanged() {
    let (udp, https) = configs();
    let policy = Policy::new(&udp, &https).unwrap();
    let mut p = datagram(ROUTER, EXIT);
    assert!(policy.forward(true, &mut p));
    for len in 0..p.len() {
        assert!(!policy.forward(true, &mut p[..len]));
    }
    for (offset, value) in [
        (0, 0x46),
        (0, 0x65),
        (3, 29),
        (6, 0x80),
        (6, 0x20),
        (7, 1),
        (8, 0),
        (8, 1),
        (9, 4),
        (9, 6),
        (25, 7),
    ] {
        let mut bad = p;
        bad[offset] = value;
        seal(&mut bad);
        let original = bad;
        assert!(!policy.forward(true, &mut bad), "{offset} {value}");
        assert_eq!(bad, original);
    }
    p[10] ^= 1;
    assert!(!policy.forward(true, &mut p));
}

#[test]
fn forwards_echo_and_tcp_and_honors_mtu_and_checksum_wrap() {
    let (udp, https) = configs();
    let policy = Policy::new(&udp, &https).unwrap();
    let mut echo = datagram(ROUTER, EXIT);
    echo[8] = 2;
    echo[9] = 1;
    echo[20..].copy_from_slice(&[8, 0, 247, 255, 0, 0, 0, 0]);
    seal(&mut echo);
    assert!(policy.forward(true, &mut echo));
    assert_eq!(echo[8], 1);
    let mtu = usize::from(udp.interface.effective_mtu());
    for len in [40, mtu, mtu + 1] {
        let mut tcp = datagram(ROUTER, EXIT).to_vec();
        tcp.resize(len, 0);
        tcp[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        tcp[9] = 6;
        tcp[32] = 0x50;
        seal(&mut tcp);
        assert_eq!(policy.forward(true, &mut tcp), len <= mtu);
        tcp[32] = 0x40;
        assert!(!policy.forward(true, &mut tcp));
    }
    let mut p = datagram(ROUTER, EXIT);
    p[4..6].copy_from_slice(&0x2715_u16.to_be_bytes());
    seal(&mut p);
    assert_eq!(&p[10..12], &[0xfe, 0xff]);
    assert!(policy.forward(true, &mut p));
    assert_eq!(&p[10..12], &[0, 0]);
}
