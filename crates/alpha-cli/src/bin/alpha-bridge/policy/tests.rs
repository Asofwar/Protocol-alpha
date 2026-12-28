use super::*;
use alpha_cli::config::parse_and_validate_config;
use base64::{engine::general_purpose::STANDARD, Engine};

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
