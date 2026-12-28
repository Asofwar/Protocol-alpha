//! A group shares a TUN and must describe just one link, in both directions.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;

use alpha_cli::keys::{
    derive_pq_public_key_b64, derive_public_key_b64, generate_pq_private_key_b64,
    generate_private_key_b64, generate_psk_b64, write_secret_file,
};

struct Link(PathBuf);

impl Drop for Link {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Link {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("alpha-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let link = Self(dir);
        let server = generate_private_key_b64();
        let server_pq = generate_pq_private_key_b64();
        let cert = rcgen::generate_simple_self_signed(vec!["test.invalid".to_owned()]).unwrap();
        link.store("server.key", &server);
        link.store("server.pq", &server_pq);
        link.store("tls.key", &cert.signing_key.serialize_pem());
        link.store("tls.crt", &cert.cert.pem());
        let mut listener = String::from(
            "[interface]\nprivate_key_file='server.key'\npq_private_key_file='server.pq'\n\
             listen_port=13000\naddress=['10.0.0.1/24']\n\
             [https]\ncert_file='tls.crt'\nkey_file='tls.key'\n",
        );
        for i in 1..=4 {
            let key = generate_private_key_b64();
            let pq = generate_pq_private_key_b64();
            link.store(&format!("c{i}.key"), &key);
            link.store(&format!("c{i}.pq"), &pq);
            link.store(&format!("c{i}.psk"), &generate_psk_b64());
            let peer = |x, p| {
                format!("[[peer]]\npublic_key='{x}'\npq_public_key='{p}'\npsk_file='c{i}.psk'\n")
            };
            listener += &peer(
                derive_public_key_b64(&key).unwrap(),
                derive_pq_public_key_b64(&pq).unwrap(),
            );
            listener += "allowed_ips=['10.0.0.2/32']\n";
            link.store(&format!("s{i}"), &listener);
            let target = peer(
                derive_public_key_b64(&server).unwrap(),
                derive_pq_public_key_b64(&server_pq).unwrap(),
            );
            link.store(
                &format!("c{i}"),
                &format!(
                    "[interface]\nprivate_key_file='c{i}.key'\npq_private_key_file='c{i}.pq'\n\
                     address=['10.0.0.2/24']\n{target}allowed_ips=['10.0.0.1/32']\n\
                     https_endpoint='test.invalid'\nhttps_framing='h2'\nhttps_path='/test-path'"
                ),
            );
        }
        link
    }

    fn store(&self, file: &str, contents: &str) {
        write_secret_file(&self.0.join(file), contents).unwrap();
    }

    fn check(&self, args: &[&str], success: bool) {
        let output = Command::new(env!("CARGO_BIN_EXE_alpha"))
            .current_dir(&self.0)
            .arg("check-config")
            .args(args)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stderr).contains("test-path"));
        assert_eq!(output.status.code(), Some(i32::from(!success)), "{args:?}");
        if success && args.contains(&"balanced") {
            assert!(String::from_utf8_lossy(&output.stdout).contains("2 HTTP/2 channels"));
        }
    }
}

#[test]
fn counts_profiles_on_the_client_and_peers_on_the_server() {
    let link = Link::new("channel-count");
    link.check(&["c1"], true);
    link.check(&["c1", "--channels", "standard"], true);
    link.check(&["c1", "--channel", "c2"], false);
    link.check(&["c1", "--channels", "balanced"], false);
    link.check(&["c1", "--channels", "balanced", "--channel", "c2"], true);
    link.check(&["s2", "--channels", "balanced"], true);
    link.check(&["s2", "--channels", "balanced", "--channel", "c2"], false);
    link.check(&["s3", "--channels", "balanced"], false);
    for mode in ["adaptive", "performance"] {
        link.check(&["s4", "--channels", mode], true);
        link.check(&["s2", "--channels", mode], false);
        link.check(
            &[
                "c1",
                "--channels",
                mode,
                "--channel",
                "c2",
                "--channel",
                "c3",
                "--channel",
                "c4",
            ],
            true,
        );
    }
}

#[test]
fn up_rejects_unrelated_profiles_before_network_setup() {
    let link = Link::new("channel-up");
    let output = Command::new(env!("CARGO_BIN_EXE_alpha"))
        .current_dir(&link.0)
        .args([
            "up",
            "c1",
            "--channels",
            "balanced",
            "--channel",
            "c1",
            "--interface",
            "invalid/name",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("distinct identities"));
}

#[test]
fn requires_same_inline_https_ca_across_channels() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let link = Link::new("channel-ca");
    let args = &["c1", "--channels", "balanced", "--channel", "c2"];
    let anchor = || {
        let cert = rcgen::generate_simple_self_signed(vec!["test.invalid".to_owned()]).unwrap();
        STANDARD.encode(cert.cert.der().as_ref())
    };
    let ca = anchor();
    let first = fs::read_to_string(link.0.join("c1")).unwrap();
    let second = fs::read_to_string(link.0.join("c2")).unwrap();
    fs::write(link.0.join("c1"), format!("{first}\nhttps_ca_der='{ca}'\n")).unwrap();
    link.check(args, false);
    fs::write(
        link.0.join("c2"),
        format!("{second}\nhttps_ca_der='{ca}'\n"),
    )
    .unwrap();
    link.check(args, true);
    fs::write(
        link.0.join("c2"),
        format!("{second}\nhttps_ca_der='{}'\n", anchor()),
    )
    .unwrap();
    link.check(args, false);
}

#[test]
fn rejects_different_links_or_weaker_channels() {
    let link = Link::new("channel-invalid");
    let client = fs::read_to_string(link.0.join("c2")).unwrap();
    for (from, to) in [
        ("10.0.0.2/24", "10.0.0.3/24"),
        ("10.0.0.1/32", "0.0.0.0/0"),
        ("'h2'", "'auto'"),
        ("test.invalid", "other.invalid"),
        ("/test-path", "/other"),
        ("psk_file='c2.psk'", ""),
        ("c2.key", "c1.key"),
        ("c2.pq", "c1.pq"),
        ("[interface]", "[interface]\nmtu=1200"),
    ] {
        fs::write(link.0.join("c2"), client.replace(from, to)).unwrap();
        link.check(&["c1", "--channels", "balanced", "--channel", "c2"], false);
    }
    fs::write(link.0.join("c2"), &client).unwrap();
    fs::copy(link.0.join("c1.key"), link.0.join("c2.key")).unwrap();
    link.check(&["c1", "--channels", "balanced", "--channel", "c2"], false);
    let listener = fs::read_to_string(link.0.join("s2")).unwrap();
    let without_pq = listener
        .lines()
        .filter(|s| !s.starts_with("pq_public_key"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(link.0.join("s2"), without_pq).unwrap();
    link.check(&["s2", "--channels", "balanced"], false);
    let pq: Vec<_> = listener
        .lines()
        .filter(|s| s.starts_with("pq_public_key"))
        .collect();
    fs::write(link.0.join("s2"), listener.replace(pq[1], pq[0])).unwrap();
    link.check(&["s2", "--channels", "balanced"], false);
    for (from, to) in [
        ("10.0.0.2/32", "0.0.0.0/0"),
        ("[https]", "[https]\nhttp2=false"),
        ("psk_file='c2.psk'", ""),
    ] {
        fs::write(link.0.join("s2"), listener.replacen(from, to, 1)).unwrap();
        link.check(&["s2", "--channels", "balanced"], false);
    }
}
