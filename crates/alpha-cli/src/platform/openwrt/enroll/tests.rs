use super::super::tests::Lab;
use super::*;
use serde_json::json;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 11, 0, 2);

fn fixture(vault: &Vault<'_>) -> (Value, Value) {
    let server = json!({
        "proto":"alpha", "role":"server", "key_id":vault.store("x25519", "").unwrap(),
        "mtu":"1280", "padding":"bucket", "addresses":["10.11.0.1/24"], "tls":"1"
    });
    let settings = json!({
        "dns":"10.11.0.1", "endpoint":"203.0.113.11:51824",
        "https_endpoint":"vpn.example.org:8443"
    });
    (server, settings)
}

#[test]
fn udp_issues_fresh_keys_without_reading_tls_settings() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let (mut server, mut settings) = fixture(&vault);
    server["path_id"] = json!("invalid");
    settings["ca_file"] = json!("../invalid");
    let make = || issue(&vault, &server, &settings, CLIENT, "udp").unwrap();
    let issued = make();
    assert!(issued.public_key != make().public_key);
    assert!(issued.pq_public_key.is_none());
    let p = Profile::from_toml(&issued.profile).unwrap();
    assert!(profile::public_key_of(p.private_key_bytes()).unwrap() == issued.public_key);
    assert!(p.pq_private_key_bytes().is_none());
    let view = p.view();
    assert_eq!(
        view.addresses,
        ["10.11.0.2/32".parse::<ipnet::IpNet>().unwrap()]
    );
    assert_eq!(view.dns, [IpAddr::from([10, 11, 0, 1])]);
    assert_eq!(view.mtu, Some(1280));
    assert_eq!(view.padding.as_deref(), Some("bucket"));
    assert_eq!(view.peer.keepalive, Some(25));
    assert_eq!(
        view.peer.allowed_ips,
        ["0.0.0.0/0".parse::<ipnet::IpNet>().unwrap()]
    );
    assert!(view.peer.https_ca_der.is_none() && view.peer.https_endpoint.is_none());
    assert!(view.peer.https_path.is_none());
    assert_eq!(fs::read_dir(&lab.0).unwrap().count(), 1);
}

#[test]
fn auto_embeds_only_the_server_root_and_uses_both_key_pairs() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let (mut server, mut settings) = fixture(&vault);
    let pq_id = vault.store("pq", "").unwrap();
    server["pq_id"] = json!(pq_id);
    server["path_id"] = json!(vault.store("path", "/test-private").unwrap());
    settings["ca_file"] = json!("home.crt");
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let cert = params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let path = lab.0.join("home.crt");
    fs::write(&path, cert.pem()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let make = || {
        issue_with(&vault, &server, &settings, CLIENT, "auto", |name| {
            Ok(lab.0.join(name))
        })
    };
    let issued = make().unwrap();
    let p = Profile::from_toml(&issued.profile).unwrap();
    let peer = &p.view().peer;
    assert!(peer.public_key == vault.public(server["key_id"].as_str().unwrap()).unwrap());
    assert!(peer.pq_public_key == Some(vault.public(&pq_id).unwrap()));
    assert!(
        issued.pq_public_key
            == Some(profile::pq_public_key_of(p.pq_private_key_bytes().unwrap()).unwrap())
    );
    assert!(peer.https_ca_der == Some(STANDARD.encode(cert.der())));
    assert!(peer.https_path.as_deref() == Some("/test-private"));
    assert_eq!(peer.transport.as_deref(), Some("auto"));
    assert_eq!(peer.endpoint.unwrap().port(), 51824);
    assert_eq!(peer.https_endpoint.as_deref(), Some("vpn.example.org:8443"));
    for debug in [format!("{p:?}"), format!("{p:#?}")] {
        assert!(!debug.contains("/test-private"));
        assert!(!debug.contains(&STANDARD.encode(cert.der())));
        for raw in [
            p.private_key_bytes().as_slice(),
            p.pq_private_key_bytes().unwrap().as_slice(),
        ] {
            let key = Zeroizing::new(STANDARD.encode(raw));
            assert!(!debug.contains(key.as_str()));
        }
    }

    for invalid in [
        cert.pem().repeat(2),
        "invalid".into(),
        format!("{}{}", cert.pem(), " ".repeat(32 * 1024)),
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into(),
    ] {
        fs::write(&path, invalid).unwrap();
        assert!(make().is_err());
    }
    fs::write(&path, cert.pem()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(make().is_err());
    fs::remove_file(&path).unwrap();
    let target = lab.0.join("other");
    fs::write(&target, cert.pem()).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(target, &path).unwrap();
    assert!(make().is_err());
}

#[test]
fn incomplete_or_invalid_settings_cannot_weaken_the_profile() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let (mut server, mut settings) = fixture(&vault);
    let make = |s: &Value, c: &Value, mode| issue(&vault, s, c, CLIENT, mode);
    assert!(make(&server, &settings, "other").is_err());
    for bad in [json!("../test.crt"), json!(["a"]), json!("")] {
        settings["ca_file"] = bad;
        assert!(make(&server, &settings, "https").is_err());
    }
    settings.as_object_mut().unwrap().remove("ca_file");
    settings.as_object_mut().unwrap().remove("endpoint");
    assert!(make(&server, &settings, "auto").is_err());
    assert!(make(&server, &settings, "udp").is_err());
    let issued = make(&server, &settings, "https").unwrap();
    let p = Profile::from_toml(&issued.profile).unwrap();
    assert!(p.view().peer.endpoint.is_none() && p.view().peer.https_ca_der.is_none());
    server["tls"] = json!("0");
    assert!(make(&server, &settings, "https").is_err());
    server["tls"] = json!("1");
    settings["dns"] = json!("2001:db8::1");
    assert!(make(&server, &settings, "https").is_err());
}
