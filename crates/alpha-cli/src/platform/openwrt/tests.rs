use super::*;
use crate::keys::{derive_public_key_b64, generate_private_key_b64, generate_psk_b64};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

pub(super) struct Lab(pub(super) PathBuf);

impl Lab {
    pub(super) fn new() -> Self {
        use rand_core::{OsRng, RngCore};
        Self(std::env::temp_dir().join(format!("alpha-openwrt-{:016x}", OsRng.next_u64())))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn keys_stay_out_of_uci_and_the_rpc_reply() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    for kind in ["x25519", "pq", "psk", "path"] {
        let id = vault
            .store(kind, if kind == "path" { "/secret" } else { "" })
            .unwrap();
        let file = vault.file(kind, &id).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let secret = std::fs::read_to_string(&file).unwrap();
        if matches!(kind, "x25519" | "pq") {
            let public = vault.public(&id).unwrap();
            assert!(!public.contains(secret.trim()));
            assert_eq!(public.len(), if kind == "pq" { 1580 } else { 44 });
        } else {
            assert!(vault.public(&id).is_err());
        }
        assert!(vault.file("other", &id).is_err());
    }
    assert_eq!(
        std::fs::metadata(&lab.0).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(vault.store("path", "/oops\n[interface]").is_err());
    assert!(vault.store("psk", "bad").is_err());
    assert!(vault.file("x25519", "x25519-../../etc/shadow").is_err());
}

#[test]
fn block_restarts_only_for_fixed_port_conflicts() {
    use std::io::{Error, ErrorKind};
    let busy = Error::from(ErrorKind::AddrInUse);
    assert_eq!(start_failure(true, &busy), ("ALPHA_PORT", true));
    assert_eq!(start_failure(false, &busy), ("ALPHA_START", false));
    let transient = Error::from(ErrorKind::AddrNotAvailable);
    assert_eq!(start_failure(true, &transient), ("ALPHA_START", false));
}

#[test]
fn private_keys_require_regular_private_files() {
    use std::os::unix::fs::symlink;
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let id = vault.store("x25519", "").unwrap();
    let file = vault.file("x25519", &id).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(vault.public(&id).is_err());
    let target = lab.0.join("original");
    std::fs::rename(&file, &target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(target, &file).unwrap();
    assert!(vault.public(&id).is_err());
    assert!(vault.file("x25519", &id).is_err());
}

#[test]
fn import_round_trips_without_returning_inline_secrets() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let private = generate_private_key_b64();
    let server = derive_public_key_b64(&generate_private_key_b64()).unwrap();
    let psk = generate_psk_b64();
    let text = format!(
        r#"[interface]
private_key = "{}"
address = ["10.7.0.2/32", "fd77::2/128"]
dns = ["10.7.0.1"]
padding = "random"
[[peer]]
public_key = "{server}"
psk = "{}"
allowed_ips = ["0.0.0.0/0", "::/0", "10.7.0.0/24"]
https_endpoint = "vpn.example.org"
https_path = "/example-hidden"
endpoint = "192.0.2.9:51820"
"#,
        private.as_str(),
        psk.as_str()
    );
    let mut data = vault.import(&text).unwrap();
    assert_eq!(data["transport"], "auto");
    assert!(vault
        .import(&text.replace(
            "[interface]",
            "[interface]\nincluded_apps = [\"example.app\"]"
        ))
        .is_err());
    for secret in [private.as_str(), psk.as_str(), "/example-hidden"] {
        assert!(!data.to_string().contains(secret));
    }
    assert_eq!(data["dns"], json!(["10.7.0.1"]));
    let (cfg, link) = settings::from_uci(&vault, &data, &[]).unwrap();
    assert_eq!(cfg.peers[0].https_path.as_deref(), Some("/example-hidden"));
    assert_eq!(cfg.peers[0].endpoint.unwrap().port(), 51820);
    let update = link.update("test0", &cfg);
    assert_eq!(update["ipaddr"][0]["ipaddr"], "10.7.0.2");
    assert_eq!(update["ip6addr"][0]["mask"], "128");
    assert_eq!(
        update["routes"],
        json!([
            {"target":"0.0.0.0","netmask":"1"}, {"target":"128.0.0.0","netmask":"1"},
            {"target":"10.7.0.0","netmask":"24"}
        ])
    );
    assert_eq!(update["routes6"].as_array().unwrap().len(), 2);
    data["defaultroute"] = json!("0");
    let (cfg, link) = settings::from_uci(&vault, &data, &[]).unwrap();
    assert_eq!(
        link.update("test0", &cfg)["routes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    data["route_allowed_ips"] = json!("0");
    let (cfg, link) = settings::from_uci(&vault, &data, &[]).unwrap();
    assert_eq!(link.update("test0", &cfg)["routes"], json!([]));
}

#[test]
fn profile_ca_round_trips_through_uci() {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let cert = rcgen::generate_simple_self_signed(vec!["alpha.test".to_owned()]).unwrap();
    let ca = STANDARD.encode(cert.cert.der());
    let profile = format!(
        r#"[interface]
private_key = "{}"
address = ["10.7.0.2/32"]
[[peer]]
public_key = "{}"
allowed_ips = ["10.7.0.0/24"]
https_endpoint = "alpha.test"
endpoint = "192.0.2.9:51820"
"#,
        generate_private_key_b64().as_str(),
        derive_public_key_b64(&generate_private_key_b64()).unwrap()
    );
    let mut data = vault
        .import(&format!("{profile}https_ca_der = \"{ca}\"\n"))
        .unwrap();
    assert!(data["https_ca_der"].as_str() == Some(ca.as_str()));
    for mode in ["auto", "https"] {
        data["transport"] = json!(mode);
        let (cfg, _) = settings::from_uci(&vault, &data, &[]).unwrap();
        let peer = &cfg.peers[0];
        assert!(peer.https_ca_der.as_deref() == Some(ca.as_str()));
        assert!(peer.https_ca_file.is_none());
    }
    data["ca_file"] = json!("extra.pem");
    assert!(settings::from_uci(&vault, &data, &[]).is_err());
    let mut legacy = vault.import(&profile).unwrap();
    assert!(legacy.get("https_ca_der").is_none());
    legacy["ca_file"] = json!("extra.pem");
    let (cfg, _) = settings::from_uci(&vault, &legacy, &[]).unwrap();
    assert!(cfg.peers[0].https_ca_der.is_none());
    assert_eq!(
        cfg.peers[0].https_ca_file.as_deref(),
        Some(Path::new("/etc/alpha/tls/extra.pem"))
    );
}

#[test]
fn profile_ca_rejects_invalid_uci_instead_of_using_public_roots() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let mut data = json!({
        "proto":"alpha", "role":"client", "addresses":["10.7.0.2/32"],
        "key_id":vault.store("x25519", "").unwrap(),
        "public_key":derive_public_key_b64(&generate_private_key_b64()).unwrap(),
        "allowed_ips":["10.7.0.1/32"], "https_endpoint":"alpha.test"
    });
    assert!(settings::from_uci(&vault, &data, &[]).is_ok());
    for bad in [json!(""), json!("QUJD"), json!(["QUJD"]), Value::Null] {
        data["https_ca_der"] = bad;
        assert!(settings::from_uci(&vault, &data, &[]).is_err());
    }
}

#[test]
fn udp_source_port_reaches_the_client_socket_only_when_configured() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let mut data = json!({
        "proto":"alpha", "role":"client", "addresses":["10.7.0.2/32"],
        "key_id":vault.store("x25519", "").unwrap(),
        "public_key":derive_public_key_b64(&generate_private_key_b64()).unwrap(),
        "allowed_ips":["10.7.0.1/32"], "endpoint":"192.0.2.1:51820"
    });
    let load = |iface: &Value| settings::from_uci(&vault, iface, &[]).map(|(cfg, _)| cfg);
    let bind = |iface: &Value| {
        let cfg = load(iface).unwrap();
        assert_eq!(cfg.interface.listen_port, None);
        alpha_cli::client::udp_bind_addr(&cfg)
    };
    let busy = std::io::Error::from(std::io::ErrorKind::AddrInUse);
    let conflict = |iface: &Value| start_failure(fixed_port(&load(iface).unwrap()), &busy);
    assert_eq!(conflict(&data), ("ALPHA_START", false));
    assert_eq!(bind(&data), "0.0.0.0:0".parse().unwrap());
    for bad in [json!("0"), json!("65536"), json!("bad"), json!(["51822"])] {
        data["udp_source_port"] = bad;
        assert!(load(&data).is_err());
    }
    data["udp_source_port"] = json!("51822");
    assert_eq!(conflict(&data), ("ALPHA_PORT", true));
    assert_eq!(bind(&data), "0.0.0.0:51822".parse().unwrap());
    data["endpoint"] = json!("[2001:db8::1]:51820");
    data["https_endpoint"] = json!("alpha.test:443");
    data["transport"] = json!("auto");
    assert_eq!(bind(&data), "[::]:51822".parse().unwrap());
    data["transport"] = json!("https");
    assert!(load(&data).is_err());
    data["transport"] = json!("udp");
    data["listen_port"] = json!("51821");
    assert!(load(&data).is_err());
}

#[test]
fn client_bbr_applies_only_to_an_active_https_endpoint() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let mut data = json!({
        "proto":"alpha", "role":"client", "addresses":["10.7.0.2/32"],
        "key_id":vault.store("x25519", "").unwrap(),
        "public_key":derive_public_key_b64(&generate_private_key_b64()).unwrap(),
        "allowed_ips":["10.7.0.1/32"], "endpoint":"[2001:db8::1]:51820",
        "https_endpoint":"[2001:db8::1]:443", "tcp_bbr":"1"
    });
    let load = |iface: &Value| {
        settings::from_uci(&vault, iface, &[]).map(|(cfg, _)| cfg.peers[0].https_tcp_bbr)
    };
    assert_eq!(load(&data).unwrap(), None);
    data["https_tcp_bbr"] = json!("1");
    assert_eq!(load(&data).unwrap(), Some(true));
    for mode in ["https", "auto"] {
        data["transport"] = json!(mode);
        for (value, expected) in [("1", true), ("0", false)] {
            data["https_tcp_bbr"] = json!(value);
            assert_eq!(load(&data).unwrap(), Some(expected));
        }
        data["https_tcp_bbr"] = json!("invalid");
        assert!(load(&data).is_err());
    }

    // A role or transport change may leave inactive options in UCI.
    data["transport"] = json!("udp");
    assert_eq!(load(&data).unwrap(), None);
    data["transport"] = Value::Null;
    data["https_endpoint"] = Value::Null;
    assert_eq!(load(&data).unwrap(), None);
}

#[test]
fn server_uses_enabled_peers_and_rejects_unsafe_files() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let mut iface = json!({"proto":"alpha","role":"server","addresses":["10.7.0.1/24"],
        "key_id":vault.store("x25519", "").unwrap(), "listen_port":"51821"});
    let peer = |prefix: &str| {
        json!({
            "public_key": derive_public_key_b64(&generate_private_key_b64()).unwrap(),
            "allowed_ips":[prefix]
        })
    };
    let peers = [
        peer("10.7.0.2/32"),
        json!({"disabled":"1"}),
        peer("10.7.0.3/32"),
    ];
    let (cfg, link) = settings::from_uci(&vault, &iface, &peers).unwrap();
    let mut misplaced = peer("10.7.0.4/32");
    misplaced["https_ca_der"] = json!("QUJD");
    assert!(settings::from_uci(&vault, &iface, &[misplaced]).is_err());
    assert!(
        settings::from_uci(&vault, &iface, &[peer("10.7.0.1/24"), peer("10.7.0.2/24")]).is_err()
    );
    assert_eq!(cfg.interface.listen_port, Some(51821));
    assert!(fixed_port(&cfg));
    assert_eq!(cfg.interface.udp_source_port, None);
    let mut conflict = iface.clone();
    conflict["udp_source_port"] = json!("51822");
    assert!(settings::from_uci(&vault, &conflict, &peers).is_err());
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(
        link.update("alpha0", &cfg)["routes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    iface["tls"] = json!("1");
    iface["cert_file"] = json!("../escape");
    iface["key_file"] = json!("server.key");
    assert!(settings::from_uci(&vault, &iface, &peers).is_err());
    iface["cert_file"] = json!("server.crt");
    iface["https_tcp_bbr"] = json!("invalid");
    let https = |data: &Value| {
        settings::from_uci(&vault, data, &peers)
            .unwrap()
            .0
            .https
            .unwrap()
    };
    assert!(!https(&iface).tcp_bbr);
    iface["tcp_bbr"] = json!("1");
    assert!(https(&iface).tcp_bbr);
    iface["tcp_bbr"] = json!("invalid");
    assert!(settings::from_uci(&vault, &iface, &peers).is_err());
    iface["tcp_bbr"] = json!("0");
    assert!(!https(&iface).tcp_bbr);
    iface["key_id"] = json!("../../other");
    assert!(settings::from_uci(&vault, &iface, &peers).is_err());
}

#[test]
fn invalid_modes_and_incomplete_peers_fail_closed() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let valid = json!({"proto":"alpha","role":"client","addresses":["10.7.0.2/32"],
        "key_id":vault.store("x25519","").unwrap(), "endpoint":"[2001:db8::1]:1234",
        "public_key":derive_public_key_b64(&generate_private_key_b64()).unwrap(),
        "allowed_ips":["10.7.0.0/24"]});
    assert!(settings::from_uci(&vault, &valid, &[]).is_ok());
    for (field, value) in [
        ("role", "unknown"),
        ("endpoint", ""),
        ("transport", "https"),
        ("transport", "auto"),
        ("mtu", "1"),
        ("mtu", "abc"),
        ("public_key", "bad"),
        ("pq_public_key", "bad"),
        ("psk_id", "../key"),
        ("allowed_ips", "10.0.0.1;foo"),
        ("tunlink", "../bad"),
        ("tunlink", "not a network"),
    ] {
        let mut data = valid.clone();
        data[field] = json!(value);
        assert!(settings::from_uci(&vault, &data, &[]).is_err(), "{field}");
    }
}

#[test]
fn transit_peer_requires_explicit_selective_routing_and_separate_identity() {
    let lab = Lab::new();
    let vault = Vault(&lab.0);
    let key = |kind| vault.public(&vault.store(kind, "").unwrap()).unwrap();
    let mut data = json!({
        "proto":"alpha","role":"client","transport":"udp","addresses":["10.7.0.2/32"],
        "key_id":vault.store("x25519","").unwrap(),"pq_id":vault.store("pq","").unwrap(),
        "public_key":key("x25519"),"pq_public_key":key("pq"),"udp_source_port":"51822",
        "allowed_ips":["0.0.0.0/0"],"endpoint":"192.0.2.2:51820",
        "route_allowed_ips":"0","defaultroute":"0"
    });
    let load = |iface: &Value| settings::from_uci(&vault, iface, &[]);
    let (normal, link) = load(&data).unwrap();
    assert_eq!(normal.peers.len(), 1);
    let baseline = link.update("test", &normal);
    data["transit_port"] = json!("51821");
    assert!(load(&data).is_err());
    data["transit_public_key"] = key("x25519").into();
    data["transit_pq_public_key"] = key("pq").into();
    let (cfg, link) = load(&data).unwrap();
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(
        cfg.peers[1].endpoint,
        Some("192.0.2.2:51821".parse().unwrap())
    );
    assert!(cfg.peers[1].pq_public_key.is_some());
    assert_eq!(cfg.peers[1].keepalive, Some(5));
    let actual = link.update("test", &cfg);
    for field in ["ipaddr", "ip6addr", "routes", "routes6"] {
        assert_eq!(baseline[field], actual[field]);
    }
    assert_eq!(actual["routes"], json!([]));
    for (field, id) in [
        ("public_key", "key_id"),
        ("transit_public_key", "key_id"),
        ("pq_public_key", "pq_id"),
        ("transit_pq_public_key", "pq_id"),
    ] {
        let local = vault.public(data[id].as_str().unwrap()).unwrap();
        let mut bad = data.clone();
        bad[field] = format!(" {local} ").into();
        assert!(load(&bad).is_err(), "{field} must identify a remote peer");
    }
    for (name, value) in [
        ("transit_port", json!("51820")),
        ("transit_port", json!("0")),
        ("transit_port", json!("-1")),
        ("transit_port", json!([])),
        ("transit_public_key", data["public_key"].clone()),
        ("transit_pq_public_key", data["pq_public_key"].clone()),
        ("transit_pq_public_key", json!("invalid")),
        ("pq_public_key", Value::Null),
        ("defaultroute", json!("1")),
        ("route_allowed_ips", json!("1")),
        ("udp_source_port", Value::Null),
        ("addresses", json!(["10.7.0.2/24"])),
        ("addresses", json!(["::2/128"])),
        ("allowed_ips", json!(["10.7.0.0/24"])),
        ("transport", json!("auto")),
        ("psk_id", json!(vault.store("psk", "").unwrap())),
    ] {
        let mut bad = data.clone();
        bad[name] = value;
        assert!(load(&bad).is_err(), "{name}");
    }
}
