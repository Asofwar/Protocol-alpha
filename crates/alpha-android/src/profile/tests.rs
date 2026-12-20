use super::*;

use alpha_cli::keys::derive_public_key_b64;

/// Test-only private keys (`CLAUDE.md` §6.11): fixed bytes, never used
/// outside these tests.
const DEVICE_KEY: [u8; 32] = [0x11; 32];
const SERVER_KEY: [u8; 32] = [0x22; 32];
const TEST_PSK: [u8; 32] = [0x33; 32];

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn server_public() -> String {
    public_key_of(&SERVER_KEY).unwrap()
}

/// A full profile with every optional field set.
fn full_toml() -> String {
    format!(
        r#"[interface]
private_key = "{priv}"
address = ["10.77.0.2/32", "fd77::2/128"]
dns = ["1.1.1.1", "2606:4700:4700::1111"]
mtu = 1380
padding = "random"
excluded_apps = ["com.example.bank", "org.example.game_2"]

[[peer]]
public_key = "{server}"
psk = "{psk}"
endpoint = "203.0.113.10:51820"
https_endpoint = "vpn.example.com:8443"
https_path = "/own-secret-path"
transport = "auto"
allowed_ips = ["0.0.0.0/0", "::/0"]
keepalive = 15
"#,
        priv = b64(&DEVICE_KEY),
        server = server_public(),
        psk = b64(&TEST_PSK),
    )
}

/// The smallest profile: UDP only, no optional fields.
fn minimal_toml() -> String {
    format!(
        r#"[interface]
private_key = "{priv}"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "{server}"
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.77.0.0/24"]
"#,
        priv = b64(&DEVICE_KEY),
        server = server_public(),
    )
}

fn err_of(text: &str) -> String {
    match Profile::from_toml(text) {
        Ok(_) => panic!("profile accepted"),
        Err(e) => e.to_string(),
    }
}

/// Every error message must be free of key material (`CLAUDE.md` §6.6).
fn assert_no_secrets(msg: &str) {
    for secret in [b64(&DEVICE_KEY), b64(&TEST_PSK)] {
        assert!(!msg.contains(&secret), "message leaks a key: {msg}");
        // A truncated key in a quoted TOML line would leak too.
        assert!(!msg.contains(&secret[..12]), "message leaks a key: {msg}");
    }
}

#[test]
fn full_profile_parses() {
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let view = profile.view();
    assert_eq!(view.addresses.len(), 2);
    assert_eq!(view.dns.len(), 2);
    assert_eq!(view.mtu, Some(1380));
    assert_eq!(view.padding.as_deref(), Some("random"));
    assert_eq!(
        view.excluded_apps,
        ["com.example.bank", "org.example.game_2"]
    );
    assert!(view.included_apps.is_empty());
    assert_eq!(view.peer.public_key, server_public());
    assert_eq!(
        view.peer.endpoint,
        Some("203.0.113.10:51820".parse().unwrap())
    );
    assert_eq!(
        view.peer.https_endpoint.as_deref(),
        Some("vpn.example.com:8443")
    );
    assert_eq!(view.peer.https_path.as_deref(), Some("/own-secret-path"));
    assert_eq!(view.peer.transport.as_deref(), Some("auto"));
    assert_eq!(view.peer.keepalive, Some(15));
    assert_eq!(profile.private_key_bytes(), &DEVICE_KEY);
    assert_eq!(profile.psk_bytes(), Some(&TEST_PSK));
    assert_eq!(
        profile.static_key().public_bytes(),
        StaticKeyPair::from_secret_bytes(DEVICE_KEY).public_bytes()
    );
}

#[test]
fn minimal_profile_parses() {
    let profile = Profile::from_toml(&minimal_toml()).unwrap();
    assert!(profile.psk_bytes().is_none());
    assert!(profile.psk().is_none());
    assert!(profile.view().dns.is_empty());
    assert_eq!(profile.view().peer.https_endpoint, None);
}

#[test]
fn toml_round_trip_keeps_everything() {
    for text in [full_toml(), minimal_toml()] {
        let first = Profile::from_toml(&text).unwrap();
        let written = first.to_toml().unwrap();
        let second = Profile::from_toml(&written).unwrap();
        assert_eq!(first.view(), second.view());
        assert_eq!(first.private_key_bytes(), second.private_key_bytes());
        assert_eq!(first.psk_bytes(), second.psk_bytes());
    }
}

#[test]
fn json_view_round_trip() {
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let json = profile.view().to_json().unwrap();
    assert!(!json.contains(&b64(&DEVICE_KEY)));
    assert!(!json.contains(&b64(&TEST_PSK)));
    let view = ProfileView::from_json(&json).unwrap();
    let rebuilt = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK)).unwrap();
    assert_eq!(rebuilt.view(), profile.view());
}

#[test]
fn config_matches_profile() {
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let config = profile.to_config().unwrap();
    assert_eq!(config.interface.listen_port, None);
    assert_eq!(config.interface.effective_mtu(), 1380);
    assert_eq!(config.interface.padding, Some(PaddingConfig::Random));
    assert!(config.https.is_none());
    let [peer] = &config.peers[..] else {
        panic!("one peer expected");
    };
    assert_eq!(peer.effective_transport(), TransportMode::Auto);
    assert_eq!(peer.effective_keepalive(), 15);
    let https = peer.https_endpoint.as_ref().unwrap();
    assert_eq!((https.host.as_str(), https.port), ("vpn.example.com", 8443));
    assert!(peer.psk_file.is_some());
    assert!(peer.https_ca_file.is_none());
}

#[test]
fn debug_hides_keys() {
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let text = format!("{profile:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("17, 17, 17"));
    assert!(!text.contains("51, 51, 51"));
    assert_no_secrets(&text);
}

#[test]
fn rejects_bad_keys() {
    let good = b64(&DEVICE_KEY);
    for bad in [
        "",
        "AAAA",
        "not base64 at all!",
        &b64(&[0x11; 31]),
        &b64(&[0x11; 33]),
    ] {
        let msg = err_of(&full_toml().replace(&good, bad));
        assert!(msg.contains("interface.private_key"), "{msg}");
        assert_no_secrets(&msg);
    }
    let msg = err_of(&full_toml().replace(&b64(&TEST_PSK), "AAAA"));
    assert!(msg.contains("peer.psk"), "{msg}");
    let msg = err_of(&full_toml().replace(&server_public(), "AAAA"));
    assert!(msg.contains("public_key"), "{msg}");
}

#[test]
fn rejects_wrong_peer_count() {
    let toml = minimal_toml();
    let (interface, peer) = toml.split_at(toml.find("[[peer]]").unwrap());
    assert!(err_of(interface).contains("exactly one"));
    let two = format!(
        "{interface}{peer}\n{}",
        peer.replace(&server_public(), &public_key_of(&[0x44; 32]).unwrap())
    );
    assert!(err_of(&two).contains("exactly one"));
}

#[test]
fn rejects_server_settings_and_unknown_fields() {
    let with_port = minimal_toml().replace("[interface]\n", "[interface]\nlisten_port = 51820\n");
    assert!(err_of(&with_port).contains("listen_port"));
    let with_file =
        minimal_toml().replace("[interface]\n", "[interface]\nprivate_key_file = \"/k\"\n");
    assert!(err_of(&with_file).contains("private_key_file"));
    let with_https = format!(
        "{}\n[https]\ncert_file = \"c\"\nkey_file = \"k\"\n",
        minimal_toml()
    );
    assert!(err_of(&with_https).contains("https"));
    let with_ca = minimal_toml().replace("allowed_ips", "https_ca_file = \"/ca.pem\"\nallowed_ips");
    assert!(err_of(&with_ca).contains("https_ca_file"));
}

#[test]
fn rejects_client_without_server_address() {
    let toml = minimal_toml().replace("endpoint = \"203.0.113.10:51820\"\n", "");
    assert!(err_of(&toml).contains("endpoint or https_endpoint"));
}

#[test]
fn rejects_own_key_as_server() {
    let own = public_key_of(&DEVICE_KEY).unwrap();
    let toml = minimal_toml().replace(&server_public(), &own);
    assert!(err_of(&toml).contains("own public key"));
}

#[test]
fn shared_config_rules_apply() {
    // Each of these is an `alpha check-config` rule, not an app rule.
    let cases = [
        ("mtu = 1380", "mtu = 500", "mtu"),
        ("transport = \"auto\"", "transport = \"bogus\"", "transport"),
        ("padding = \"random\"", "padding = \"huge\"", "padding"),
        (
            "https_path = \"/own-secret-path\"",
            "https_path = \"no-slash\"",
            "https_path",
        ),
        (
            "https_endpoint = \"vpn.example.com:8443\"",
            "https_endpoint = \"bad host:1\"",
            "https_endpoint",
        ),
        (
            "endpoint = \"203.0.113.10:51820\"",
            "endpoint = \"203.0.113.10:0\"",
            "endpoint",
        ),
        (
            "allowed_ips = [\"0.0.0.0/0\", \"::/0\"]",
            "allowed_ips = []",
            "allowed_ips",
        ),
        (
            "address = [\"10.77.0.2/32\", \"fd77::2/128\"]",
            "address = []",
            "address",
        ),
    ];
    for (good, bad, field) in cases {
        let text = full_toml();
        assert!(text.contains(good), "{good}");
        let msg = err_of(&text.replace(good, bad));
        assert!(msg.contains(field), "{field}: {msg}");
        assert_no_secrets(&msg);
    }
    // `auto` needs both addresses.
    let no_udp = full_toml().replace("endpoint = \"203.0.113.10:51820\"\n", "");
    assert!(err_of(&no_udp).contains("auto"));
}

#[test]
fn rejects_bad_app_lists() {
    let both = full_toml().replace(
        "excluded_apps",
        "included_apps = [\"com.example.browser\"]\nexcluded_apps",
    );
    assert!(err_of(&both).contains("cannot both be set"));
    for bad in [
        "nodots",
        "com..example",
        "com.1example",
        "com.exa mple",
        ".com.example",
        "com.example.",
    ] {
        let text = full_toml().replace("com.example.bank", bad);
        let msg = err_of(&text);
        assert!(msg.contains("excluded_apps[0]"), "{bad}: {msg}");
    }
    let many: Vec<String> = (0..=MAX_APPS)
        .map(|i| format!("\"com.example.app{i}\""))
        .collect();
    let text = full_toml().replace(
        "excluded_apps = [\"com.example.bank\", \"org.example.game_2\"]",
        &format!("excluded_apps = [{}]", many.join(", ")),
    );
    assert!(err_of(&text).contains("more than"));
}

#[test]
fn rejects_bad_dns() {
    let text = full_toml().replace("\"1.1.1.1\"", "\"dns.example.com\"");
    assert!(err_of(&text).contains("invalid profile"));
    let many: Vec<String> = (0..=MAX_DNS).map(|i| format!("\"10.0.0.{i}\"")).collect();
    let text = full_toml().replace(
        "dns = [\"1.1.1.1\", \"2606:4700:4700::1111\"]",
        &format!("dns = [{}]", many.join(", ")),
    );
    assert!(err_of(&text).contains("interface.dns"));
}

#[test]
fn toml_syntax_errors_do_not_quote_keys() {
    // A broken line next to the key: the TOML error must not echo it.
    let text = full_toml().replace("address = [", "address = [[[");
    assert_no_secrets(&err_of(&text));
    let text = full_toml().replace(
        &format!("private_key = \"{}\"", b64(&DEVICE_KEY)),
        &format!("private_key = {}", b64(&DEVICE_KEY)),
    );
    assert_no_secrets(&err_of(&text));
    let text = full_toml().replace(
        &format!("psk = \"{}\"", b64(&TEST_PSK)),
        &format!("psk = \"{}", b64(&TEST_PSK)),
    );
    assert_no_secrets(&err_of(&text));
}

#[test]
fn misplaced_keys_are_not_echoed() {
    // A key pasted into a field of another type: serde quotes the value.
    let key = b64(&DEVICE_KEY);
    for field in ["endpoint = ", "mtu = ", "address = ", "keepalive = "] {
        let text = full_toml().replacen(field, &format!("{field}\"{key}\"\n#"), 1);
        let msg = err_of(&text);
        assert!(msg.contains("invalid profile"), "{field}: {msg}");
        assert_no_secrets(&msg);
    }
    assert_eq!(
        redact_quoted(r#"invalid type: string "abc", expected `u16`"#),
        r#"invalid type: string "…", expected `u16`"#
    );
    assert_eq!(redact_quoted("unterminated \"abc"), "unterminated \"");
}

#[test]
fn rejects_oversized_profile() {
    let text = format!("{}#{}\n", minimal_toml(), "x".repeat(MAX_PROFILE_LEN));
    assert!(err_of(&text).contains("longer than"));
}

#[test]
fn new_checks_key_lengths_and_view() {
    let view = Profile::from_toml(&full_toml()).unwrap().view().clone();
    assert!(Profile::new(view.clone(), &DEVICE_KEY[..31], None).is_err());
    assert!(Profile::new(view.clone(), &DEVICE_KEY, Some(&TEST_PSK[..5])).is_err());
    let mut bad = view.clone();
    bad.padding = Some("huge".to_owned());
    assert!(Profile::new(bad, &DEVICE_KEY, None).is_err());
    let mut bad = view;
    bad.peer.transport = Some("AUTO".to_owned());
    assert!(Profile::new(bad, &DEVICE_KEY, None).is_err());
}

#[test]
fn json_view_rejects_unknown_fields() {
    let profile = Profile::from_toml(&minimal_toml()).unwrap();
    let json = profile.view().to_json().unwrap();
    let extra = json.replacen('{', "{\"private_key\":\"x\",", 1);
    let err = ProfileView::from_json(&extra).unwrap_err().to_string();
    assert!(err.contains("private_key"), "{err}");
}

#[test]
fn json_view_errors_do_not_quote_values() {
    let profile = Profile::from_toml(&minimal_toml()).unwrap();
    let json = profile.view().to_json().unwrap();
    // A key pasted into a field of the wrong type.
    let misplaced = json.replacen(
        "\"mtu\":null",
        &format!("\"mtu\":\"{}\"", b64(&DEVICE_KEY)),
        1,
    );
    assert_ne!(misplaced, json);
    let err = ProfileView::from_json(&misplaced).unwrap_err().to_string();
    assert!(err.starts_with("invalid profile JSON"), "{err}");
    assert_no_secrets(&err);
    for bad in ["", "{", "[]", "null", "{\"addresses\":7}"] {
        assert!(ProfileView::from_json(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn rejects_oversized_json_view() {
    let huge = format!("{{\"pad\":\"{}\"}}", "a".repeat(MAX_PROFILE_LEN));
    let err = ProfileView::from_json(&huge).unwrap_err().to_string();
    assert!(err.contains("longer than"), "{err}");
}

#[test]
fn generated_keys_are_fresh_and_match_cli() {
    let a = generate_private_key();
    let b = generate_private_key();
    assert_ne!(*a, *b);
    assert_ne!(*a, [0u8; 32]);
    assert_eq!(
        public_key_of(&a[..]).unwrap(),
        derive_public_key_b64(&b64(&a[..])).unwrap()
    );
    assert!(public_key_of(&a[..31]).is_err());
}
