use super::*;

use crate::keys::{derive_pq_public_key_b64, derive_public_key_b64};

/// Test-only private keys (`CLAUDE.md` §6.11): fixed bytes, never used
/// outside these tests.
const DEVICE_KEY: [u8; 32] = [0x11; 32];
const SERVER_KEY: [u8; 32] = [0x22; 32];
const TEST_PSK: [u8; 32] = [0x33; 32];
/// Test-only ML-KEM-768 seeds (`CLAUDE.md` §6.11), like the keys above.
const DEVICE_PQ_SEED: [u8; ML_KEM_SEED_LEN] = [0x46; ML_KEM_SEED_LEN];
const SERVER_PQ_SEED: [u8; ML_KEM_SEED_LEN] = [0x57; ML_KEM_SEED_LEN];

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn server_public() -> String {
    public_key_of(&SERVER_KEY).unwrap()
}

fn server_pq_public() -> String {
    pq_public_key_of(&SERVER_PQ_SEED).unwrap()
}

/// A profile with both transports and the default public HTTPS roots.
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

/// [`full_toml`] with the device's ML-KEM seed and the server's ML-KEM
/// public key: the post-quantum handshake v0.2.
fn pq_toml() -> String {
    let text = full_toml()
        .replacen(
            "address = [",
            &format!("pq_private_key = \"{}\"\naddress = [", b64(&DEVICE_PQ_SEED)),
            1,
        )
        .replacen(
            "psk = ",
            &format!("pq_public_key = \"{}\"\npsk = ", server_pq_public()),
            1,
        );
    assert!(text.contains("pq_private_key") && text.contains("pq_public_key"));
    text
}

fn err_of(text: &str) -> String {
    match Profile::from_toml(text) {
        Ok(_) => panic!("profile accepted"),
        Err(e) => e.to_string(),
    }
}

/// Every error message must be free of key material (`CLAUDE.md` §6.6).
fn assert_no_secrets(msg: &str) {
    for secret in [b64(&DEVICE_KEY), b64(&TEST_PSK), b64(&DEVICE_PQ_SEED)] {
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
    for text in [full_toml(), minimal_toml(), pq_toml()] {
        let first = Profile::from_toml(&text).unwrap();
        let written = first.to_toml().unwrap();
        let second = Profile::from_toml(&written).unwrap();
        assert_eq!(first.view(), second.view());
        assert_eq!(first.private_key_bytes(), second.private_key_bytes());
        assert_eq!(first.psk_bytes(), second.psk_bytes());
        assert_eq!(first.pq_private_key_bytes(), second.pq_private_key_bytes());
    }
}

#[test]
fn json_view_round_trip() {
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let json = profile.view().to_json().unwrap();
    assert!(!json.contains(&b64(&DEVICE_KEY)));
    assert!(!json.contains(&b64(&TEST_PSK)));
    let view = ProfileView::from_json(&json).unwrap();
    let rebuilt = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), None).unwrap();
    assert_eq!(rebuilt.view(), profile.view());
}

fn test_ca_der() -> String {
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    b64(params.self_signed(&key).unwrap().der().as_ref())
}

#[test]
fn https_ca_der_survives_app_round_trip() {
    let ca = test_ca_der();
    let text = format!("{}https_ca_der = \"{ca}\"\n", pq_toml());
    let profile = Profile::from_toml(&text).unwrap();
    let json = profile.view().to_json().unwrap();
    assert!(json.contains(&format!("\"https_ca_der\":\"{ca}\"")));
    let view = ProfileView::from_json(&json).unwrap();
    let rebuilt = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), Some(&DEVICE_PQ_SEED)).unwrap();
    let exported = rebuilt.to_toml().unwrap();
    let imported = Profile::from_toml(&exported).unwrap();
    assert_eq!(imported.view(), profile.view());
    let cfg = imported.to_config().unwrap();
    let peer = &cfg.peers[0];
    assert!(peer.https_ca_der.as_deref() == Some(ca.as_str()));
    assert!(peer.https_ca_file.is_none());
    for value in [&imported as &dyn fmt::Debug, &cfg] {
        assert!(!format!("{value:?}").contains(&ca));
        assert!(!format!("{value:#?}").contains(&ca));
    }
}

#[test]
fn https_ca_der_is_omitted_for_legacy_profiles() {
    for text in [minimal_toml(), full_toml()] {
        let profile = Profile::from_toml(&text).unwrap();
        let json = profile.view().to_json().unwrap();
        assert!(!json.contains("https_ca_der"));
        assert_eq!(&ProfileView::from_json(&json).unwrap(), profile.view());
        assert!(!profile.to_toml().unwrap().contains("https_ca_der"));
        assert!(profile.to_config().unwrap().peers[0].https_ca_der.is_none());
    }
}

#[test]
fn https_ca_der_requires_a_valid_certificate_and_https_endpoint() {
    let udp = format!("{}https_ca_der = \"{}\"\n", minimal_toml(), test_ca_der());
    assert!(err_of(&udp).contains("https_endpoint"));
    let profile = Profile::from_toml(&full_toml()).unwrap();
    let mut edited = serde_json::to_value(profile.view()).unwrap();
    for bad in ["", "not base64!", &b64(&DEVICE_KEY)] {
        let msg = err_of(&format!("{}https_ca_der = \"{bad}\"\n", full_toml()));
        assert!(msg.contains("https_ca_der"));
        assert!(!msg.contains(&b64(&DEVICE_KEY)));
        edited["peer"]["https_ca_der"] = bad.into();
        let view = ProfileView::from_json(&edited.to_string()).unwrap();
        let err = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), None).unwrap_err();
        assert!(err.to_string().contains("https_ca_der"));
        assert!(!err.to_string().contains(&b64(&DEVICE_KEY)));
    }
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
    let profile = Profile::from_toml(&pq_toml()).unwrap();
    let text = format!("{profile:?}");
    assert!(text.contains("<redacted>"));
    assert!(
        text.contains("pq_private_key: Some(\"<redacted>\")"),
        "{text}"
    );
    assert!(!text.contains("17, 17, 17"));
    assert!(!text.contains("51, 51, 51"));
    assert!(!text.contains("70, 70, 70"));
    assert_no_secrets(&text);
}

#[test]
fn debug_hides_https_path_and_peer_keys() {
    let profile = Profile::from_toml(&pq_toml()).unwrap();
    let view = profile.view();
    let cfg = profile.to_config().unwrap();
    let path = view.peer.https_path.as_deref().unwrap();
    let pq = view.peer.pq_public_key.as_deref().unwrap();
    let values: [&dyn fmt::Debug; 5] = [&profile, view, &view.peer, &cfg, &cfg.peers[0]];
    for value in values {
        for text in [format!("{value:?}"), format!("{value:#?}")] {
            assert!(!text.contains(path));
            assert!(!text.contains(&view.peer.public_key));
            assert!(!text.contains(pq));
        }
    }
    // Explicit export must still preserve the path.
    assert!(profile.to_toml().unwrap().contains(path));
    assert!(view.to_json().unwrap().contains(path));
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
    let with_pq_file = minimal_toml().replace(
        "[interface]\n",
        "[interface]\npq_private_key_file = \"/pq\"\n",
    );
    assert!(err_of(&with_pq_file).contains("pq_private_key_file"));
}

#[test]
fn rejects_client_without_server_address() {
    let toml = minimal_toml().replace("endpoint = \"203.0.113.10:51820\"\n", "");
    assert!(err_of(&toml).contains("endpoint or https_endpoint"));
}

#[test]
fn udp_cannot_use_an_https_address_in_an_app_profile() {
    let only_https = full_toml().replace("endpoint = \"203.0.113.10:51820\"\n", "");
    let text = only_https.replace("\"auto\"", "\"udp\"");
    let error = err_of(&text);
    assert_no_secrets(&error);
    assert!(error.contains("UDP needs peer.endpoint"));

    // Import and the profile editor share this rule. Keeping a spare HTTPS
    // address on a working UDP profile is still allowed.
    let https = only_https.replace("\"auto\"", "\"https\"");
    let mut view = Profile::from_toml(&https).unwrap().view().clone();
    view.peer.transport = Some("udp".into());
    assert!(Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), None).is_err());
    assert!(Profile::from_toml(&full_toml().replace("\"auto\"", "\"udp\"")).is_ok());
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
    assert!(Profile::new(view.clone(), &DEVICE_KEY[..31], None, None).is_err());
    assert!(Profile::new(view.clone(), &DEVICE_KEY, Some(&TEST_PSK[..5]), None).is_err());
    let mut bad = view.clone();
    bad.padding = Some("huge".to_owned());
    assert!(Profile::new(bad, &DEVICE_KEY, None, None).is_err());
    let mut bad = view;
    bad.peer.transport = Some("AUTO".to_owned());
    assert!(Profile::new(bad, &DEVICE_KEY, None, None).is_err());
}

#[test]
fn json_view_rejects_unknown_fields() {
    let profile = Profile::from_toml(&minimal_toml()).unwrap();
    let json = profile.view().to_json().unwrap();
    for key in ["private_key", "psk", "pq_private_key"] {
        let extra = json.replacen('{', &format!("{{\"{key}\":\"x\","), 1);
        let err = ProfileView::from_json(&extra).unwrap_err().to_string();
        assert!(err.contains(key), "{err}");
    }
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

#[test]
fn pq_profile_round_trips_through_toml_and_json() {
    let profile = Profile::from_toml(&pq_toml()).unwrap();
    assert_eq!(profile.pq_private_key_bytes(), Some(&DEVICE_PQ_SEED));
    assert_eq!(
        profile.view().peer.pq_public_key.as_deref(),
        Some(server_pq_public().as_str())
    );
    let own = profile.pq_static_key().unwrap();
    assert_eq!(
        STANDARD.encode(own.public_key().as_bytes()),
        pq_public_key_of(&DEVICE_PQ_SEED).unwrap()
    );

    // TOML: export and import again.
    let written = profile.to_toml().unwrap();
    assert!(written.contains(&format!("pq_private_key = \"{}\"", b64(&DEVICE_PQ_SEED))));
    assert!(written.contains(&format!("pq_public_key = \"{}\"", server_pq_public())));
    let again = Profile::from_toml(&written).unwrap();
    assert_eq!(again.view(), profile.view());
    assert_eq!(again.pq_private_key_bytes(), Some(&DEVICE_PQ_SEED));

    // JNI: the view carries the server's key, the seed travels apart.
    let json = profile.view().to_json().unwrap();
    assert!(
        json.contains(&format!("\"pq_public_key\":\"{}\"", server_pq_public())),
        "{json}"
    );
    assert_no_secrets(&json);
    let view = ProfileView::from_json(&json).unwrap();
    let rebuilt = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), Some(&DEVICE_PQ_SEED)).unwrap();
    assert_eq!(rebuilt.view(), profile.view());
    assert_eq!(rebuilt.to_toml().unwrap().as_str(), written.as_str());
}

#[test]
fn config_carries_pq_keys() {
    let config = Profile::from_toml(&pq_toml()).unwrap().to_config().unwrap();
    assert_eq!(
        config.interface.pq_private_key_file,
        Some(PathBuf::from(INLINE_KEY))
    );
    assert_eq!(config.peers[0].pq_public_key, Some(server_pq_public()));

    let config = Profile::from_toml(&full_toml())
        .unwrap()
        .to_config()
        .unwrap();
    assert_eq!(config.interface.pq_private_key_file, None);
    assert_eq!(config.peers[0].pq_public_key, None);
}

#[test]
fn pq_seed_without_server_pq_key_is_allowed() {
    // The seed waits for the server's ML-KEM key; until then the handshake
    // is v0.1 (SPEC.md §4.7.4).
    let text = minimal_toml().replacen(
        "address",
        &format!("pq_private_key = \"{}\"\naddress", b64(&DEVICE_PQ_SEED)),
        1,
    );
    let profile = Profile::from_toml(&text).unwrap();
    assert_eq!(profile.pq_private_key_bytes(), Some(&DEVICE_PQ_SEED));
    assert_eq!(profile.view().peer.pq_public_key, None);
    let config = profile.to_config().unwrap();
    assert!(config.interface.pq_private_key_file.is_some());
    assert_eq!(config.peers[0].pq_public_key, None);
    let again = Profile::from_toml(&profile.to_toml().unwrap()).unwrap();
    assert_eq!(again.pq_private_key_bytes(), Some(&DEVICE_PQ_SEED));
}

#[test]
fn rejects_server_pq_key_without_own_seed() {
    let text = pq_toml().replace(
        &format!("pq_private_key = \"{}\"\n", b64(&DEVICE_PQ_SEED)),
        "",
    );
    let msg = err_of(&text);
    assert!(
        msg.contains("peer.pq_public_key needs interface.pq_private_key"),
        "{msg}"
    );
    // The profile has no key files to point at.
    assert!(!msg.contains("_file"), "{msg}");
    assert!(!msg.contains(&server_pq_public()[..12]), "{msg}");
    assert_no_secrets(&msg);

    // The same over JNI: a view with the server's key and no seed.
    let view = Profile::from_toml(&pq_toml()).unwrap().view().clone();
    let err = Profile::new(view, &DEVICE_KEY, None, None).unwrap_err();
    assert_eq!(err.to_string(), msg);
}

#[test]
fn rejects_bad_pq_seed() {
    let good = b64(&DEVICE_PQ_SEED);
    for bad in [
        "",
        "AAAA",
        "not base64 at all!",
        &b64(&[0x46; 63]),
        &b64(&[0x46; 65]),
        // An X25519 key is not an ML-KEM seed.
        &b64(&DEVICE_KEY),
    ] {
        let msg = err_of(&pq_toml().replace(&good, bad));
        assert!(
            msg.contains("interface.pq_private_key must be 64 bytes"),
            "{msg}"
        );
        assert_no_secrets(&msg);
    }
    let view = Profile::from_toml(&pq_toml()).unwrap().view().clone();
    for len in [0, 32, 63, 65] {
        let seed = vec![0x46; len];
        let err = Profile::new(view.clone(), &DEVICE_KEY, None, Some(&seed)).unwrap_err();
        assert!(
            err.to_string()
                .contains("ML-KEM private key must be 64 bytes"),
            "{err}"
        );
    }
}

#[test]
fn rejects_bad_pq_public_key_without_quoting_it() {
    let good = server_pq_public();
    let mut raw = STANDARD.decode(&good).unwrap();
    let short = b64(&raw[..raw.len() - 1]);
    // A coefficient of 0xFFF (>= q = 3329) fails the FIPS 203 §7.2 check.
    raw[0] = 0xFF;
    raw[1] |= 0x0F;
    let out_of_range = b64(&raw);
    let x25519 = server_public();
    for bad in [
        "",
        "not base64 at all!",
        short.as_str(),
        out_of_range.as_str(),
        x25519.as_str(),
    ] {
        let text = pq_toml().replace(&good, bad);
        let msg = err_of(&text);
        assert!(msg.contains("pq_public_key"), "{msg}");
        if bad.len() >= 12 {
            assert!(!msg.contains(&bad[..12]), "{msg}");
        }
        assert_no_secrets(&msg);

        // The same key in the JSON view.
        let mut view = Profile::from_toml(&pq_toml()).unwrap().view().clone();
        view.peer.pq_public_key = Some(bad.to_owned());
        let err = Profile::new(view, &DEVICE_KEY, None, Some(&DEVICE_PQ_SEED))
            .unwrap_err()
            .to_string();
        assert!(err.contains("pq_public_key"), "{err}");
        if bad.len() >= 12 {
            assert!(!err.contains(&bad[..12]), "{err}");
        }
    }
}

#[test]
fn rejects_own_pq_key_as_server() {
    let own = pq_public_key_of(&DEVICE_PQ_SEED).unwrap();
    let msg = err_of(&pq_toml().replace(&server_pq_public(), &own));
    assert!(msg.contains("own ML-KEM public key"), "{msg}");
}

#[test]
fn json_view_without_pq_public_key_still_parses() {
    // JSON stored by an app before profiles had ML-KEM keys.
    let json = Profile::from_toml(&full_toml())
        .unwrap()
        .view()
        .to_json()
        .unwrap();
    assert!(json.contains("\"pq_public_key\":null"), "{json}");
    let old = json.replacen("\"pq_public_key\":null,", "", 1);
    assert!(!old.contains("pq_public_key"), "{old}");
    let view = ProfileView::from_json(&old).unwrap();
    assert_eq!(view.peer.pq_public_key, None);
    let profile = Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), Some(&DEVICE_PQ_SEED)).unwrap();
    assert_eq!(profile.pq_private_key_bytes(), Some(&DEVICE_PQ_SEED));
}

#[test]
fn generated_pq_keys_are_fresh_and_match_cli() {
    let a = generate_pq_private_key();
    let b = generate_pq_private_key();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes(), &[0u8; ML_KEM_SEED_LEN]);
    let public = pq_public_key_of(a.as_bytes()).unwrap();
    assert_eq!(
        public,
        derive_pq_public_key_b64(&b64(a.as_bytes())).unwrap()
    );
    assert_eq!(STANDARD.decode(&public).unwrap().len(), 1184);
    for len in [0, 32, 63, 65] {
        let err = pq_public_key_of(&vec![0x46; len]).unwrap_err();
        assert!(err.to_string().contains("64 bytes"), "{err}");
    }
}
