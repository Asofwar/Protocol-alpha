//! The cases of `apps/autotunnel/src/test`: both sides must decide alike.

use super::*;

const HOME_AP: &str = "aa:bb:cc:dd:ee:ff";

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|&s| s.to_owned()).collect()
}

fn tunnel(id: &str, wifi: &[&str]) -> TunnelRule {
    TunnelRule {
        id: id.into(),
        name: format!("name of {id}"),
        wifi: strings(wifi),
    }
}

fn wifi(ssid: &str) -> Option<Network> {
    at(Some(ssid), None)
}

fn at(ssid: Option<&str>, bssid: Option<&str>) -> Option<Network> {
    Some(Network::Wifi {
        ssid: ssid.map(str::to_owned),
        bssid: bssid.map(str::to_owned),
    })
}

fn rules(tunnels: &[TunnelRule]) -> Rules {
    Rules {
        enabled: true,
        on_wifi: true,
        on_ethernet: true,
        wifi_stop_delay: secs(10),
        tunnels: tunnels.to_vec(),
        ..Rules::default()
    }
}

fn three() -> Rules {
    rules(&[
        tunnel("first", &[]),
        tunnel("second", &[]),
        tunnel("third", &[]),
    ])
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `Ok(id)` of the tunnel to run, `Err("off" | "trusted" | "keep")`.
fn decide(rules: &Rules, network: Option<Network>) -> Result<&str, &'static str> {
    match rules.target(network.as_ref()) {
        Target::On(tunnel) => Ok(&tunnel.id),
        Target::Off { trusted: true } => Err("trusted"),
        Target::Off { trusted: false } => Err("off"),
        Target::Keep => Err("keep"),
    }
}

fn name_matches(pattern: &str, wildcards: bool, name: &str) -> bool {
    Pattern::parse(pattern, wildcards)
        .expect("pattern")
        .matches(Place {
            ssid: Some(name),
            bssid: None,
        })
}

#[test]
fn names_without_wildcards_are_literal() {
    assert!(name_matches("Home", false, "Home"));
    for name in ["home", "Home2", ""] {
        assert!(!name_matches("Home", false, name), "{name}");
    }
    assert!(name_matches("*", false, "*"));
    assert!(!name_matches("*", false, "Home"));
    assert!(name_matches("!Cafe", false, "!Cafe"));
}

#[test]
fn wildcards_in_names() {
    for (pattern, name, want) in [
        ("Office*", "Office", true),
        ("Office*", "Office-5G", true),
        ("Office*", "MyOffice", false),
        ("*cafe*", "best cafe ever", true),
        ("Net?", "Net1", true),
        ("Net?", "Net", false),
        ("Net?", "Net12", false),
        ("a*b*c", "aXXbYYc", true),
        ("a*b*c", "aXXbYY", false),
        ("**", "", true),
        (r"Guest\*", "Guest*", true),
        (r"Guest\*", "Guest-1", false),
        (r"\!Bang", "!Bang", true),
        (r"a\\b", r"a\b", true),
        ("my.net (5G) [x]+", "my.net (5G) [x]+", true),
        ("my.net", "myXnet", false),
        ("Кафе ?", "Кафе №", true),
    ] {
        assert_eq!(name_matches(pattern, true, name), want, "{pattern} {name}");
    }
    assert!(Pattern::parse("!Cafe*", true).expect("pattern").negated);
    assert!(Pattern::parse("!", true).is_none());
    assert!(Pattern::parse("", false).is_none());
    // Would take ages with a matcher that tries every split.
    assert!(!name_matches(
        "*a*a*a*a*a*a*a*a*b",
        true,
        &"a".repeat(10_000)
    ));
}

#[test]
fn addresses_are_told_from_names() {
    for (pattern, wildcards, want) in [
        ("AA:BB:CC:DD:EE:FF", false, true),
        ("aa:bb:cc:*", true, true),
        ("aa:bb:cc:*", false, false),
        ("ab:cd", true, false),
        (r"aa:bb:\*", true, false),
        ("aa:bb:cc:dd:ee:fg", false, false),
    ] {
        let parsed = Pattern::parse(pattern, wildcards).expect("pattern");
        assert_eq!(parsed.is_bssid, want, "{pattern}");
    }
    let place = Place {
        ssid: None,
        bssid: Some(HOME_AP),
    };
    assert!(Pattern::parse("AA:BB:*:FF", true)
        .expect("p")
        .matches(place));
}

#[test]
fn trusted_networks_need_no_tunnel() {
    let mut r = three();
    r.trusted_wifi = strings(&[" Home ", HOME_AP]);
    assert_eq!(decide(&r, wifi("Home")), Err("trusted"));
    assert_eq!(decide(&r, at(None, Some(HOME_AP))), Err("trusted"));
    assert_eq!(decide(&r, wifi("Cafe")), Ok("first"));
    // Unknown name: stay protected.
    assert_eq!(decide(&r, at(None, None)), Ok("first"));
    r.on_wifi = false;
    assert_eq!(decide(&r, wifi("Home")), Err("trusted"));
    assert_eq!(decide(&r, wifi("Cafe")), Err("off"));

    // `!` alone trusts nothing, `*` and `!` everything else.
    let mut r = three();
    r.use_wildcards = true;
    r.trusted_wifi = strings(&["!Cafe*"]);
    assert_eq!(decide(&r, wifi("Home")), Ok("first"));
    r.trusted_wifi = strings(&["*", "!Cafe*"]);
    assert_eq!(decide(&r, wifi("Home")), Err("trusted"));
    assert_eq!(decide(&r, wifi("Cafe Central")), Ok("first"));
}

#[test]
fn picked_names_are_literal_and_do_not_override_exceptions() {
    let names = ["Home-*", "?", "!Home", " Work ", r"a\b", HOME_AP];
    for wildcards in [false, true] {
        let mut r = three();
        r.exact_wifi = strings(&names);
        r.use_wildcards = wildcards;
        for name in names {
            assert_eq!(decide(&r, wifi(name)), Err("trusted"), "{name}");
        }
        for name in ["Home-A", "A", "Home", "Work", "ab", ""] {
            let network = at(Some(name), Some(HOME_AP));
            assert_eq!(decide(&r, network), Ok("first"), "{name}");
        }
    }
    let mut r = three();
    r.use_wildcards = true;
    r.exact_wifi = strings(&names);
    r.trusted_wifi = strings(&["!Home*", "!aa:bb:cc:*"]);
    assert_eq!(decide(&r, wifi("Home-*")), Ok("first"));
    assert_eq!(decide(&r, at(Some("?"), Some(HOME_AP))), Ok("first"));
}

#[test]
fn missing_identifiers_cannot_clear_trust_exceptions() {
    let clear = Some("11:22:33:44:55:66");
    for missing in [None, Some("")] {
        let mut r = three();
        r.use_wildcards = true;
        r.trusted_wifi = strings(&["*", "!aa:bb:cc:*"]);
        assert_eq!(decide(&r, at(Some("Cafe"), missing)), Ok("first"));
        assert_eq!(decide(&r, at(missing, clear)), Ok("first"));
        r.trusted_wifi = strings(&["!aa:bb:cc:*"]);
        r.exact_wifi = strings(&["Cafe"]);
        assert_eq!(decide(&r, at(Some("Cafe"), missing)), Ok("first"));
        assert_eq!(decide(&r, at(Some("Cafe"), clear)), Err("trusted"));
        r.trusted_wifi = strings(&[HOME_AP, "!Guest*"]);
        assert_eq!(decide(&r, at(missing, Some(HOME_AP))), Ok("first"));
        r.use_wildcards = false;
        assert_eq!(decide(&r, at(missing, Some(HOME_AP))), Err("trusted"));
    }
}

#[test]
fn missing_identifiers_skip_only_the_mapping_with_an_unchecked_exception() {
    let mut r = rules(&[
        tunnel("fallback", &[]),
        tunnel("cafe", &["Cafe", "!aa:bb:cc:*"]),
        tunnel("ap", &[HOME_AP, "!Guest*"]),
    ]);
    r.use_wildcards = true;
    for missing in [None, Some("")] {
        assert_eq!(decide(&r, at(Some("Cafe"), missing)), Ok("fallback"));
        assert_eq!(decide(&r, at(missing, Some(HOME_AP))), Ok("fallback"));
    }
    assert_eq!(decide(&r, at(Some("Cafe"), Some(HOME_AP))), Ok("ap"));
    r.tunnels.push(tunnel("other", &["Ca*"]));
    assert_eq!(decide(&r, wifi("Cafe")), Ok("other"));
}

#[test]
fn every_kind_of_network_has_its_switch_and_tunnel() {
    let mut r = three();
    assert_eq!(decide(&r, None), Err("keep"));
    assert_eq!(decide(&r, Some(Network::Ethernet)), Ok("first"));
    r.default_tunnel = Some("second".into());
    r.wifi_tunnel = Some("gone".into());
    r.ethernet_tunnel = Some("third".into());
    r.stop_on_no_network = true;
    assert_eq!(decide(&r, None), Err("off"));
    assert_eq!(decide(&r, Some(Network::Ethernet)), Ok("third"));
    assert_eq!(decide(&r, wifi("Cafe")), Ok("second"));
    r.on_ethernet = false;
    assert_eq!(decide(&r, Some(Network::Ethernet)), Err("off"));
    r.tunnels.clear();
    assert_eq!(decide(&r, wifi("Cafe")), Err("off"));
    r.enabled = false;
    assert_eq!(decide(&r, wifi("Cafe")), Err("keep"));
}

#[test]
fn the_closest_entry_picks_the_tunnel() {
    let mut r = rules(&[
        tunnel("name*", &["Office*"]),
        tunnel("longer name*", &["Office-5G*"]),
        tunnel("address*", &["aa:bb:cc:*"]),
        tunnel("name", &["Office-5G"]),
        tunnel("address", &[HOME_AP]),
        tunnel("third", &[]),
        tunnel("corp", &["Corp*", "!Corp-Guest"]),
        tunnel("corp too", &["Corp*"]),
    ]);
    r.use_wildcards = true;
    r.wifi_tunnel = Some("third".into());
    let near = Some("aa:bb:cc:00:00:00");
    assert_eq!(
        decide(&r, at(Some("Office-5G"), Some(HOME_AP))),
        Ok("address")
    );
    assert_eq!(decide(&r, at(Some("Office-5G"), near)), Ok("name"));
    assert_eq!(decide(&r, at(Some("Office-5G-2"), near)), Ok("address*"));
    assert_eq!(decide(&r, wifi("Office-5G-2")), Ok("longer name*"));
    assert_eq!(decide(&r, wifi("Office-2G")), Ok("name*"));
    assert_eq!(decide(&r, wifi("Cafe")), Ok("third"));
    assert_eq!(decide(&r, wifi("Corp-Main")), Ok("corp"));
    assert_eq!(decide(&r, wifi("Corp-Guest")), Ok("corp too"));
}

fn start(id: &str) -> Option<Action> {
    Some(Action::Start(id.into()))
}

/// Home is trusted, "Office" has the tunnel `work`, others get `vpn`.
fn engine() -> Engine {
    let mut r = rules(&[tunnel("vpn", &[]), tunnel("work", &["Office"])]);
    r.trusted_wifi = strings(&["Home"]);
    let mut engine = Engine::default();
    assert_eq!(engine.rules_changed(secs(0), r), None, "no network yet");
    engine
}

#[test]
fn the_tunnel_follows_the_network() {
    let mut e = engine();
    assert_eq!(e.network_changed(secs(0), wifi("Cafe")), start("vpn"));
    assert_eq!(e.network_changed(secs(1), wifi("Cafe")), None);
    assert_eq!(e.network_changed(secs(2), wifi("Office")), start("work"));
    assert_eq!(e.network_changed(secs(3), None), None);
    // Nothing runs: nothing to stop.
    e.set_running(None);
    assert_eq!(e.network_changed(secs(4), wifi("Home")), None);
    assert_eq!(e.poll(secs(99)), None);
}

#[test]
fn a_trusted_network_must_last_before_the_stop() {
    let mut e = engine();
    e.network_changed(secs(0), wifi("Cafe"));
    assert_eq!(e.network_changed(secs(1), wifi("Home")), None);
    assert_eq!(e.poll(secs(10)), None);
    // It flaps: the wait starts again.
    assert_eq!(e.network_changed(secs(10), wifi("Cafe")), None);
    assert_eq!(e.network_changed(secs(11), wifi("Home")), None);
    assert_eq!(e.poll(secs(20)), None);
    assert_eq!(e.poll(secs(21)), Some(Action::Stop));
    assert_eq!(e.poll(secs(40)), None);
    // A wired network without a tunnel stops it at once.
    e.network_changed(secs(41), wifi("Cafe"));
    let mut r = e.rules().clone();
    r.on_ethernet = false;
    assert_eq!(e.rules_changed(secs(42), r), None);
    let wired = Some(Network::Ethernet);
    assert_eq!(e.network_changed(secs(43), wired), Some(Action::Stop));
}

#[test]
fn a_manual_change_holds_until_another_network() {
    let mut e = engine();
    e.network_changed(secs(0), wifi("Cafe"));
    e.manual(None);
    assert!(e.is_held());
    for network in [wifi("Cafe"), None, wifi("Cafe")] {
        assert_eq!(e.network_changed(secs(1), network), None);
    }
    assert_eq!(e.network_changed(secs(2), wifi("Bar")), start("vpn"));
    assert!(!e.is_held());

    // Also in the middle of the wait for a stop.
    e.network_changed(secs(3), wifi("Home"));
    e.manual(Some("name of vpn".into()));
    assert_eq!(e.poll(secs(60)), None);

    // Turning the rules off and on ends the hold.
    e.network_changed(secs(61), wifi("Cafe"));
    e.manual(None);
    let on = e.rules().clone();
    let mut off = on.clone();
    off.enabled = false;
    assert_eq!(e.rules_changed(secs(62), off), None);
    assert_eq!(e.rules_changed(secs(63), on), start("vpn"));
}

#[test]
fn a_manual_change_before_the_first_network_counts() {
    let mut e = engine();
    e.manual(None);
    assert_eq!(e.network_changed(secs(0), wifi("Cafe")), None);
    assert_eq!(e.network_changed(secs(1), wifi("Bar")), start("vpn"));
}

#[test]
fn another_access_point_counts_only_with_address_entries() {
    let (a, b) = (Some("aa:aa:aa:aa:aa:01"), Some("aa:aa:aa:aa:aa:02"));
    for (entry, want) in [("Lab", None), (HOME_AP, start("vpn"))] {
        let mut e = engine();
        let mut r = e.rules().clone();
        r.tunnels.push(tunnel("ap", &[entry]));
        e.rules_changed(secs(0), r);
        e.network_changed(secs(0), at(Some("Cafe"), a));
        e.manual(None);
        let next = e.network_changed(secs(1), at(Some("Cafe"), b));
        assert_eq!(next, want, "{entry}");
    }
}

#[test]
fn a_failed_action_is_tried_again() {
    let mut e = engine();
    e.network_changed(secs(0), wifi("Cafe"));
    e.set_running(None);
    assert_eq!(e.poll(secs(1)), None, "a tunnel that ended is left alone");
    e.failed();
    assert_eq!(e.poll(secs(2)), start("vpn"));
}

#[test]
fn negative_tunnels_that_cannot_be_told_apart() {
    assert!(check_tunnels(&[tunnel("a", &[]), tunnel("b", &[])]).is_ok());
    assert!(check_tunnels(&[tunnel("a", &[]), tunnel("a", &[])]).is_err());
    assert!(check_tunnels(&[tunnel("", &[])]).is_err());
}
