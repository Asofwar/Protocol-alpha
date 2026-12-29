use super::*;
use serde_json::json;

const ID: &str = "ap0123456789abcdef";
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 6);

fn fixture() -> (Value, Value) {
    let settings = json!({
        "zone":"aph","source_rule":["aph_dns","aph_wan"],
        "lan_zone":"lan","lan_subnet":"192.168.1.0/24"
    });
    let firewall = json!({
        "cfg01":{".type":"zone","name":"aph","network":["alpha_srv"],"input":"REJECT","forward":"DROP"},
        "cfg02":{".type":"zone",".anonymous":true,"name":"lan","network":"lan"},
        "aph_dns":{".type":"rule","src":"aph","family":"ipv4","target":"ACCEPT",
                   "dest_port":"53","src_ip":["10.7.0.2","10.7.0.3"]},
        "aph_wan":{".type":"rule","src":"aph","family":"ipv4","target":"ACCEPT",
                   "dest":"wan","src_ip":["10.7.0.2","10.7.0.3"]},
        "existing":{".type":"rule","src":"aph","dest":"lan","target":"ACCEPT","src_ip":"10.7.0.2/32"}
    });
    (settings, firewall)
}

fn run(s: &Value, f: &Value, home: bool, revoke: bool) -> Result<Vec<(&'static str, String)>> {
    plan(s, f, "alpha_srv", ID, CLIENT, home, revoke)
}

fn issued(f: &mut Value) {
    for key in ["aph_dns", "aph_wan"] {
        f[key]["src_ip"]
            .as_array_mut()
            .unwrap()
            .push(json!("10.7.0.6"));
    }
}

#[test]
fn guest_changes_only_explicit_source_lists() {
    let (s, mut f) = fixture();
    let dns = "firewall.aph_dns.src_ip=10.7.0.6".to_owned();
    let wan = "firewall.aph_wan.src_ip=10.7.0.6".to_owned();
    assert_eq!(
        run(&s, &f, false, false).unwrap(),
        [("add_list", dns.clone()), ("add_list", wan.clone())]
    );
    assert!(run(&s, &f, false, true).is_err());
    issued(&mut f);
    assert!(run(&s, &f, false, false).is_err());
    assert_eq!(
        run(&s, &f, false, true).unwrap(),
        [("del_list", dns), ("del_list", wan)]
    );
    f["aph_wan"]["src_ip"] = json!(["10.7.0.6"]);
    assert!(run(&s, &f, false, true).is_err());
}

#[test]
fn require_dedicated_zone_and_named_ipv4_host_lists() {
    let (mut s, f) = fixture();
    for (section, key, value) in [
        ("cfg01", "input", json!("ACCEPT")),
        ("cfg01", "forward", json!("ACCEPT")),
        ("cfg01", "network", json!(["alpha_srv", "wan"])),
        ("cfg01", "device", json!("eth0")),
        ("aph_dns", "enabled", json!("0")),
        ("aph_dns", ".anonymous", json!(true)),
        ("aph_dns", "family", json!("ipv6")),
        ("aph_dns", "src", json!("*")),
        ("aph_dns", "dest", json!("lan")),
        ("aph_dns", "dest", json!("*")),
        ("aph_dns", "target", json!("DROP")),
        ("aph_dns", "src_ip", json!(["10.7.0.0/24"])),
        ("aph_dns", "src_ip", json!([])),
        ("aph_dns", "src_ip", json!("10.7.0.2")),
    ] {
        let mut modified = f.clone();
        modified[section][key] = value;
        assert!(run(&s, &modified, false, false).is_err(), "{section}.{key}");
    }
    for rules in [
        json!([]),
        json!(["aph_dns", "aph_dns"]),
        json!(["aph_dns.src_ip"]),
    ] {
        s["source_rule"] = rules;
        assert!(run(&s, &f, false, false).is_err());
    }
}

#[test]
fn reject_a_second_zone_or_duplicate_rule_name() {
    let (s, mut f) = fixture();
    f["cfg02"]["network"] = json!(["lan", "alpha_srv"]);
    assert!(run(&s, &f, false, false).is_err());
    f["cfg02"]["network"] = json!("lan");
    f["existing"]["name"] = json!(format!("Alpha-alpha_srv-{ID}"));
    assert!(run(&s, &f, true, false).is_err());
}

#[test]
fn guest_cannot_inherit_home_access() {
    let (s, mut f) = fixture();
    for src in [
        json!("10.7.0.6"),
        json!(["10.7.0.0/24"]),
        json!("*"),
        Value::Null,
    ] {
        f["existing"]["src_ip"] = src;
        assert!(run(&s, &f, false, false).is_err());
    }
    f["existing"] = json!({".type":"forwarding","src":"aph","dest":"lan"});
    assert!(run(&s, &f, false, false).is_err());
    f["existing"]["enabled"] = json!("0");
    assert!(run(&s, &f, false, false).is_ok());
    f[ID] = json!({".type":"other"});
    assert!(run(&s, &f, false, false).is_err());
    assert!(run(&s, &f, true, false).is_err());
}

#[test]
fn home_rule_is_private_and_revocation_requires_an_exact_match() {
    let (s, mut f) = fixture();
    let ops = run(&s, &f, true, false).unwrap();
    assert_eq!(ops[2], ("set", format!("firewall.{ID}=rule")));
    f[ID] = json!({".type":"rule",".name":ID,".anonymous":false,".index":9});
    for (op, arg) in &ops[3..] {
        assert_eq!(*op, "set");
        let (key, value) = arg
            .strip_prefix(&format!("firewall.{ID}."))
            .unwrap()
            .split_once('=')
            .unwrap();
        f[ID][key] = json!(value);
    }
    assert_eq!(
        f[ID],
        json!({
            ".type":"rule",".name":ID,".anonymous":false,".index":9,
            "name":format!("Alpha-alpha_srv-{ID}"),"src":"aph","src_ip":"10.7.0.6",
            "dest":"lan","dest_ip":"192.168.1.0/24","family":"ipv4","proto":"all","target":"ACCEPT"
        })
    );
    issued(&mut f);
    let revoked = run(&s, &f, true, true).unwrap();
    assert_eq!(revoked.len(), 3);
    assert_eq!(revoked[2], ("delete", format!("firewall.{ID}")));
    for field in [
        ".type", ".name", "name", "src_ip", "proto", "dest_ip", "extra",
    ] {
        let mut modified = f.clone();
        modified[ID][field] = json!("changed");
        assert!(run(&s, &modified, true, true).is_err(), "{field}");
    }
}

#[test]
fn reject_invalid_home_networks_and_profile_ids() {
    let (mut s, f) = fixture();
    for id in ["ap1", "0123456789abcdef", "ap0123456789abcde.", "foo=rule"] {
        assert!(plan(&s, &f, "alpha_srv", id, CLIENT, true, false).is_err());
    }
    for net in [
        "192.168.1.1/24",
        "0.0.0.0/0",
        "10.0.0.0/7",
        "10.7.0.0/24",
        "203.0.113.0/24",
        "fd00::/64",
    ] {
        s["lan_subnet"] = json!(net);
        assert!(run(&s, &f, true, false).is_err(), "{net}");
    }
}
