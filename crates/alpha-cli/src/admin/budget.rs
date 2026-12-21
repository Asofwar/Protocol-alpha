//! One kernel quota per grant, shared by both protocols and directions.
//! Rebuilding an address map must not reset other clients' live counters.
use std::{collections::BTreeMap, fmt::Write as _};

use serde::{Deserialize, Serialize};

use super::{agent::Client, node::Node, Result};

pub(super) type Usage = BTreeMap<u64, u64>;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Quota {
    pub(super) serial: u64,
    pub(super) mib: u32,
}

impl Quota {
    pub(super) fn bytes(self) -> u64 {
        u64::from(self.mib) * 1_048_576
    }
}

pub(super) fn dispatch(
    text: &mut String,
    node: &Node,
    clients: &[Client],
    chain: &str,
    kind: &str,
    name: impl Fn(&Client, bool) -> Option<String>,
) {
    for (out, device, addr) in [(true, "iifname", "saddr"), (false, "oifname", "daddr")] {
        for family in ["ip", "ip6"] {
            let entries: Vec<_> = clients
                .iter()
                .filter_map(|c| {
                    let target = name(c, out)?;
                    let ip = if family == "ip" {
                        node.ipv4(c.slot).to_string()
                    } else {
                        node.ipv6(c.slot).to_string()
                    };
                    Some(format!(r#"{ip} : "{target}""#))
                })
                .collect();
            if !entries.is_empty() {
                writeln!(text, r#"add rule inet pa_usage {chain} {device} "pa-users" {kind} name {family} {addr} map {{ {} }} drop"#, entries.join(", ")).unwrap();
            }
        }
    }
}

pub(super) fn rules(
    node: &Node,
    clients: &[Client],
    live: &Usage,
    saved: &Usage,
) -> Result<String> {
    let mut text = String::from("flush chain inet pa_usage budget\n");
    let mut wanted = BTreeMap::new();
    for q in clients.iter().filter_map(|c| c.quota) {
        if wanted.insert(q.serial, q).is_some() {
            return Err("duplicate grant".into());
        }
        if !live.contains_key(&q.serial) {
            let bytes = q.bytes();
            // A missing checkpoint can never issue another allowance.
            let used = saved.get(&q.serial).copied().unwrap_or(bytes).min(bytes);
            writeln!(
                text,
                "add quota inet pa_usage q{} {{ over {bytes} bytes used {used} bytes; }}",
                q.serial
            )
            .unwrap();
        }
    }
    for serial in live.keys().filter(|k| !wanted.contains_key(k)) {
        writeln!(text, "delete quota inet pa_usage q{serial}").unwrap();
    }
    dispatch(&mut text, node, clients, "budget", "quota", |c, _| {
        c.quota.map(|q| format!("q{}", q.serial))
    });
    Ok(text)
}

pub(super) type Rates = std::collections::BTreeSet<String>;

pub(super) fn valid_rate(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("tx").or_else(|| name.strip_prefix("rx")) else {
        return false;
    };
    let Some((id, rate)) = rest.split_once('_') else {
        return false;
    };
    id.parse::<u64>().is_ok_and(|id| id > 0)
        && rate
            .parse::<u16>()
            .is_ok_and(|r| (1..=super::request::MAX_RATE).contains(&r))
        && rest.bytes().all(|b| b.is_ascii_digit() || b == b'_')
}

pub(super) fn speeds(node: &Node, clients: &[Client], live: &Rates) -> String {
    let mut text = String::from("flush chain inet pa_usage speed\n");
    let mut wanted = Rates::new();
    let name = |c: &Client, out: bool| {
        let (direction, rate) = if out {
            ("tx", c.up_mbps)
        } else {
            ("rx", c.down_mbps)
        };
        (rate > 0).then(|| format!("{direction}{}_{rate}", c.id))
    };
    for c in clients {
        for (out, mbps) in [(true, c.up_mbps), (false, c.down_mbps)] {
            if let Some(key) = name(c, out) {
                if !live.contains(&key) {
                    // Add 125 ms or one large frame to nft's one-second bucket.
                    let rate = u64::from(mbps) * 125_000;
                    let burst = (rate / 8).max(65_536);
                    writeln!(text,"add limit inet pa_usage {key} {{ rate over {rate} bytes/second burst {burst} bytes; }}").unwrap();
                }
                wanted.insert(key);
            }
        }
    }
    for key in live.difference(&wanted) {
        writeln!(text, "delete limit inet pa_usage {key}").unwrap();
    }
    dispatch(&mut text, node, clients, "speed", "limit", name);
    text
}

#[cfg(test)]
mod tests {
    use super::super::{
        node::{self, Role},
        read_json,
        tests::Temp,
    };
    use super::*;

    #[test]
    fn accepts_only_managed_limit_names() {
        assert!(valid_rate("tx1_2") && valid_rate("rx1249_10000"));
        for invalid in [
            "tx1_0",
            "rx0_10",
            "tx1_2\n",
            "uplink",
            "rx1_2;",
            "rx1_+3",
            "tx3_10001",
        ] {
            assert!(!valid_rate(invalid));
        }
    }

    #[test]
    fn keeps_live_quota_and_only_restores_new_counters_from_storage() {
        let dir = Temp::new();
        node::create(&dir.0, node::sample(Role::Server), &[][..]).unwrap();
        let node = read_json(&dir.0.join("node.json")).unwrap();
        let c:Client=serde_json::from_str(r#"{"id":1,"slot":5,"name":"Private","enabled":true,"created":1,"issued":1,"keys":{"key":"test","pq":"test"},"quota":{"serial":9,"mib":2}}"#).unwrap();
        let clients = &[c];
        let live = Usage::from([(9, 45), (12, 10)]);
        let data = Usage::from([(9, 32)]);
        let script = rules(&node, clients, &live, &data).unwrap();
        assert!(script.contains("delete quota inet pa_usage q12"));
        assert!(!script.contains("add quota"));
        assert_eq!(script.matches(r#": "q9""#).count(), 4);
        assert!(!script.contains("Private"));
        let empty = Usage::new();
        let script = rules(&node, clients, &empty, &data).unwrap();
        assert!(script.contains("over 2097152 bytes used 32 bytes"));
        assert!(rules(&node, clients, &empty, &empty)
            .unwrap()
            .contains("used 2097152 bytes"));
    }
}
