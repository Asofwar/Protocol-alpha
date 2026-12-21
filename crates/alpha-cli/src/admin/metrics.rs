//! Sample cleartext IP bytes at the managed client interface. A keepalive
//! does not indicate application activity and never counts as traffic.
use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write as _,
    net::IpAddr,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{agent::Client, node::Node, now, Result};

#[derive(Default, Copy, Clone)]
struct Bytes {
    sent: u64,
    received: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Traffic {
    sent: u64,
    received: u64,
    last: Option<u64>,
    tx: u64,
    rx: u64,
}

#[derive(Default)]
struct Slot {
    id: u64,
    before: Bytes,
    totals: Traffic,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Point {
    at: u64,
    tx: u64,
    rx: u64,
}

pub(super) struct Meter {
    slots: BTreeMap<u8, Slot>,
    start: u64,
    attempted: Option<Instant>,
    sampled: Option<Instant>,
    history: VecDeque<Point>,
    ok: bool,
    direct: Arc<AtomicUsize>,
}

fn counters(bytes: &[u8]) -> Result<BTreeMap<IpAddr, Bytes>> {
    let doc: Value = serde_json::from_slice(bytes)?;
    let mut result = BTreeMap::<IpAddr, Bytes>::new();
    let mut found = 0;
    for item in doc["nftables"].as_array().ok_or("missing table")? {
        let set = &item["set"];
        let sending = match set["name"].as_str() {
            Some("tx4" | "tx6") => true,
            Some("rx4" | "rx6") => false,
            _ => continue,
        };
        found += 1;
        if let Some(entries) = set.get("elem") {
            for entry in entries.as_array().ok_or("bad counter set")? {
                let elem = &entry["elem"];
                let ip: IpAddr = elem["val"].as_str().ok_or("no address")?.parse()?;
                let count = elem["counter"]["bytes"].as_u64().ok_or("no bytes")?;
                let current = result.entry(ip).or_default();
                if sending {
                    current.sent = count;
                } else {
                    current.received = count;
                }
            }
        }
    }
    if found != 4 {
        return Err("missing counter sets".into());
    }
    Ok(result)
}

fn read() -> Result<BTreeMap<IpAddr, Bytes>> {
    let output = Command::new("nft")
        .args(["-j", "list", "table", "inet", "pa_usage"])
        .output()?;
    if !output.status.success() {
        return Err("no accounting table".into());
    }
    counters(&output.stdout)
}

fn usage(node: &Node, slot: u8, reading: &BTreeMap<IpAddr, Bytes>) -> Bytes {
    let a = reading
        .get(&node.ipv4(slot).into())
        .copied()
        .unwrap_or_default();
    let b = reading
        .get(&node.ipv6(slot).into())
        .copied()
        .unwrap_or_default();
    Bytes {
        sent: a.sent.saturating_add(b.sent),
        received: a.received.saturating_add(b.received),
    }
}

fn delta(value: u64, prev: u64) -> u64 {
    if value >= prev {
        value - prev
    } else {
        value
    }
}

impl Meter {
    pub(super) fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
            start: now(),
            attempted: None,
            sampled: None,
            history: VecDeque::new(),
            ok: false,
            direct: Arc::default(),
        }
    }

    pub(super) fn watch_routes(&mut self, dir: &std::path::Path) {
        let direct = self.direct.clone();
        let path = dir.join("direct.nft");
        std::thread::spawn(move || loop {
            if let Ok(rules) = std::fs::read_to_string(&path) {
                direct.store(rules.matches('/').count(), Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_secs(15));
        });
    }

    // Establish the baseline before handing out a new profile, including
    // when a deleted client's slot is reused between polling intervals.
    pub(super) fn register(&mut self, node: &Node, client: &Client) {
        if let Ok(reading) = read() {
            self.baseline(node, client, &reading);
        } else {
            self.ok = false;
        }
    }

    fn baseline(&mut self, node: &Node, client: &Client, reading: &BTreeMap<IpAddr, Bytes>) {
        self.slots.insert(
            client.slot,
            Slot {
                id: client.id,
                before: usage(node, client.slot, reading),
                ..Default::default()
            },
        );
    }

    pub(super) fn sample(&mut self, node: &Node, clients: &[Client]) {
        if self
            .attempted
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        self.attempted = Some(Instant::now());
        match read() {
            Ok(reading) => self.record(node, clients, &reading, Instant::now(), now()),
            Err(_) => {
                self.ok = false;
            }
        }
    }

    fn record(
        &mut self,
        node: &Node,
        clients: &[Client],
        reading: &BTreeMap<IpAddr, Bytes>,
        instant: Instant,
        at: u64,
    ) {
        let ms = self.sampled.map_or(0, |t| {
            instant.saturating_duration_since(t).as_millis() as u64
        });
        let mut point = Point { at, tx: 0, rx: 0 };
        self.slots
            .retain(|slot, _| clients.iter().any(|c| c.slot == *slot));
        for client in clients {
            let Some(state) = self
                .slots
                .get_mut(&client.slot)
                .filter(|s| s.id == client.id)
            else {
                self.baseline(node, client, reading);
                continue;
            };
            let current = usage(node, client.slot, reading);
            let tx = delta(current.sent, state.before.sent);
            let rx = delta(current.received, state.before.received);
            state.before = current;
            let stats = &mut state.totals;
            stats.sent = stats.sent.saturating_add(tx);
            stats.received = stats.received.saturating_add(rx);
            if tx > 0 || rx > 0 {
                stats.last = Some(at);
            }
            stats.tx = tx.saturating_mul(1000) / ms.max(1);
            stats.rx = rx.saturating_mul(1000) / ms.max(1);
            point.tx = point.tx.saturating_add(stats.tx);
            point.rx = point.rx.saturating_add(stats.rx);
        }
        if self.history.len() >= 100 {
            self.history.pop_front();
        }
        self.history.push_back(point);
        self.sampled = Some(instant);
        self.ok = true;
    }

    pub(super) fn snapshot<'a>(
        &'a self,
        node: &'a Node,
        clients: &'a [Client],
        revision: u64,
    ) -> Snapshot<'a> {
        let root = std::path::Path::new(super::ROOT);
        let reserve = root.join("reserve/port").is_file();
        let exits = super::failover::status();
        let interfaces: Vec<_> = [super::USERS, "pa-down", "pa-spare"]
            .into_iter()
            .filter(|name| match *name {
                "pa-spare" => reserve,
                "pa-down" => node.next.is_some(),
                _ => true,
            })
            .map(|name| Interface {
                name,
                up: std::path::Path::new("/sys/class/net").join(name).exists(),
            })
            .collect();
        let clients = clients
            .iter()
            .map(|c| {
                let traffic = self
                    .slots
                    .get(&c.slot)
                    .filter(|s| s.id == c.id)
                    .map(|s| &s.totals);
                Row {
                    id: c.id,
                    name: &c.name,
                    enabled: c.active(),
                    suspended: !c.enabled,
                    group: &c.group,
                    expired: c.expired,
                    expires_at: c.expires_at,
                    created: c.created,
                    issued: c.issued,
                    ip: node.ipv4(c.slot).into(),
                    ipv6: node.ipv6(c.slot).into(),
                    traffic,
                }
            })
            .collect();
        let network = super::observer::local(0).unwrap_or_default();
        Snapshot {
            revision,
            at: now(),
            since: self.start,
            ok: self.ok,
            reserve,
            labels: super::directory::read(root).unwrap_or_default(),
            reserve_available: exits.as_ref().is_some_and(|s| !s.reserve_connected)
                && root.join("reserve/next.invite").is_file(),
            exits,
            invite_available: node.next.is_some()
                && std::path::Path::new(super::ROOT)
                    .join("next.invite")
                    .is_file(),
            version: std::fs::read_to_string(std::path::Path::new(super::ROOT).join("version"))
                .unwrap_or_default()
                .trim()
                .to_string(),
            role: node.role,
            endpoint: node.endpoint,
            domain: &node.domain,
            next: node.next,
            link: network
                .first()
                .and_then(|hop| hop.next.as_ref())
                .map_or(node.link, |link| {
                    if link.tcp {
                        super::node::Link::Https
                    } else {
                        super::node::Link::Udp
                    }
                }),
            pool: node.pool,
            direct: self.direct.load(Ordering::Relaxed),
            reachable: network
                .first()
                .and_then(|h| h.next.as_ref())
                .map(|v| v.reached),
            network,
            interfaces,
            clients,
            history: &self.history,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Snapshot<'a> {
    revision: u64,
    at: u64,
    since: u64,
    ok: bool,
    reserve: bool,
    labels: [String; 10],
    reserve_available: bool,
    exits: Option<super::failover::Status>,
    invite_available: bool,
    version: String,
    role: super::node::Role,
    endpoint: Option<std::net::SocketAddr>,
    domain: &'a str,
    next: Option<std::net::SocketAddr>,
    link: super::node::Link,
    pool: ipnet::Ipv4Net,
    direct: usize,
    network: Vec<super::observation::Hop>,
    reachable: Option<bool>,
    interfaces: Vec<Interface<'a>>,
    clients: Vec<Row<'a>>,
    history: &'a VecDeque<Point>,
}

#[derive(Serialize)]
struct Interface<'a> {
    name: &'a str,
    up: bool,
}

#[derive(Serialize)]
struct Row<'a> {
    id: u64,
    name: &'a str,
    group: &'a str,
    expired: bool,
    expires_at: Option<u64>,
    suspended: bool,
    enabled: bool,
    ip: IpAddr,
    ipv6: IpAddr,
    created: u64,
    issued: u64,
    traffic: Option<&'a Traffic>,
}

impl Snapshot<'_> {
    pub(super) fn prometheus(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "# TYPE alpha_collection_up gauge\nalpha_collection_up {}",
            u8::from(self.ok)
        );
        let _ = writeln!(
            text,
            "# TYPE alpha_collection_start_seconds gauge\nalpha_collection_start_seconds {}",
            self.since
        );
        let _ = writeln!(
            text,
            "# TYPE alpha_clients gauge\nalpha_clients {}",
            self.clients.len()
        );
        if let Some(e) = &self.exits {
            for (key, on) in [
                ("primary_up", e.primary_ok),
                ("reserve_up", e.reserve_ok),
                (
                    "reserve_active",
                    e.active == super::request::Choice::Reserve,
                ),
                ("automatic_exit", e.mode == super::request::Choice::Auto),
            ] {
                let _ = writeln!(
                    text,
                    "# TYPE alpha_{key} gauge\nalpha_{key} {}",
                    u8::from(on)
                );
            }
        }
        if let Some(up) = self.reachable {
            let _ = writeln!(
                text,
                "# TYPE alpha_next_hop_up gauge\nalpha_next_hop_up {}",
                u8::from(up)
            );
        }
        for (s, kind) in [
            ("enabled", "gauge"),
            ("sent_bytes_total", "counter"),
            ("received_bytes_total", "counter"),
            ("last_activity_seconds", "gauge"),
        ] {
            let _ = writeln!(text, "# TYPE alpha_client_{s} {kind}");
            for client in &self.clients {
                let t = client.traffic;
                let value = match s {
                    "enabled" => u64::from(client.enabled),
                    "sent_bytes_total" => t.map_or(0, |t| t.sent),
                    "received_bytes_total" => t.map_or(0, |t| t.received),
                    _ => t.and_then(|t| t.last).unwrap_or(0),
                };
                let _ = writeln!(text, "alpha_client_{s}{{id=\"{}\"}} {value}", client.id);
            }
        }
        text
    }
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
    fn nft_traffic_is_additive_and_reassigning_a_slot_starts_at_zero() {
        let data=br#"{"nftables":[
            {"set":{"name":"tx4","elem":[{"elem":{"val":"10.84.0.2","counter":{"packets":5,"bytes":600}}}]}},
            {"set":{"name":"rx4","elem":[{"elem":{"val":"10.84.0.2","counter":{"packets":3,"bytes":60}}}]}},
            {"set":{"name":"tx6"}},{"set":{"name":"rx6"}}
        ]}"#;
        assert!(counters(b"{}").is_err());
        let mut reading = counters(data).unwrap();
        let t = Temp::new();
        node::create(&t.0, node::sample(Role::Server), &[][..]).unwrap();
        let node: Node = read_json(&t.0.join("node.json")).unwrap();
        reading.insert(
            node.ipv6(2).into(),
            Bytes {
                sent: 15,
                received: 30,
            },
        );
        let mut meter = Meter::new();
        let first = Instant::now();
        let mut client:Client=serde_json::from_str(r#"{"id":1,"slot":2,"name":"Private","enabled":true,"created":1,"issued":1,"keys":{"key":"test","pq":"test"}}"#).unwrap();
        meter.record(
            &node,
            std::slice::from_ref(&client),
            &BTreeMap::new(),
            first,
            1,
        );
        meter.record(
            &node,
            std::slice::from_ref(&client),
            &reading,
            first + Duration::from_secs(3),
            4,
        );
        let view = meter.snapshot(&node, std::slice::from_ref(&client), 1);
        let traffic = view.clients[0].traffic.unwrap();
        assert_eq!((traffic.tx, traffic.rx, traffic.last), (205, 30, Some(4)));
        let scrape = view.prometheus();
        assert!(scrape.contains("alpha_client_received_bytes_total{id=\"1\"} 90"));
        assert!(!scrape.contains("Private"));
        client.id = 3;
        meter.record(
            &node,
            std::slice::from_ref(&client),
            &reading,
            first + Duration::from_secs(6),
            7,
        );
        let new = &meter.slots[&2].totals;
        assert_eq!((new.sent, new.received, new.last), (0, 0, None));
        client.id = 5;
        meter.baseline(&node, &client, &reading);
        reading.get_mut(&node.ipv6(2).into()).unwrap().received += 2048;
        meter.record(
            &node,
            std::slice::from_ref(&client),
            &reading,
            first + Duration::from_secs(9),
            10,
        );
        let first_sample = &meter.slots[&2].totals;
        assert_eq!(
            (first_sample.sent, first_sample.received, first_sample.last),
            (0, 2048, Some(10))
        );
        assert_eq!(delta(55, 1000), 55);
    }
}
