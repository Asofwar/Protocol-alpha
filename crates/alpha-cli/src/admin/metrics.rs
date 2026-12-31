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

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
struct Bytes {
    sent: u64,
    received: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Traffic {
    sent: u64,
    received: u64,
    last: Option<u64>,
    #[serde(skip_deserializing)]
    tx: u64,
    #[serde(skip_deserializing)]
    rx: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Slot {
    id: u64,
    before: Bytes,
    days: BTreeMap<u64, Bytes>,
    totals: Traffic,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Point {
    at: u64,
    tx: u64,
    rx: u64,
}

const DAY: u64 = 86_400;
const JOURNAL: &str = "usage.json";

#[derive(Serialize, Deserialize)]
struct Accounts {
    epoch: u64,
    start: u64,
    #[serde(default)]
    grants: super::budget::Usage,
    slots: BTreeMap<u8, Slot>,
}
impl Accounts {
    fn load(dir: &std::path::Path) -> Result<Option<Self>> {
        let file = dir.join(JOURNAL);
        if !file.try_exists()? {
            return Ok(None);
        }
        let data: Self = super::read_json(&file)?;
        if data.grants.len() > 512
            || data.grants.contains_key(&0)
            || data.slots.iter().any(|(addr, slot)| {
                !(2..=254).contains(addr)
                    || slot.id == 0
                    || slot.days.len() > 30
                    || slot.days.keys().any(|day| *day > 253_402_300_799 / DAY)
            })
        {
            return Err("invalid usage history".into());
        }
        Ok(Some(data))
    }
}

pub(super) fn check(dir: &std::path::Path) -> Result<()> {
    Accounts::load(dir).map(|_| ())
}

pub(super) fn grants(dir: &std::path::Path) -> Result<super::budget::Usage> {
    Ok(Accounts::load(dir)?
        .map(|data| data.grants)
        .unwrap_or_default())
}

pub(super) struct Reading {
    traffic: BTreeMap<IpAddr, Bytes>,
    pub(super) rates: super::budget::Rates,
    pub(super) grants: super::budget::Usage,
}

pub(super) struct Meter {
    accounts: Accounts,
    dirty: bool,
    flushed: Option<Instant>,
    storage_ok: bool,
    attempted: Option<Instant>,
    sampled: Option<Instant>,
    history: VecDeque<Point>,
    ok: bool,
    direct: Arc<AtomicUsize>,
}

fn counters(bytes: &[u8]) -> Result<Reading> {
    let doc: Value = serde_json::from_slice(bytes)?;
    let mut rates = super::budget::Rates::new();
    let mut grants = BTreeMap::new();
    let mut result = BTreeMap::<IpAddr, Bytes>::new();
    let mut found = 0;
    for item in doc["nftables"].as_array().ok_or("missing table")? {
        if let Some(rate) = item.get("limit") {
            let name = rate["name"].as_str().ok_or("unexpected limit")?;
            if !super::budget::valid_rate(name) || rate["inv"] != true {
                return Err("invalid client rate".into());
            }
            rates.insert(name.to_owned());
        }
        if let Some(q) = item.get("quota") {
            let serial: u64 = q["name"]
                .as_str()
                .and_then(|n| n.strip_prefix('q'))
                .ok_or("unexpected quota")?
                .parse()?;
            if serial == 0
                || q["inv"] != true
                || grants
                    .insert(
                        serial,
                        q["used"]
                            .as_u64()
                            .ok_or("missing usage")?
                            .min(q["bytes"].as_u64().ok_or("missing limit")?),
                    )
                    .is_some()
            {
                return Err("invalid quota".into());
            }
        }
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
    Ok(Reading {
        rates,
        traffic: result,
        grants,
    })
}

pub(super) fn read() -> Result<Reading> {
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
            accounts: Accounts {
                epoch: 0,
                grants: BTreeMap::new(),
                slots: BTreeMap::new(),
                start: now(),
            },
            dirty: false,
            flushed: None,
            storage_ok: true,
            attempted: None,
            sampled: None,
            history: VecDeque::new(),
            ok: false,
            direct: Arc::default(),
        }
    }

    pub(super) fn resume(dir: &std::path::Path, runtime: &std::path::Path) -> Result<Self> {
        use rand_core::{OsRng, RngCore};
        // The runtime directory belongs to alpha-network, not alpha-agent.
        // Its lifetime matches the nft counter sets, including after reboot.
        let generation = runtime.join("usage-epoch");
        let epoch = if generation.try_exists()? {
            super::read_json(&generation)?
        } else {
            let id = OsRng.next_u64();
            super::save_json(&generation, &id)?;
            id
        };
        let mut meter = Self::new();
        if let Some(mut data) = Accounts::load(dir)? {
            if data.epoch != epoch {
                for slot in data.slots.values_mut() {
                    slot.before = Bytes::default();
                }
                meter.dirty = true;
            }
            meter.accounts = data;
        }
        meter.accounts.epoch = epoch;
        Ok(meter)
    }

    pub(super) fn flush(&mut self, dir: &std::path::Path, force: bool) -> Result<()> {
        if !self.dirty
            || (!force
                && self
                    .flushed
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(30)))
        {
            return Ok(());
        }
        self.flushed = Some(Instant::now());
        self.storage_ok = false;
        super::save_json(&dir.join(JOURNAL), &self.accounts)?;
        self.storage_ok = true;
        self.dirty = false;
        Ok(())
    }

    pub(super) fn days(&self, client: &Client) -> Result<Vec<u8>> {
        let days = self
            .accounts
            .slots
            .get(&client.slot)
            .filter(|s| s.id == client.id)
            .map(|s| &s.days);
        Ok(serde_json::to_vec(
            &serde_json::json!({"at":now(),"since":self.accounts.start,"days":days}),
        )?)
    }

    pub(super) fn finish(
        &mut self,
        dir: &std::path::Path,
        node: &Node,
        clients: &[Client],
    ) -> Result<()> {
        self.attempted = None;
        self.sample(node, clients);
        self.flush(dir, true)
    }

    pub(super) fn forget(&mut self, id: u64) {
        self.accounts.slots.retain(|_, slot| slot.id != id);
        self.dirty = true;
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
            self.baseline(node, client, &reading.traffic);
        } else {
            self.ok = false;
        }
    }

    fn baseline(&mut self, node: &Node, client: &Client, reading: &BTreeMap<IpAddr, Bytes>) {
        self.dirty = true;
        self.accounts.slots.insert(
            client.slot,
            Slot {
                id: client.id,
                before: usage(node, client.slot, reading),
                ..Default::default()
            },
        );
    }

    // Persist the initial allowance before committing the new registry.
    // A crash before commit only leaves an unreferenced reservation.
    pub(super) fn prepare(&mut self, dir: &std::path::Path, serial: u64) -> Result<()> {
        let reading = read()?;
        self.accounts.grants = reading.grants;
        self.accounts.grants.insert(serial, 0);
        self.dirty = true;
        self.flush(dir, true)?;
        self.attempted = None;
        Ok(())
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
            Ok(reading) => {
                if self.accounts.grants != reading.grants {
                    self.accounts.grants = reading.grants;
                    self.dirty = true;
                }
                self.record(node, clients, &reading.traffic, Instant::now(), now());
            }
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
        let count = self.accounts.slots.len();
        self.accounts
            .slots
            .retain(|slot, v| clients.iter().any(|c| c.slot == *slot && c.id == v.id));
        self.dirty |= self.accounts.slots.len() != count;
        let day = at / DAY;
        for client in clients {
            let Some(state) = self
                .accounts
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
            let days = state.days.len();
            state.days.retain(|&key, _| key <= day && day - key < 30);
            self.dirty |= state.days.len() != days;
            if tx > 0 || rx > 0 {
                self.dirty = true;
                let d = state.days.entry(day).or_default();
                d.sent = d.sent.saturating_add(tx);
                d.received = d.received.saturating_add(rx);
            }
            let stats = &mut state.totals;
            stats.sent = stats.sent.saturating_add(tx);
            stats.received = stats.received.saturating_add(rx);
            if tx > 0 || rx > 0 {
                stats.last = Some(at);
            }
            stats.tx = tx.saturating_mul(1000).checked_div(ms).unwrap_or(0);
            stats.rx = rx.saturating_mul(1000).checked_div(ms).unwrap_or(0);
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
                    .accounts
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
                    platform: c.platform,
                    expired: c.expired,
                    offered_until: c.offered_until(now()),
                    up_mbps: c.up_mbps,
                    down_mbps: c.down_mbps,
                    quota_mib: c.quota.map_or(0, |q| q.mib),
                    used_bytes: c.quota.map_or(0, |q| {
                        self.accounts
                            .grants
                            .get(&q.serial)
                            .copied()
                            .unwrap_or_else(|| q.bytes())
                    }),
                    route: c.route,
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
            since: self.accounts.start,
            storage_ok: self.storage_ok,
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
    storage_ok: bool,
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
    platform: super::request::Platform,
    expired: bool,
    offered_until: Option<u64>,
    up_mbps: u16,
    down_mbps: u16,
    quota_mib: u32,
    used_bytes: u64,
    route: super::request::Route,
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
        process_metrics(&mut text, &self.network);
        for (s, kind) in [
            ("upload_limit_bps", "gauge"),
            ("download_limit_bps", "gauge"),
            ("quota_bytes", "gauge"),
            ("quota_used_bytes", "gauge"),
            ("enabled", "gauge"),
            ("sent_bytes_total", "counter"),
            ("received_bytes_total", "counter"),
            ("last_activity_seconds", "gauge"),
        ] {
            let _ = writeln!(text, "# TYPE alpha_client_{s} {kind}");
            for client in &self.clients {
                let t = client.traffic;
                let value = match s {
                    "upload_limit_bps" => u64::from(client.up_mbps) * 1_000_000,
                    "download_limit_bps" => u64::from(client.down_mbps) * 1_000_000,
                    "quota_bytes" => u64::from(client.quota_mib) * 1_048_576,
                    "quota_used_bytes" => client.used_bytes,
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

fn process_metrics(text: &mut String, network: &[super::observation::Hop]) {
    for (name, kind) in [
        ("sample_seconds", "gauge"),
        ("cpu_percent", "gauge"),
        ("rss_bytes", "gauge"),
        ("queue_drops_total", "counter"),
        ("tcp_retrans_total", "counter"),
    ] {
        let _ = writeln!(text, "# TYPE alpha_process_{name} {kind}");
        for hop in network {
            for process in &hop.alpha {
                let value = match name {
                    "cpu_percent" => process.cpu.map(u64::from),
                    "rss_bytes" => process.rss_bytes,
                    "queue_drops_total" => process.queue_drops,
                    "tcp_retrans_total" => process.tcp_retrans,
                    _ => Some(process.at),
                };
                if let Some(value) = value {
                    let _ = writeln!(
                        text,
                        r#"alpha_process_{name}{{hop="{}",interface="{}"}} {value}"#,
                        hop.index, process.name
                    );
                }
            }
        }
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
    fn process_samples_distinguish_missing_metrics_from_zero_counters() {
        let hops = super::super::observation::parse(
            br#"[{"index":0,"at":100,"next":null,"internet":null,
                "alpha":[{"name":"pa-users","at":98,"cpu":133,"rss_bytes":8192,"queue_drops":0}]}]"#,
            0,
            100,
        )
        .unwrap();
        let mut scrape = String::new();
        process_metrics(&mut scrape, &hops);
        for (name, n) in [
            ("cpu_percent", 133),
            ("rss_bytes", 8192),
            ("queue_drops_total", 0),
            ("sample_seconds", 98),
        ] {
            assert!(scrape.contains(&format!(
                r#"alpha_process_{name}{{hop="0",interface="pa-users"}} {n}"#
            )));
        }
        assert!(!scrape.contains("alpha_process_tcp_retrans_total{"));
    }

    #[test]
    fn restored_meter_distinguishes_a_service_restart_from_new_counters() {
        let t = Temp::new();
        node::create(&t.0, node::sample(Role::Server), &[][..]).unwrap();
        let node: Node = read_json(&t.0.join("node.json")).unwrap();
        let run = Temp::new();
        let client:Client=serde_json::from_str(r#"{"id":1,"slot":2,"name":"Private","enabled":true,"created":1,"issued":1,"keys":{"key":"test","pq":"test"}}"#).unwrap();
        let record = |meter: &mut Meter, bytes, day| {
            let sample = BTreeMap::from([(
                node.ipv4(2).into(),
                Bytes {
                    sent: bytes,
                    received: 0,
                },
            )]);
            meter.record(
                &node,
                std::slice::from_ref(&client),
                &sample,
                Instant::now(),
                day * DAY,
            );
        };
        let mut meter = Meter::resume(&t.0, &run.0).unwrap();
        for day in 1..=32u64 {
            record(&mut meter, day * 10, day);
        }
        meter.flush(&t.0, true).unwrap();
        let mut same = Meter::resume(&t.0, &run.0).unwrap();
        record(&mut same, 340, 32);
        let traffic = &same.accounts.slots[&2];
        assert_eq!(traffic.totals.sent, 330);
        assert_eq!(traffic.totals.tx, 0);
        assert_eq!(traffic.days.len(), 30);
        assert_eq!(traffic.days[&32].sent, 30);
        assert!(!traffic.days.contains_key(&2));
        let text = String::from_utf8(same.days(&client).unwrap()).unwrap();
        assert!(!text.contains("Private"));
        same.flush(&t.0, true).unwrap();
        let run = Temp::new();
        let mut fresh = Meter::resume(&t.0, &run.0).unwrap();
        // The new counter can already exceed the previous value.
        record(&mut fresh, 800, 33);
        assert_eq!(fresh.accounts.slots[&2].totals.sent, 1130);
        fresh.forget(1);
        fresh.flush(&t.0, true).unwrap();
        assert!(Meter::resume(&t.0, &run.0)
            .unwrap()
            .accounts
            .slots
            .is_empty());
        std::fs::write(t.0.join(JOURNAL), b"{}").unwrap();
        assert!(check(&t.0).is_err());
    }

    #[test]
    fn over_quota_attempts_are_capped_and_malformed_counters_rejected() {
        let data=br#"{"nftables":[{"quota":{"name":"q3","inv":true,"used":4000,"bytes":3000}},{"set":{"name":"tx4"}},{"set":{"name":"tx6"}},{"set":{"name":"rx4"}},{"set":{"name":"rx6"}}]}"#;
        assert_eq!(counters(data).unwrap().grants[&3], 3000);
        let corrupted = String::from_utf8(data.to_vec())
            .unwrap()
            .replace("q3", "unexpected");
        assert!(counters(corrupted.as_bytes()).is_err());
    }

    #[test]
    fn nft_traffic_is_additive_and_reassigning_a_slot_starts_at_zero() {
        let data=br#"{"nftables":[
            {"set":{"name":"tx4","elem":[{"elem":{"val":"10.84.0.2","counter":{"packets":5,"bytes":600}}}]}},
            {"set":{"name":"rx4","elem":[{"elem":{"val":"10.84.0.2","counter":{"packets":3,"bytes":60}}}]}},
            {"set":{"name":"tx6"}},{"set":{"name":"rx6"}}
        ]}"#;
        assert!(counters(b"{}").is_err());
        let mut reading = counters(data).unwrap().traffic;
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
        assert!(scrape.contains("alpha_client_quota_bytes{id=\"1\"} 0"));
        assert!(!scrape.contains("Private"));
        client.id = 3;
        meter.record(
            &node,
            std::slice::from_ref(&client),
            &reading,
            first + Duration::from_secs(6),
            7,
        );
        let new = &meter.accounts.slots[&2].totals;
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
        let first_sample = &meter.accounts.slots[&2].totals;
        assert_eq!(
            (first_sample.sent, first_sample.received, first_sample.last),
            (0, 2048, Some(10))
        );
        assert_eq!(delta(55, 1000), 55);
    }
}
