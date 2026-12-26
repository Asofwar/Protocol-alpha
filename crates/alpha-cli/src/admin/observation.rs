//! The report is a diagnostic hint from a configured neighbour inside the
//! tunnel. Never interpret it as a route, an address to dial or a command.
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Whole payload blocks used by a bounded diagnostic transfer.
pub const BLOCK: usize = 32 * 1024;
/// Maximum payload in one direction, excluding the final marker.
pub const LIMIT: usize = 64 * 1024 * 1024;

/// A delegated relay may continue only to its configured neighbour. An exit
/// (including one temporarily accepting tests) must match the requested length.
pub fn chain_request(frame: &[u8], here: u8, relay: bool, managed: bool) -> Option<u8> {
    let [b'C', hops @ 1..=MAX_HOP] = *frame else {
        return None;
    };
    if here == 0 || (relay && (!managed || here >= hops)) || (!relay && here != hops) {
        return None;
    }
    Some(hops)
}

/// A measurement may carry only zeros and a single final marker.
pub fn sample_chunk(data: &[u8]) -> Option<&[u8]> {
    let payload = data.strip_suffix(&[0xff]).unwrap_or(data);
    (data.len() <= BLOCK && payload == &[0; BLOCK][..payload.len()]).then_some(payload)
}

/// Accept an EOF only after at least one complete block and its marker.
pub fn complete(total: usize, last: u8) -> Option<usize> {
    let bytes = total.checked_sub(1)?;
    (last == 0xff && bytes > 0 && bytes <= LIMIT && bytes.is_multiple_of(BLOCK)).then_some(bytes)
}

/// Confirmed application bytes and elapsed microseconds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Throughput {
    pub bytes: usize,
    pub us: u64,
}

/// A report is always associated with the requested segment.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measurement {
    pub hop: u8,
    pub up: Throughput,
    pub down: Throughput,
}

/// Relays can send measurements, never arbitrary JSON to the browser.
pub fn measurement(bytes: &[u8], target: u8) -> Option<Measurement> {
    if bytes.len() > 256 || (target >= 8 && target != RESERVE) {
        return None;
    }
    let v: Measurement = serde_json::from_slice(bytes).ok()?;
    if v.hop != target
        || [&v.up, &v.down].iter().any(|s| {
            s.bytes == 0
                || s.bytes > LIMIT
                || !s.bytes.is_multiple_of(BLOCK)
                || !(1..=15_000_000).contains(&s.us)
        })
    {
        return None;
    }
    Some(v)
}

pub const MAX: usize = 8192;
/// Reserved transit subnet for a separate, single-hop exit.
pub const RESERVE: u8 = 9;
const MAX_HOP: u8 = 8;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hop {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    /// Fresh tunnel process samples, if supported and delegated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpha: Vec<Process>,
    pub index: u8,
    pub at: u64,
    pub next: Option<Link>,
    pub internet: Option<Internet>,
}

/// Coarse server-wide utilization. Never transmitted for unmanaged peers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub uptime: u64,
    pub cpu: Option<u8>,
    pub memory: u8,
}

/// One managed Alpha process. CPU is expressed in percent of one core.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub name: String,
    pub at: u64,
    /// Opaque continuity marker, never a PID or kernel interface number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub cpu: Option<u16>,
    pub rss_bytes: Option<u64>,
    pub queue_drops: Option<u64>,
    pub tcp_retrans: Option<u64>,
}

impl Process {
    pub(super) fn fresh(&self, at: u64) -> bool {
        at.checked_sub(self.at).is_some_and(|age| age <= 12)
    }

    // Bound labels and numbers before they reach the UI or metrics exporter.
    pub(super) fn valid(&self, index: u8, next: bool, at: u64) -> bool {
        let role = match self.name.as_str() {
            "pa-users" | "pa-spare" => index == 0,
            "pa-up" => index > 0,
            "pa-down" => next,
            _ => false,
        };
        role && self.fresh(at)
            && [
                self.generation,
                self.rss_bytes,
                self.queue_drops,
                self.tcp_retrans,
            ]
            .into_iter()
            .flatten()
            .all(|n| n < 1 << 53)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub tcp: bool,
    pub rtt_us: Option<u32>,
    pub reached: bool,
    pub attempts: u8,
    pub missed: u8,
    pub tx_bps: Option<u64>,
    pub rx_bps: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Internet {
    pub at: u64,
    pub check4: bool,
    pub check6: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl Internet {
    pub fn valid(&self, at: u64) -> bool {
        (self.check4 || self.check6)
            && (self.check4 || self.ipv4.is_none())
            && (self.check6 || self.ipv6.is_none())
            && self.at.abs_diff(at) <= 90
    }
}

// A report can end at a live neighbour with an old observer or a broken
// connection. It cannot skip a hop or continue past a terminal server.
pub fn parse(bytes: &[u8], first: u8, now: u64) -> Option<Vec<Hop>> {
    let last = if first == RESERVE { RESERVE } else { MAX_HOP };
    if bytes.len() > MAX || first > last {
        return None;
    }
    let route: Vec<Hop> = serde_json::from_slice(bytes).ok()?;
    if route.is_empty() || route.len() > usize::from(last - first + 1) {
        return None;
    }
    for (i, hop) in route.iter().enumerate() {
        if hop.index != first + i as u8
            || (!hop.alpha.is_empty() && hop.index != 0 && !hop.managed)
            || hop.alpha.len() > 3
            || hop.alpha.iter().enumerate().any(|(n, p)| {
                !p.valid(hop.index, hop.next.is_some(), hop.at)
                    || hop.alpha.iter().take(n).any(|other| other.name == p.name)
            })
            || hop.resources.as_ref().is_some_and(|r| {
                (hop.index != 0 && !hop.managed)
                    || r.memory > 100
                    || r.cpu.is_some_and(|p| p > 100)
                    || r.uptime > 3_155_760_000
            })
            || hop.at > now.saturating_add(5)
            || now.saturating_sub(hop.at) > 45
            || hop.internet.as_ref().is_some_and(|v| !v.valid(now))
        {
            return None;
        }
        if let Some(link) = &hop.next {
            if hop.index >= MAX_HOP
                || link.attempts > 10
                || link.missed > link.attempts
                || (!link.reached && link.rtt_us.is_some())
                || (link.rtt_us.is_some() && link.attempts == 0)
            {
                return None;
            }
        }
        if i + 1 < route.len() && !hop.next.as_ref().is_some_and(|v| v.reached) {
            return None;
        }
    }
    Some(route)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report() -> Vec<Hop> {
        vec![
            Hop {
                resources: None,
                alpha: Vec::new(),
                managed: false,
                available: false,
                index: 1,
                at: 100,
                next: Some(Link {
                    tcp: true,
                    rtt_us: Some(1200),
                    reached: true,
                    attempts: 8,
                    missed: 1,
                    tx_bps: None,
                    rx_bps: Some(0),
                }),
                internet: None,
            },
            Hop {
                resources: None,
                alpha: Vec::new(),
                managed: false,
                available: false,
                index: 2,
                at: 98,
                next: None,
                internet: Some(Internet {
                    at: 74,
                    check4: false,
                    check6: true,
                    ipv4: None,
                    ipv6: None,
                }),
            },
        ]
    }
    #[test]
    fn distinguish_a_failed_check_from_a_failed_link() {
        let bytes = serde_json::to_vec(&report()).unwrap();
        let route = parse(&bytes, 1, 120).unwrap();
        assert!(route[0].next.as_ref().unwrap().reached);
        assert!(route[0].internet.is_none());
        assert!(route[1].internet.as_ref().unwrap().ipv6.is_none());
        for (index, at) in [(2, 120), (1, 145), (1, 92), (255, 120)] {
            assert!(parse(&bytes, index, at).is_none());
        }
        assert!(parse(&bytes[..bytes.len() - 1], 1, 110).is_none());
        assert!(parse(&[b' '; MAX + 1], 1, 99).is_none());
        assert!(parse(b"[]", 1, 99).is_none());
    }
    #[test]
    fn reserve_is_only_valid_as_its_own_terminal_route() {
        let mut exit = report().pop().unwrap();
        exit.index = RESERVE;
        let bytes = serde_json::to_vec(&[&exit]).unwrap();
        assert!(parse(&bytes, RESERVE, 120).is_some());
        assert!(parse(&bytes, 8, 120).is_none());
        let multiple = serde_json::to_vec(&[&exit, &exit]).unwrap();
        assert!(parse(&multiple, RESERVE, 120).is_none());
        exit.next = report().remove(0).next;
        assert!(parse(&serde_json::to_vec(&[exit]).unwrap(), RESERVE, 120).is_none());
    }
    #[test]
    fn reports_require_fresh_unique_transport_samples_and_delegation() {
        let mut route = serde_json::to_value(report()).unwrap();
        let valid =
            |r: &serde_json::Value| parse(&serde_json::to_vec(r).unwrap(), 1, 110).is_some();
        assert!(valid(&route));
        let sample = serde_json::json!({
            "name":"pa-down", "at":99, "cpu":135, "rss_bytes":10_485_760,
            "queue_drops":3, "tcp_retrans":null, "generation":(1u64 << 53) - 1
        });
        route[0]["alpha"] = serde_json::json!([sample]);
        assert!(!valid(&route));
        route[0]["managed"] = true.into();
        assert!(valid(&route));
        for (key, invalid) in [
            ("name", "pa-users".into()),
            ("name", "../pa-down".into()),
            ("at", 87.into()),
            ("at", 101.into()),
            ("rss_bytes", u64::MAX.into()),
            ("generation", (1u64 << 53).into()),
            ("ifindex", 1.into()),
        ] {
            let mut invalid_route = route.clone();
            invalid_route[0]["alpha"][0][key] = invalid;
            assert!(!valid(&invalid_route));
        }
        route[0]["alpha"] = serde_json::json!([sample, sample]);
        assert!(!valid(&route));
        route[0]["alpha"][1]["name"] = "pa-up".into();
        assert!(valid(&route));
        route[1]["managed"] = true.into();
        route[1]["alpha"] = serde_json::json!([sample]);
        route[1]["alpha"][0]["at"] = 98.into();
        assert!(!valid(&route));
    }

    #[test]
    fn machine_samples_require_delegation_and_bounded_percentages() {
        let mut route = report();
        let valid = |r: &[Hop]| parse(&serde_json::to_vec(r).unwrap(), 1, 110).is_some();
        route[0].resources = Some(Resources {
            memory: 17,
            cpu: None,
            uptime: 92,
        });
        assert!(!valid(&route));
        route[0].managed = true;
        assert!(valid(&route));
        route[0].resources.as_mut().unwrap().cpu = Some(101);
        assert!(!valid(&route));
    }
    #[test]
    fn reject_inconsistent_or_stale_hops() {
        let invalid = |r: &[Hop]| assert!(parse(&serde_json::to_vec(r).unwrap(), 1, 105).is_none());
        let mut r = report();
        r[1].index = 3;
        invalid(&r);
        let mut r = report();
        r[0].next = None;
        invalid(&r);
        let mut r = report();
        r[0].next.as_mut().unwrap().missed = 9;
        invalid(&r);
        let mut r = report();
        r[1].internet.as_mut().unwrap().at = 0;
        invalid(&r);
    }
}
