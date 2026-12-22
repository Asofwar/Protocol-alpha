//! Requests without a session. The panel's domain is public, so a visitor
//! may hold only a few of the connections that the operator needs too.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, PoisonError},
};

use hyper::HeaderMap;

/// Unfinished request bodies of one visitor.
const PER_VISITOR: usize = 4;
/// Unfinished request bodies of all visitors together.
const TOTAL: usize = 128;

/// The visitor's address as Caddy saw it, `None` over SSH. Caddy does not
/// pass on a value that the visitor sent. IPv6 counts by /64, the network
/// that one customer usually gets.
pub(super) fn visitor(headers: &HeaderMap) -> Option<IpAddr> {
    let list = super::value(headers, "x-forwarded-for");
    let ip: IpAddr = list.rsplit(',').next()?.trim().parse().ok()?;
    Some(match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
        v4 => v4,
    })
}

/// The visitors whose request bodies are being read.
#[derive(Default)]
pub(super) struct Visitors(Mutex<HashMap<Option<IpAddr>, usize>>);

/// Room for one request body, given back when dropped.
pub(super) struct Slot<'a> {
    visitors: &'a Visitors,
    from: Option<IpAddr>,
}

impl Visitors {
    /// `None` once this visitor, or all of them, have too many unfinished.
    pub(super) fn enter(&self, from: Option<IpAddr>) -> Option<Slot<'_>> {
        let mut active = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if active.values().sum::<usize>() >= TOTAL {
            return None;
        }
        let count = active.entry(from).or_default();
        if *count >= PER_VISITOR {
            return None;
        }
        *count += 1;
        Some(Slot {
            visitors: self,
            from,
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut active = self
            .visitors
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.from) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.from);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_count_by_customer_network() {
        let from = |text: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", text.parse().unwrap());
            visitor(&headers).map(|ip| ip.to_string())
        };
        assert_eq!(from("192.0.2.1").as_deref(), Some("192.0.2.1"));
        assert_eq!(from("::ffff:192.0.2.1").as_deref(), Some("192.0.2.1"));
        assert_eq!(from("2001:db8:1:2:3::4").as_deref(), Some("2001:db8:1:2::"));
        assert_eq!(from("10.0.0.1, 192.0.2.8").as_deref(), Some("192.0.2.8"));
        assert_eq!(from("unknown"), None);
        assert_eq!(visitor(&HeaderMap::new()), None);
    }

    #[test]
    fn the_total_is_bounded_and_finished_requests_leave_nothing_behind() {
        let visitors = Visitors::default();
        let ip = |n: usize| Some(IpAddr::from([10, 0, 0, u8::try_from(n).unwrap()]));
        let mut slots: Vec<_> = (0..TOTAL).map(|n| visitors.enter(ip(n)).unwrap()).collect();
        assert!(visitors.enter(ip(200)).is_none());
        slots.pop();
        assert!(visitors.enter(ip(200)).is_some());
        slots.clear();
        assert!(visitors.0.lock().unwrap().is_empty());
    }
}
