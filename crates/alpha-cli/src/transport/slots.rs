//! Room for the connections of the HTTPS server. The port is public, so one
//! address may hold only a few connections that are not a tunnel yet.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// All connections of one server.
pub(super) struct Slots {
    room: Arc<Semaphore>,
    guests: Arc<Guests>,
}

/// A network by its first address and prefix length.
type Network = (IpAddr, u8);

/// Connections without a tunnel, counted per network.
struct Guests {
    limit: usize,
    count: Mutex<HashMap<Network, usize>>,
}

/// One place among the guests, given back when dropped.
struct Guest {
    guests: Arc<Guests>,
    from: Vec<Network>,
}

/// Room for one connection, given back when dropped.
pub(super) struct Slot {
    _permit: OwnedSemaphorePermit,
    guest: Mutex<Option<Guest>>,
}

impl Slots {
    /// Room for `total` connections, of which one address may hold
    /// `per_address` without a tunnel, and one /48 of IPv6 twice as many.
    pub(super) fn new(total: usize, per_address: usize) -> Self {
        Self {
            room: Arc::new(Semaphore::new(total)),
            guests: Arc::new(Guests {
                limit: per_address,
                count: Mutex::default(),
            }),
        }
    }

    /// `None` when there is no room for one more connection from `ip`.
    pub(super) fn enter(&self, ip: IpAddr) -> Option<Slot> {
        let permit = Arc::clone(&self.room).try_acquire_owned().ok()?;
        let from = networks(ip);
        let mut count = self
            .guests
            .count
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let full = from.iter().zip(1..).any(|(network, times)| {
            count.get(network).copied().unwrap_or(0) >= self.guests.limit * times
        });
        if full {
            return None;
        }
        for network in &from {
            *count.entry(*network).or_default() += 1;
        }
        Some(Slot {
            _permit: permit,
            guest: Mutex::new(Some(Guest {
                guests: Arc::clone(&self.guests),
                from,
            })),
        })
    }
}

impl Slot {
    #[cfg(target_os = "linux")]
    pub(super) fn admitted(&self) -> bool {
        self.guest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// The connection proved to be a tunnel and no longer counts against
    /// its address, which many clients may share (NAT).
    pub(super) fn admit(&self) {
        let guest = self
            .guest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(guest);
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let mut count = self
            .guests
            .count
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for network in &self.from {
            if let Some(held) = count.get_mut(network) {
                *held -= 1;
                if *held == 0 {
                    count.remove(network);
                }
            }
        }
    }
}

/// The networks to count by, the narrowest first. For IPv6 this is the /64,
/// as in the handshake limit, and the /48 with all the /64 that one customer
/// may get.
fn networks(ip: IpAddr) -> Vec<Network> {
    match ip {
        IpAddr::V6(ip) => [64, 48]
            .map(|length: u8| {
                let host = 128 - u32::from(length);
                let first = Ipv6Addr::from_bits(ip.to_bits() >> host << host);
                (first.into(), length)
            })
            .into(),
        IpAddr::V4(_) => vec![(ip, 32)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn guests_of_one_network_share_a_limit() {
        let slots = Slots::new(10, 2);
        let first = slots.enter(ip("2001:db8::1")).unwrap();
        let _second = slots.enter(ip("2001:db8::ffff:2")).unwrap();
        assert!(slots.enter(ip("2001:db8::3")).is_none());
        let _other = slots.enter(ip("2001:db8:0:1::1")).unwrap();
        let _v4 = slots.enter(ip("192.0.2.1")).unwrap();
        drop(first);
        assert!(slots.enter(ip("2001:db8::3")).is_some());
    }

    /// A provider often gives one customer 65536 networks of size /64.
    #[test]
    fn many_networks_of_one_customer_share_a_wider_limit() {
        let slots = Slots::new(100, 2);
        let mut held: Vec<_> = (0..4)
            .map(|n| slots.enter(ip(&format!("2001:db8:0:{n}::1"))).unwrap())
            .collect();
        assert!(slots.enter(ip("2001:db8:0:9::1")).is_none());
        let _other = slots.enter(ip("2001:db8:1::1")).unwrap();
        held.pop();
        assert!(slots.enter(ip("2001:db8:0:9::1")).is_some());
        drop(held);
        drop(_other);
        assert!(slots.guests.count.lock().unwrap().is_empty());
    }

    #[test]
    fn a_tunnel_leaves_the_guests_but_keeps_its_room() {
        let slots = Slots::new(3, 1);
        let tunnel = slots.enter(ip("192.0.2.1")).unwrap();
        tunnel.admit();
        tunnel.admit();
        let _guest = slots.enter(ip("192.0.2.1")).unwrap();
        assert!(slots.enter(ip("192.0.2.1")).is_none());
        let _last = slots.enter(ip("192.0.2.2")).unwrap();
        assert!(slots.enter(ip("192.0.2.3")).is_none());
        drop(tunnel);
        assert!(slots.enter(ip("192.0.2.3")).is_some());
    }

    #[test]
    fn addresses_without_connections_are_forgotten() {
        let slots = Slots::new(10, 1);
        for n in 0..5u8 {
            drop(slots.enter(IpAddr::from([192, 0, 2, n])));
        }
        assert!(slots.guests.count.lock().unwrap().is_empty());
        let _held = slots.enter(ip("192.0.2.1"));
        assert!(slots.enter(ip("192.0.2.1")).is_none());
        assert_eq!(slots.guests.count.lock().unwrap().len(), 1);
    }
}
