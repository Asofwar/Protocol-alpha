//! Learn a faster return path only from an authenticated response to a local
//! request. The exit independently enforces its established-flow policy.

use std::{
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
    time::Duration,
};

use alpha_core::{constants::DEAD_PEER_SECS, PeerId};

use super::parse_ip_packet_addrs;
use crate::clock::TunnelClock;

mod packet;
use packet::{Flow, Sample};

const PRIMARY: PeerId = PeerId(0);
const SECONDARY: PeerId = PeerId(1);
// The primary may have stale TCP sequence state once the stream switches.
// Keep it on the same path across short gaps in either direction.
const TCP_IDLE: Duration = Duration::from_secs(120);
const BUCKETS: usize = 4096;
type Bucket = [Option<Entry>; 4];

pub(super) struct ReturnPath {
    router: Ipv4Addr,
    clock: TunnelClock,
    hash: RandomState,
    buckets: Box<[Mutex<Bucket>]>,
}

#[derive(Clone, Copy)]
struct Entry {
    flow: Flow,
    sent: Duration,
    route: Route,
}

#[derive(Clone, Copy)]
enum Route {
    Datagram,
    Syn { bare: u32, full: u32 },
    // A live TCP stream can outlast a cache entry. Its first outgoing
    // ACK supplies the expected remote sequence and acknowledgment.
    Resume { seq: u32, ack: u32 },
    Approved(Duration),
}

impl ReturnPath {
    pub(super) fn new(router: Ipv4Addr) -> Self {
        Self {
            router,
            clock: TunnelClock::new(),
            hash: RandomState::new(),
            buckets: (0..BUCKETS).map(|_| Mutex::default()).collect(),
        }
    }

    fn remote(&self, packet: &[u8], reply: bool) -> Option<Ipv4Addr> {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = parse_ip_packet_addrs(packet)? else {
            return None;
        };
        let (local, remote) = if reply { (dst, src) } else { (src, dst) };
        (self.router == local && remote != local).then_some(remote)
    }

    fn bucket(&self, flow: Flow) -> Option<std::sync::MutexGuard<'_, Bucket>> {
        let index = self.hash.hash_one(flow) as usize % self.buckets.len();
        self.buckets.get(index)?.lock().ok()
    }

    pub(super) fn outbound(&self, packet: &[u8]) -> Option<PeerId> {
        let remote = self.remote(packet, false)?;
        let Some(sample) = Sample::parse(packet, remote, false) else {
            return Some(PRIMARY);
        };
        let flow = sample.flow;
        let Some(mut bucket) = self.bucket(flow) else {
            return Some(PRIMARY);
        };
        let now = self.clock.now();
        // Exact match first, then an empty slot, finally the least recently
        // sent request. A colliding tuple never inherits another approval.
        let slot = bucket.iter_mut().min_by_key(|slot| match slot {
            Some(e) if e.flow == flow => (0, Duration::ZERO),
            None => (1, Duration::ZERO),
            Some(e) => (2, e.sent),
        })?;
        if let Some(entry) = slot {
            if entry.flow == flow && !sample.syn && !entry.expired(now) {
                if let Route::Approved(reply) = entry.route {
                    // Outgoing traffic alone cannot keep a dead path selected.
                    let limit = if flow.tcp {
                        TCP_IDLE
                    } else {
                        Duration::from_secs(DEAD_PEER_SECS)
                    };
                    if now.saturating_sub(reply) < limit {
                        entry.sent = now;
                        if sample.reset {
                            *slot = None;
                        }
                        return Some(SECONDARY);
                    }
                } else if matches!(entry.route, Route::Syn { .. }) && !sample.reset {
                    return Some(PRIMARY);
                }
            }
        }
        if sample.reset {
            if slot.is_some_and(|e| e.flow == flow) {
                *slot = None;
            }
        } else {
            *slot = Some(Entry {
                flow,
                sent: now,
                route: sample.pending(),
            });
        }
        Some(PRIMARY)
    }

    pub(super) fn inbound(&self, peer: PeerId, packet: &[u8]) -> bool {
        if peer != PRIMARY && peer != SECONDARY {
            return false;
        }
        let Some(remote) = self.remote(packet, true) else {
            return false;
        };
        let Some(reply) = Sample::parse(packet, remote, true) else {
            return peer == PRIMARY;
        };
        let Some(mut bucket) = self.bucket(reply.flow) else {
            return peer == PRIMARY;
        };
        let Some(slot) = bucket
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.flow == reply.flow))
        else {
            return peer == PRIMARY;
        };
        let now = self.clock.now();
        let Some(entry) = slot else { return false };
        if peer == PRIMARY || entry.expired(now) {
            // An earlier secondary response arriving after a primary reply
            // cannot redirect the stream without a fresh outbound packet.
            *slot = None;
            return peer == PRIMARY;
        }
        if !reply.matches(entry.route) {
            return false;
        }
        if reply.reset {
            *slot = None;
        } else {
            entry.route = Route::Approved(now);
        }
        true
    }
}

impl Entry {
    fn expired(&self, now: Duration) -> bool {
        let idle = if self.flow.tcp {
            TCP_IDLE
        } else {
            Duration::from_secs(30)
        };
        now.saturating_sub(self.sent) >= idle
    }
}

#[cfg(test)]
mod tests;
