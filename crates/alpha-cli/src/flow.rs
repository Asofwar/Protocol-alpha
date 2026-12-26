//! Pin locally routed IP traffic to independent HTTP/2 tunnels (SPEC.md §12.4.2).
//! Selection never authorizes an address or changes a tunnel's session.

use std::{
    hash::{BuildHasher, RandomState},
    time::Duration,
};

const LANES: usize = 4;
const BUCKETS: usize = 16_384;
const IDLE: Duration = Duration::from_secs(120);

/// Outbound affinity for one group of interchangeable, already authorized peers.
/// Hash collisions share a lane so even a full table cannot evict an active flow.
pub struct FlowMap {
    hash: RandomState,
    slots: Box<[Option<(usize, Duration)>]>,
    adaptive: bool,
    last: [Option<Duration>; LANES],
    next: usize,
}

impl FlowMap {
    /// Distribute new flows round-robin, or prefer the first idle lane when adaptive.
    #[must_use]
    pub fn new(adaptive: bool) -> Self {
        Self {
            hash: RandomState::new(),
            slots: vec![None; BUCKETS].into_boxed_slice(),
            adaptive,
            last: [None; LANES],
            next: 0,
        }
    }

    /// Select a zero-based lane from the low four bits of the ready mask.
    /// Pins persist until 120 seconds of inactivity or loss of the chosen lane.
    /// Returns None on malformed headers or no ready lanes. Use a monotonic clock.
    #[must_use]
    pub fn select(&mut self, packet: &[u8], ready: u8, now: Duration) -> Option<usize> {
        let bucket = self.hash.hash_one(key(packet)?) as usize % BUCKETS;
        self.pin(bucket, ready, now)
    }

    fn pin(&mut self, bucket: usize, ready: u8, now: Duration) -> Option<usize> {
        let slot = self.slots.get_mut(bucket)?;
        let online = |i: &usize| ready & (1 << i) != 0;
        let lane = match *slot {
            Some((i, at)) if online(&i) && now.saturating_sub(at) < IDLE => i,
            _ => {
                let mut rotation = (0..LANES).map(|i| (self.next + i) % LANES).filter(online);
                let i = if self.adaptive {
                    // Pack sparse flows onto the lowest idle lane. If all are busy,
                    // prefer the least recently used lane, rotating ties in a batch.
                    (0..LANES)
                        .filter(online)
                        .find(|&i| {
                            self.last[i]
                                .is_none_or(|at| now.saturating_sub(at) >= Duration::from_secs(1))
                        })
                        .or_else(|| rotation.min_by_key(|&i| self.last[i]))
                } else {
                    rotation.next()
                }?;
                self.next = (i + 1) % LANES;
                i
            }
        };
        *slot = Some((lane, now));
        self.last[lane] = Some(now);
        Some(lane)
    }
}

// Borrow only the addresses, protocol and TCP/UDP ports. Non-initial
// fragments have no ports, so never use them for the first fragment either.
fn key(packet: &[u8]) -> Option<(&[u8], u8, &[u8])> {
    let (addresses, protocol, body) = match packet.first()? >> 4 {
        4 => {
            let h = packet.first_chunk::<20>()?;
            let len = usize::from(h[0] & 15) * 4;
            if len < h.len() || usize::from(u16::from_be_bytes([h[2], h[3]])) != packet.len() {
                return None;
            }
            let body = packet.get(len..)?;
            if u16::from_be_bytes([h[6], h[7]]) & 0x3fff != 0 {
                // MF or nonzero offset
                return Some((&h[12..20], h[9], &[]));
            }
            (&h[12..20], h[9], body)
        }
        6 => {
            let (h, mut body) = packet.split_first_chunk::<40>()?;
            if usize::from(u16::from_be_bytes([h[4], h[5]])) != body.len() {
                return None;
            }
            let mut protocol = h[6];
            // Each extension consumes at least eight bytes (RFC 8200 §4).
            while matches!(protocol, 0 | 43 | 44 | 51 | 60) {
                let ext = body.first_chunk::<8>()?;
                let size = match protocol {
                    44 if u16::from_be_bytes([ext[2], ext[3]]) & 0xfff9 != 0 => {
                        return Some((&h[8..40], 44, &[]));
                    }
                    44 => 8,                             // Atomic fragment
                    51 => (usize::from(ext[1]) + 2) * 4, // AH, RFC 4302 §2.2
                    _ => (usize::from(ext[1]) + 1) * 8,
                };
                body = body.get(size..)?;
                protocol = ext[0];
            }
            (&h[8..40], protocol, body)
        }
        _ => return None,
    };
    let ports = match protocol {
        6 => {
            let h = body.first_chunk::<20>()?;
            if !(h.len()..=body.len()).contains(&(usize::from(h[12] >> 4) * 4)) {
                return None;
            }
            &h[..4]
        }
        17 => {
            let h = body.first_chunk::<8>()?;
            let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
            if !(h.len()..=body.len()).contains(&len) {
                return None;
            }
            &h[..4]
        }
        _ => &[],
    };
    Some((addresses, protocol, ports))
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Duration = Duration::ZERO;

    fn ipv4(port: u16) -> [u8; 40] {
        let mut p = [0; 40];
        p[0] = 0x45;
        p[3] = 40;
        p[9] = 6;
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[32] = 0x50;
        p
    }

    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        p[6] = next;
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn static_cycles_only_ready_lanes_and_retains_active_flows() {
        let mut m = FlowMap::new(false);
        for i in 0..8 {
            assert_eq!(m.pin(i, 0b1010, START), Some([1, 3][i % 2]));
        }
        for i in (0..8).rev() {
            assert_eq!(m.pin(i, 0xf, START), Some([1, 3][i % 2]));
        }
    }

    #[test]
    fn adaptive_scales_on_new_flows_and_consolidates_after_idle() {
        let mut m = FlowMap::new(true);
        for i in 0..4 {
            assert_eq!(m.pin(i, 0xf, START), Some(i));
        }
        let later = Duration::from_secs(10);
        assert_eq!(m.pin(4, 0xf, later), Some(0));
        assert_eq!(m.pin(3, 0xf, later), Some(3));
        assert_eq!(m.pin(5, 0xf, later), Some(1));
        assert_eq!(m.pin(3, 0xf, Duration::from_secs(200)), Some(0));
    }

    #[test]
    fn a_full_table_cannot_displace_a_live_binding() {
        let mut m = FlowMap::new(true);
        let packet = ipv4(91);
        assert_eq!(m.select(&packet, 8, START), Some(3));
        for bucket in 0..BUCKETS {
            assert!(m.pin(bucket, 15, START).is_some());
        }
        assert_eq!(m.select(&packet, 15, START), Some(3));
    }

    #[test]
    fn a_late_ack_and_a_recovered_lane_do_not_move_the_flow() {
        for adaptive in [false, true] {
            let mut m = FlowMap::new(adaptive);
            let mut p = ipv4(1234);
            assert_eq!(m.select(&p, 0xf0, START), None);
            assert_eq!(m.select(&p, 4, START), Some(2));
            p[4] = 1; // IP identification
            p[8] = 37; // TTL
            p[33] = 0x10; // ACK
            let later = Duration::from_secs(10);
            assert_eq!(m.select(&p, 0, later), None);
            assert_eq!(m.select(&p, 0xf, later), Some(2));
            assert_eq!(m.select(&p, 2, later), Some(1));
            assert_eq!(m.select(&p, 0xf, later), Some(1));
        }
    }

    #[test]
    fn ports_follow_ipv4_options_and_ipv6_extensions() {
        let p = ipv4(91);
        let mut opts = p.to_vec();
        opts.splice(20..20, [1; 4]);
        opts[0] = 0x46;
        opts[3] = 44;
        assert_eq!(key(&p), key(&opts));
        assert_ne!(key(&p), key(&ipv4(92)));

        let udp = [0, 91, 0, 53, 0, 8, 0, 0];
        let mut chain = vec![0; 32];
        chain[0] = 43; // hop-by-hop -> routing
        chain[8] = 60; // routing -> destination options
        chain[9] = 1;
        chain[24] = 17;
        chain.extend_from_slice(&udp);
        let v6 = ipv6(17, &udp);
        assert!(key(&v6).is_some());
        assert_eq!(key(&v6), key(&ipv6(0, &chain)));
        chain[32] += 1;
        assert_ne!(key(&v6), key(&ipv6(0, &chain)));
    }

    #[test]
    fn fragments_never_consult_payload_even_out_of_order() {
        let mut first = ipv4(123).to_vec();
        first.extend_from_slice(&[0; 4]);
        first[3] = 44;
        first[6] = 0x20;
        let mut last = ipv4(456);
        last[7] = 3;
        assert!(key(&first).is_some());
        assert_eq!(key(&last), key(&first));

        let mut payload = [0; 24];
        payload[0] = 44; // extension before fragment
        payload[8] = 17;
        payload[11] = 1; // M
        payload[21] = 16; // UDP length including the second fragment
        let first = ipv6(60, &payload);
        payload[11] = 8; // offset one, M clear
        payload[16..].fill(0xab);
        let last = ipv6(60, &payload);
        assert!(key(&first).is_some());
        assert_eq!(key(&last), key(&first));
    }

    #[test]
    fn an_atomic_fragment_keeps_the_transport_tuple() {
        let udp = [0, 91, 0, 53, 0, 8, 0, 0];
        let mut payload = vec![0; 24];
        payload[0] = 51; // Fragment -> AH, no M bit or offset
        payload[8] = 17;
        payload[9] = 2; // 16-byte AH
        payload.extend_from_slice(&udp);
        assert_eq!(key(&ipv6(44, &payload)), key(&ipv6(17, &udp)));
    }

    #[test]
    fn invalid_lengths_are_rejected_before_assignment() {
        let mut m = FlowMap::new(false);
        let mut p = ipv4(91);
        for end in 0..p.len() {
            assert_eq!(m.select(&p[..end], 15, START), None);
        }
        for first in [0x44, 0x4f, 0x70] {
            p[0] = first;
            assert!(key(&p).is_none());
        }
        for next in [0, 6, 17, 43, 44, 51, 60] {
            assert!(key(&ipv6(next, &[0; 3])).is_none());
        }
        for offset in [0, 0x40, 0x60] {
            let mut short = ipv4(91);
            short[32] = offset;
            assert!(key(&short).is_none());
        }
        for len in [0, 7, 9] {
            assert!(key(&ipv6(17, &[0, 91, 0, 53, 0, len, 0, 0])).is_none());
        }
        assert!(key(&ipv6(60, &[0, 255, 0, 0, 0, 0, 0, 0])).is_none());
        let mut p = ipv6(17, &[0; 8]);
        p[5] = 9;
        assert!(key(&p).is_none());
        assert_eq!(m.select(&ipv4(91), 15, START), Some(0));
    }
}
