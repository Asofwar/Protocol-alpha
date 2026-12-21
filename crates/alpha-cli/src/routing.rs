//! Cryptokey routing and IP packet header parsing (`ROADMAP.md` T-07).
//!
//! All parsing is bounds-checked and panic-free (`CLAUDE.md` §6.7).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use alpha_core::PeerId;
use ipnet::IpNet;

/// Minimum IPv4 header length in bytes.
const IPV4_MIN_HEADER_LEN: usize = 20;

/// Minimum IPv6 header length in bytes.
const IPV6_MIN_HEADER_LEN: usize = 40;

/// Extracts `(src_ip, dst_ip)` from a raw IPv4 or IPv6 packet.
///
/// Returns `None` if the packet is truncated or has an unknown IP version.
#[must_use]
pub fn parse_ip_packet_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let &first = packet.first()?;
    let version = first >> 4;
    match version {
        4 => {
            if packet.len() < IPV4_MIN_HEADER_LEN {
                return None;
            }
            let src = Ipv4Addr::new(
                *packet.get(12)?,
                *packet.get(13)?,
                *packet.get(14)?,
                *packet.get(15)?,
            );
            let dst = Ipv4Addr::new(
                *packet.get(16)?,
                *packet.get(17)?,
                *packet.get(18)?,
                *packet.get(19)?,
            );
            Some((IpAddr::V4(src), IpAddr::V4(dst)))
        }
        6 => {
            if packet.len() < IPV6_MIN_HEADER_LEN {
                return None;
            }
            let src_bytes: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let dst_bytes: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(src_bytes)),
                IpAddr::V6(Ipv6Addr::from(dst_bytes)),
            ))
        }
        _ => None,
    }
}

/// Cryptokey routing table mapping peers to their `allowed_ips` prefixes.
pub struct RoutingTable {
    peer_allowed: Vec<Vec<IpNet>>,
    hosts: Option<std::collections::HashMap<IpAddr, PeerId>>,
    routes: Vec<(IpNet, PeerId)>,
}

impl RoutingTable {
    /// Builds a routing table from each peer's configured `allowed_ips`.
    ///
    /// Routes are sorted by descending prefix length for longest-prefix match.
    #[must_use]
    pub fn new(peer_allowed: Vec<Vec<IpNet>>) -> Self {
        let mut routes = Vec::new();
        for (idx, prefixes) in peer_allowed.iter().enumerate() {
            let peer_id = PeerId(idx);
            for &prefix in prefixes {
                routes.push((prefix, peer_id));
            }
        }
        // A managed subnet has hundreds of individual /32 and /128
        // destinations. Avoid a linear scan per packet in host-only tables.
        if routes.len() >= 64
            && routes
                .iter()
                .all(|(net, _)| net.prefix_len() == net.max_prefix_len())
        {
            let mut hosts = std::collections::HashMap::with_capacity(routes.len());
            for (net, id) in routes {
                hosts.entry(net.addr()).or_insert(id);
            }
            return Self {
                peer_allowed,
                hosts: Some(hosts),
                routes: Vec::new(),
            };
        }
        routes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.prefix_len()));
        Self {
            peer_allowed,
            hosts: None,
            routes,
        }
    }

    /// Returns `true` if `packet` is a valid IPv4/IPv6 packet whose source
    /// address is allowed for `peer_id`.
    #[must_use]
    pub fn is_allowed_source(&self, peer_id: PeerId, packet: &[u8]) -> bool {
        let Some((src, _)) = parse_ip_packet_addrs(packet) else {
            return false;
        };
        let Some(allowed) = self.peer_allowed.get(peer_id.0) else {
            return false;
        };
        allowed.iter().any(|prefix| prefix.contains(&src))
    }

    /// Finds the peer responsible for `packet`'s destination address using
    /// longest-prefix match.
    #[must_use]
    pub fn lookup_destination(&self, packet: &[u8]) -> Option<PeerId> {
        let (_, dst) = parse_ip_packet_addrs(packet)?;
        if let Some(hosts) = &self.hosts {
            return hosts.get(&dst).copied();
        }
        self.routes
            .iter()
            .find(|(prefix, _)| prefix.contains(&dst))
            .map(|&(_, peer_id)| peer_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr) -> [u8; 20] {
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr) -> [u8; 40] {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x60; // IPv6
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    #[test]
    fn large_host_only_tables_keep_the_first_owner() {
        let mut rows: Vec<_> = (2..=254)
            .map(|i| vec![IpAddr::V4(Ipv4Addr::new(10, 84, 0, i)).into()])
            .collect();
        rows.push(rows[13].clone());
        rows.push(vec!["fd00::3/128".parse().unwrap()]);
        let table = RoutingTable::new(rows);
        let pkt = ipv4_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 84, 0, 15));
        assert_eq!(table.lookup_destination(&pkt), Some(PeerId(13)));
        let pkt = ipv6_packet(Ipv6Addr::LOCALHOST, "fd00::3".parse().unwrap());
        assert_eq!(table.lookup_destination(&pkt), Some(PeerId(254)));
        assert_eq!(
            table.lookup_destination(&ipv4_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST)),
            None
        );
    }

    #[test]
    fn parses_ipv4_and_ipv6_headers() {
        let p4 = ipv4_packet("10.77.0.2".parse().unwrap(), "10.77.0.1".parse().unwrap());
        assert_eq!(
            parse_ip_packet_addrs(&p4),
            Some(("10.77.0.2".parse().unwrap(), "10.77.0.1".parse().unwrap()))
        );

        let p6 = ipv6_packet("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap());
        assert_eq!(
            parse_ip_packet_addrs(&p6),
            Some(("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap()))
        );
    }

    #[test]
    fn rejects_truncated_and_unknown_ip_versions() {
        assert_eq!(parse_ip_packet_addrs(&[]), None);
        assert_eq!(parse_ip_packet_addrs(&[0x45; 19]), None);
        assert_eq!(parse_ip_packet_addrs(&[0x60; 39]), None);
        assert_eq!(parse_ip_packet_addrs(&[0x70; 40]), None);
    }

    #[test]
    fn cryptokey_source_check_and_longest_prefix_match() {
        let table = RoutingTable::new(vec![
            vec![
                "10.77.0.0/24".parse().unwrap(),
                "fd00::/64".parse().unwrap(),
            ],
            vec!["10.77.0.2/32".parse().unwrap()],
        ]);

        // Longest prefix match picks peer 1 for 10.77.0.2.
        let to_p1 = ipv4_packet("10.77.0.1".parse().unwrap(), "10.77.0.2".parse().unwrap());
        assert_eq!(table.lookup_destination(&to_p1), Some(PeerId(1)));

        // Broader /24 picks peer 0 for 10.77.0.5.
        let to_p0 = ipv4_packet("10.77.0.1".parse().unwrap(), "10.77.0.5".parse().unwrap());
        assert_eq!(table.lookup_destination(&to_p0), Some(PeerId(0)));

        // Allowed source check rejects spoofed source IPs.
        let from_p1 = ipv4_packet("10.77.0.2".parse().unwrap(), "10.77.0.1".parse().unwrap());
        assert!(table.is_allowed_source(PeerId(1), &from_p1));

        let spoofed = ipv4_packet(
            "198.51.100.9".parse().unwrap(),
            "10.77.0.1".parse().unwrap(),
        );
        assert!(!table.is_allowed_source(PeerId(1), &spoofed));
        assert!(!table.is_allowed_source(PeerId(99), &from_p1));

        // IPv6 allowed source check.
        let v6_ok = ipv6_packet("fd00::42".parse().unwrap(), "fd00::1".parse().unwrap());
        assert!(table.is_allowed_source(PeerId(0), &v6_ok));
        assert!(!table.is_allowed_source(PeerId(1), &v6_ok));
    }

    #[test]
    fn parse_ip_packet_addrs_never_panics_on_arbitrary_lengths() {
        for len in 0..=64 {
            for first in [0x00u8, 0x45, 0x60, 0x7f, 0xff] {
                let mut buf = vec![first; len];
                if len > 0 {
                    buf[0] = first;
                }
                let _ = parse_ip_packet_addrs(&buf);
            }
        }
    }
}
