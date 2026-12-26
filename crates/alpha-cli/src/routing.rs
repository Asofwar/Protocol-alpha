//! Cryptokey routing and IP packet header parsing (`ROADMAP.md` T-07).
//!
//! All parsing is bounds-checked and panic-free (`CLAUDE.md` §6.7).

use std::cmp::Reverse;
use std::collections::HashMap;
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

// Two addresses share a prefix when all their differing bits are outside
// its mask. This also handles a configured address with nonzero host bits.
fn prefix_contains(prefix: &IpNet, addr: IpAddr) -> bool {
    match (*prefix, addr) {
        (IpNet::V4(net), IpAddr::V4(ip)) => {
            (net.addr().to_bits() ^ ip.to_bits()) & net.netmask().to_bits() == 0
        }
        (IpNet::V6(net), IpAddr::V6(ip)) => {
            (net.addr().to_bits() ^ ip.to_bits()) & net.netmask().to_bits() == 0
        }
        _ => false,
    }
}

// Short lists are cheaper to scan than to index.
const HOST_INDEX_THRESHOLD: usize = 64;
const SOURCE_INDEX_THRESHOLD: usize = 8;

/// Cryptokey routing table mapping peers to their `allowed_ips` prefixes.
pub struct RoutingTable {
    peer_allowed: Vec<Vec<IpNet>>,
    hosts: HashMap<IpAddr, PeerId>,
    routes: Vec<(IpNet, PeerId)>,
}

impl RoutingTable {
    /// Builds a routing table from each peer's configured `allowed_ips`.
    ///
    /// Exact routes take precedence over subnets. Equal prefixes keep their
    /// first owner in configuration order.
    #[must_use]
    pub fn new(mut peer_allowed: Vec<Vec<IpNet>>) -> Self {
        let index_hosts = peer_allowed.iter().map(Vec::len).sum::<usize>() >= HOST_INDEX_THRESHOLD;
        let mut hosts = HashMap::new();
        let mut routes = Vec::new();
        for (idx, prefixes) in peer_allowed.iter_mut().enumerate() {
            let peer_id = PeerId(idx);
            for &prefix in prefixes.iter() {
                if index_hosts && prefix.prefix_len() == prefix.max_prefix_len() {
                    hosts.entry(prefix.addr()).or_insert(peer_id);
                } else {
                    routes.push((prefix, peer_id));
                }
            }
            // Source authorization only needs the union for this peer. Build
            // it after recording the original prefix lengths for routing.
            if prefixes.len() >= SOURCE_INDEX_THRESHOLD {
                *prefixes = IpNet::aggregate(prefixes);
                prefixes.sort_unstable_by_key(|net| Reverse(net.addr()));
            }
        }
        routes.sort_by_key(|(prefix, _)| Reverse(prefix.prefix_len()));
        Self {
            peer_allowed,
            hosts,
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
        if allowed.len() >= SOURCE_INDEX_THRESHOLD {
            // Disjoint networks in descending address order: only the first
            // network starting at or below src can contain it.
            let i = allowed.partition_point(|net| net.addr() > src);
            return allowed.get(i).is_some_and(|net| prefix_contains(net, src));
        }
        allowed.iter().any(|prefix| prefix_contains(prefix, src))
    }

    /// Finds the peer responsible for `packet`'s destination address using
    /// longest-prefix match.
    #[must_use]
    pub fn lookup_destination(&self, packet: &[u8]) -> Option<PeerId> {
        let (_, dst) = parse_ip_packet_addrs(packet)?;
        if let Some(&peer_id) = self.hosts.get(&dst) {
            return Some(peer_id);
        }
        self.routes
            .iter()
            .find(|(prefix, _)| prefix_contains(prefix, dst))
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
    fn prefix_membership_matches_ipnet_at_every_boundary() {
        let v4 = Ipv4Addr::new(192, 0, 2, 171);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 3, 4, 5, 6, 7, 0xabcd);
        for bits in 0..=32 {
            let net = IpNet::new(v4.into(), bits).unwrap();
            assert!(prefix_contains(&net, v4.into()));
            assert!(!prefix_contains(&net, v6.into()));
            for bit in 0..32 {
                let ip = IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() ^ (1 << bit)));
                assert_eq!(prefix_contains(&net, ip), net.contains(&ip), "{net} {ip}");
            }
        }
        for bits in 0..=128 {
            let net = IpNet::new(v6.into(), bits).unwrap();
            assert!(prefix_contains(&net, v6.into()));
            assert!(!prefix_contains(&net, v4.into()));
            for bit in 0..128 {
                let ip = IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() ^ (1 << bit)));
                assert_eq!(prefix_contains(&net, ip), net.contains(&ip), "{net} {ip}");
            }
        }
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
    fn mixed_tables_index_exact_routes_at_the_threshold() {
        for size in [63, 64, 65] {
            let mut prefixes: Vec<IpNet> = (0..size - 2)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 1, i as u8)).into())
                .collect();
            prefixes.extend([
                "10.0.0.0/8".parse::<IpNet>().unwrap(),
                "fd00::/8".parse().unwrap(),
            ]);
            let table = RoutingTable::new(vec![prefixes]);
            assert_eq!(table.routes.len(), if size < 64 { size } else { 2 });
        }
    }

    #[test]
    fn mixed_routes_and_source_checks_match_linear_search() {
        for size in [7, 8, 9, 10, 11, 63, 64, 65, 1001] {
            let mut sparse: Vec<IpNet> = (0..size - 4)
                .rev()
                .map(|i| {
                    if i % 2 == 0 {
                        IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)).into()
                    } else {
                        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i as u16)).into()
                    }
                })
                .collect();
            sparse.extend([
                "172.16.7.3/24".parse::<IpNet>().unwrap(),
                "172.16.7.0/26".parse().unwrap(),
                "fd01::ff/120".parse().unwrap(),
                "fd01::/123".parse().unwrap(),
            ]);
            let rows = vec![
                vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()],
                vec![
                    "10.0.0.0/24".parse().unwrap(),
                    "fd00::/120".parse().unwrap(),
                ],
                sparse,
                vec![
                    "10.0.0.2/32".parse().unwrap(),
                    "fd00::1/128".parse().unwrap(),
                    "172.16.7.0/24".parse().unwrap(),
                    "fd01::/120".parse().unwrap(),
                ],
                vec![],
            ];
            let table = RoutingTable::new(rows.clone());
            for addr in [
                "0.0.0.0",
                "10.0.0.2",
                "10.0.0.3",
                "10.0.3.226",
                "10.0.7.0",
                "172.16.7.0",
                "172.16.7.255",
                "172.16.8.0",
                "255.255.255.255",
                "::",
                "fd00::1",
                "fd00::2",
                "fd00::3e3",
                "fd00::400",
                "fd01::",
                "fd01::ff",
                "fd01::100",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ] {
                let ip = addr.parse::<IpAddr>().unwrap();
                let packet = match ip {
                    IpAddr::V4(a) => ipv4_packet(a, a).to_vec(),
                    IpAddr::V6(a) => ipv6_packet(a, a).to_vec(),
                };
                let expected = rows
                    .iter()
                    .enumerate()
                    .flat_map(|(i, nets)| nets.iter().map(move |net| (net, PeerId(i))))
                    .filter(|(net, _)| net.contains(&ip))
                    .min_by_key(|(net, _)| Reverse(net.prefix_len()))
                    .map(|(_, id)| id);
                assert_eq!(table.lookup_destination(&packet), expected, "{size} {addr}");
                for (i, nets) in rows.iter().enumerate() {
                    assert_eq!(
                        table.is_allowed_source(PeerId(i), &packet),
                        nets.iter().any(|net| net.contains(&ip)),
                        "{size} {addr} peer {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn aggregated_defaults_remain_peer_and_family_specific() {
        let table = RoutingTable::new(vec![
            vec!["0.0.0.0/0".parse().unwrap(); 64],
            vec!["::/0".parse().unwrap(); 64],
        ]);
        let v4 = ipv4_packet(Ipv4Addr::BROADCAST, Ipv4Addr::UNSPECIFIED);
        let v6 = ipv6_packet(Ipv6Addr::from(u128::MAX), Ipv6Addr::UNSPECIFIED);
        assert_eq!(table.lookup_destination(&v4), Some(PeerId(0)));
        assert_eq!(table.lookup_destination(&v6), Some(PeerId(1)));
        assert!(table.is_allowed_source(PeerId(0), &v4));
        assert!(table.is_allowed_source(PeerId(1), &v6));
        assert!(!table.is_allowed_source(PeerId(0), &v6));
        assert!(!table.is_allowed_source(PeerId(1), &v4));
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
