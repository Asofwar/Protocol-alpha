//! Cryptokey routing and IP packet header parsing (`ROADMAP.md` T-07).
//!
//! All parsing is bounds-checked and panic-free (`CLAUDE.md` §6.7).

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use alpha_core::PeerId;
use ipnet::IpNet;

mod return_path;
use return_path::ReturnPath;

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
const ROUTE_INDEX_THRESHOLD: usize = 64;
const SOURCE_INDEX_THRESHOLD: usize = 8;
const MIN_ROUTES_PER_LENGTH: usize = 8;

/// Cryptokey routing table mapping peers to their `allowed_ips` prefixes.
pub struct RoutingTable {
    peer_allowed: Vec<Vec<IpNet>>,
    hosts: HashMap<IpAddr, PeerId>,
    routes: Vec<(IpNet, PeerId)>,
    prefix_groups: Box<[usize]>,
    return_path: Option<Box<ReturnPath>>,
}

impl RoutingTable {
    /// Builds a routing table from each peer's configured `allowed_ips`.
    ///
    /// Exact routes take precedence over subnets. Equal prefixes keep their
    /// first owner in configuration order.
    #[must_use]
    pub fn new(mut peer_allowed: Vec<Vec<IpNet>>) -> Self {
        let index_hosts = peer_allowed.iter().map(Vec::len).sum::<usize>() >= ROUTE_INDEX_THRESHOLD;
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
        // A table with exact hosts keeps the original lookup for every packet.
        let prefix_groups = if hosts.is_empty() && routes.len() >= ROUTE_INDEX_THRESHOLD {
            Self::index_subnets(&mut routes)
        } else {
            Box::default()
        };
        Self {
            peer_allowed,
            hosts,
            routes,
            prefix_groups,
            return_path: None,
        }
    }

    /// Two fixed IPv4 peers for one router address. Peer 0 decides the route
    /// of each new flow. Peer 1 may return matching traffic only after a
    /// local request, and then receive subsequent packets of that flow.
    /// The caller must enforce established-only forwarding at the exit.
    #[must_use]
    pub fn with_return_path(router: Ipv4Addr) -> Self {
        Self {
            return_path: Some(Box::new(ReturnPath::new(router))),
            ..Self::new(Vec::new())
        }
    }

    fn index_subnets(routes: &mut Vec<(IpNet, PeerId)>) -> Box<[usize]> {
        let same_length =
            |a: &(IpNet, PeerId), b: &(IpNet, PeerId)| a.0.prefix_len() == b.0.prefix_len();
        let lengths = routes.chunk_by(same_length).count();
        if routes.len() / MIN_ROUTES_PER_LENGTH < lengths {
            return Box::default();
        }
        for group in routes.chunk_by_mut(same_length) {
            for (net, _) in group.iter_mut() {
                *net = net.trunc();
            }
            // Peer IDs follow configuration order. The smallest ID therefore
            // wins a tie even with an in-place unstable sort and nonzero host bits.
            group.sort_unstable_by_key(|(net, peer)| (Reverse(net.addr()), peer.0));
        }
        routes.dedup_by_key(|(net, _)| *net);
        if routes.len() / MIN_ROUTES_PER_LENGTH < lengths {
            return Box::default();
        }
        let mut groups = Vec::with_capacity(lengths);
        groups.extend(routes.chunk_by(same_length).map(<[_]>::len));
        groups.into_boxed_slice()
    }

    /// Returns `true` if `packet` is a valid IPv4/IPv6 packet whose source
    /// address is allowed for `peer_id`.
    ///
    /// In return-path mode call only after authentication and replay checks
    /// (SPEC §5). A matching response also selects the route for future sends.
    #[must_use]
    pub fn is_allowed_source(&self, peer_id: PeerId, packet: &[u8]) -> bool {
        if let Some(paths) = &self.return_path {
            return paths.inbound(peer_id, packet);
        }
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
    /// longest-prefix match. In return-path mode this records a local request
    /// and must only be used for packets read from the trusted TUN interface.
    #[must_use]
    pub fn lookup_destination(&self, packet: &[u8]) -> Option<PeerId> {
        if let Some(paths) = &self.return_path {
            return paths.outbound(packet);
        }
        if !self.prefix_groups.is_empty() {
            return self.lookup_indexed(packet);
        }
        let (_, dst) = parse_ip_packet_addrs(packet)?;
        if let Some(&peer_id) = self.hosts.get(&dst) {
            return Some(peer_id);
        }
        self.routes
            .iter()
            .find(|(prefix, _)| prefix_contains(prefix, dst))
            .map(|&(_, peer_id)| peer_id)
    }

    // Only subnet-only tables take this path. Keep the parsed address local
    // so the common exact-host path does not have to pass it to another method.
    #[inline(never)]
    fn lookup_indexed(&self, packet: &[u8]) -> Option<PeerId> {
        let (_, dst) = parse_ip_packet_addrs(packet)?;
        let mut routes = self.routes.as_slice();
        for &len in &self.prefix_groups {
            let (group, rest) = routes.split_at(len);
            // Within a length, distinct networks are disjoint.
            let i = group.partition_point(|(net, _)| net.addr() > dst);
            if let Some((prefix, peer)) = group.get(i) {
                if prefix_contains(prefix, dst) {
                    return Some(*peer);
                }
            }
            routes = rest;
        }
        None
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
    fn dense_subnets_keep_first_owner_across_families_and_fall_back() {
        let filler = (0..64)
            .map(|i| IpNet::new(Ipv4Addr::new(10, 0, i, 231).into(), 24).unwrap())
            .collect();
        let table = RoutingTable::new(vec![
            filler,
            vec![
                "fd01::fe/120".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
            ],
            vec![
                "10.0.2.1/24".parse().unwrap(),
                "fd01::1/120".parse().unwrap(),
            ],
            vec!["10.0.2.9/28".parse().unwrap(), "::/0".parse().unwrap()],
        ]);
        assert_eq!(table.prefix_groups.as_ref(), &[1, 1, 64, 2]);
        for (dst, owner) in [(9, 3), (15, 3), (16, 0), (255, 0)] {
            let packet = ipv4_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 0, 2, dst));
            assert_eq!(table.lookup_destination(&packet), Some(PeerId(owner)));
        }
        for (dst, owner) in [("fd01::ff", 1), ("fd01::100", 3)] {
            let packet = ipv6_packet(Ipv6Addr::LOCALHOST, dst.parse().unwrap());
            assert_eq!(table.lookup_destination(&packet), Some(PeerId(owner)));
        }
        let other = ipv4_packet(Ipv4Addr::BROADCAST, Ipv4Addr::BROADCAST);
        assert_eq!(table.lookup_destination(&other), Some(PeerId(1)));
    }

    #[test]
    fn exact_hosts_keep_mixed_tables_on_the_original_path() {
        let subnets: Vec<_> = (0..128)
            .map(|i| IpNet::new(Ipv4Addr::new(10, 0, i, 192).into(), 24).unwrap())
            .collect();
        for host in ["10.0.2.9/32", "fd01::9/128"] {
            let net = host.parse::<IpNet>().unwrap();
            let table = RoutingTable::new(vec![subnets.clone(), vec![net], vec![net]]);
            assert!(table.prefix_groups.is_empty());
            assert!(table.routes.iter().map(|(n, _)| n).eq(&subnets));
            let packet = match net.addr() {
                IpAddr::V4(a) => ipv4_packet(a, a).to_vec(),
                IpAddr::V6(a) => ipv6_packet(a, a).to_vec(),
            };
            assert_eq!(table.lookup_destination(&packet), Some(PeerId(1)));
            let ordinary = ipv4_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 0, 2, 42));
            assert_eq!(table.lookup_destination(&ordinary), Some(PeerId(0)));
        }
    }

    #[test]
    fn sparse_lengths_and_duplicate_heavy_tables_stay_linear() {
        let addr = IpAddr::V6(Ipv6Addr::from_bits(u128::MAX));
        let rows = (0..128)
            .map(|bits| vec![IpNet::new(addr, bits).unwrap()])
            .collect();
        let sparse = RoutingTable::new(rows);
        assert!(sparse.prefix_groups.is_empty());
        assert!(sparse.routes.iter().all(|(net, _)| net.addr() == addr));

        let rows = (0..64)
            .map(|i| vec![IpNet::new(Ipv4Addr::new(10, 0, i % 4, 255 - i).into(), 24).unwrap()])
            .collect();
        let duplicates = RoutingTable::new(rows);
        assert!(duplicates.prefix_groups.is_empty());
        for i in 0..4 {
            let packet = ipv4_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 0, i, 1));
            assert_eq!(
                duplicates.lookup_destination(&packet),
                Some(PeerId(i.into()))
            );
        }
    }

    #[test]
    fn density_and_size_thresholds_include_the_boundary() {
        for (lengths, sizes) in [(1, [63, 64, 65]), (16, [127, 128, 129])] {
            for size in sizes {
                let nets: Vec<_> = (0..size)
                    .map(|i| {
                        let addr = Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 1);
                        IpNet::new(addr.into(), 56 + (i % lengths) as u8).unwrap()
                    })
                    .collect();
                let table = RoutingTable::new(vec![nets]);
                assert_eq!(table.prefix_groups.is_empty(), size < sizes[1]);
            }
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
