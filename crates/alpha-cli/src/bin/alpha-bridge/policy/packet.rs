//! Bounded IPv4 forwarding after Alpha authentication (SPEC.md §5).

use std::net::{IpAddr, Ipv4Addr};

use alpha_cli::routing::parse_ip_packet_addrs;

/// A fixed router and either one fixed host or public Internet unicast.
pub struct Policy {
    pub(super) router: Ipv4Addr,
    pub(super) host: Option<Ipv4Addr>,
    pub(super) mtu: usize,
}

impl Policy {
    /// Check both addresses and apply exactly one IPv4 hop in place.
    /// A rejected datagram is left untouched.
    #[must_use]
    pub fn forward(&self, from_udp: bool, packet: &mut [u8]) -> bool {
        let len = packet.len();
        let Some((h, payload)) = packet.split_first_chunk_mut::<20>() else {
            return false;
        };
        // No source routing, fragments, nested tunnels or implicit IPv6 paths.
        if len > self.mtu
            || h[0] != 0x45
            || usize::from(u16::from_be_bytes([h[2], h[3]])) != len
            || !matches!(h[6], 0 | 0x40)
            || h[7] != 0
            || h[8] <= 1
            || !supported(h[9], payload)
        {
            return false;
        }
        let Some((IpAddr::V4(src), IpAddr::V4(dst))) = parse_ip_packet_addrs(h) else {
            return false;
        };
        let (router, remote) = if from_udp { (src, dst) } else { (dst, src) };
        if router != self.router
            || !self
                .host
                .map_or_else(|| public(remote), |host| remote == host)
        {
            return false;
        }
        // RFC 791 / RFC 1624. Exclude the checksum word from the bounded
        // ten-word sum. TTL >= 2, so subtracting one hop cannot underflow.
        let old = u16::from_be_bytes([h[10], h[11]]);
        let sum = h
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&word| u32::from(u16::from_be_bytes(word)))
            .sum::<u32>()
            - u32::from(old);
        if checksum(sum) != old {
            return false;
        }
        h[8] -= 1;
        h[10..12].copy_from_slice(&checksum(sum - 0x100).to_be_bytes());
        true
    }
}

fn checksum(sum: u32) -> u16 {
    let folded = (sum & 0xffff) + (sum >> 16);
    !((folded & 0xffff) + (folded >> 16)) as u16
}

fn supported(protocol: u8, body: &[u8]) -> bool {
    match protocol {
        1 => body.len() >= 8 && matches!(body[0], 0 | 3 | 8 | 11 | 12),
        6 => body.len() >= 20 && (20..=body.len()).contains(&(usize::from(body[12] >> 4) * 4)),
        17 => body.len() >= 8 && usize::from(u16::from_be_bytes([body[4], body[5]])) == body.len(),
        _ => false,
    }
}

// Exclude the IANA IPv4 special-purpose blocks, multicast and reserved space.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [192, 175, 48, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
