#![no_main]

//! Exercise both directions of the bridge on raw and checksum-correct packets.

use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/bin/alpha-bridge/policy/packet.rs"]
mod packet;

fn checksum(header: &[u8]) -> u16 {
    let mut sum = 0_u16;
    for &word in header.as_chunks::<2>().0 {
        let (low, carry) = sum.overflowing_add(u16::from_be_bytes(word));
        sum = low + u16::from(carry);
    }
    !sum
}

fuzz_target!(|input: &[u8]| {
    let Some((&flags, raw)) = input.split_first() else {
        return;
    };
    if raw.len() > 4096 {
        return;
    }
    let up = flags & 1 == 0;
    let policy = packet::Policy {
        router: Ipv4Addr::new(10, 1, 0, 2),
        host: (flags & 2 == 0).then_some(Ipv4Addr::new(10, 2, 0, 2)),
        mtu: 1380,
    };
    let mut data = raw.to_vec();
    if flags & 4 != 0 && raw.len() >= 28 {
        // Ensure mutations can reach the TTL update without guessing a checksum.
        let router = policy.router.octets();
        let other = policy.host.unwrap_or(Ipv4Addr::new(1, 1, 1, 1)).octets();
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(raw.len() as u16).to_be_bytes());
        data[6..8].fill(0);
        data[12..16].copy_from_slice(if up { &router } else { &other });
        data[16..20].copy_from_slice(if up { &other } else { &router });
        if flags & 8 != 0 {
            data[9] = 17;
            data[24..26].copy_from_slice(&((raw.len() - 20) as u16).to_be_bytes());
        }
        data[10..12].fill(0);
        let sum = checksum(&data[..20]);
        data[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let before = data.clone();
    if policy.forward(up, &mut data) {
        assert!((28..=policy.mtu).contains(&data.len()));
        assert_eq!(checksum(&before[..20]), 0);
        assert_eq!(checksum(&data[..20]), 0);
        assert_eq!(data[8].checked_add(1), Some(before[8]));
        assert_ne!(data[8], 0);
        assert_eq!(&data[..8], &before[..8]);
        assert_eq!(data[9], before[9]);
        assert_eq!(&data[12..], &before[12..]);
        assert!(!policy.forward(!up, &mut data));
    } else {
        assert_eq!(data, before);
    }
});
