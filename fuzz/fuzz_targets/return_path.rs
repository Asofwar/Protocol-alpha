#![no_main]

//! Exercise arbitrary inner IP packets and reverse tuples. A valid primary
//! reply must revoke any secondary authority without a fresh local request.

use alpha_cli::routing::RoutingTable;
use alpha_core::PeerId;
use libfuzzer_sys::fuzz_target;
use std::net::Ipv4Addr;

const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 92, 0, 2);

fuzz_target!(|packet: &[u8]| {
    let table = RoutingTable::with_return_path(ROUTER);
    assert!(!table.is_allowed_source(PeerId(1), packet));
    assert!(!table.is_allowed_source(PeerId(2), packet));

    // Reach the transport parser without having to discover a valid IPv4
    // checksum, local address and reverse tuple by chance.
    let Ok(len @ 28..=u16::MAX) = u16::try_from(packet.len()) else {
        assert_ne!(table.lookup_destination(packet), Some(PeerId(1)));
        return;
    };
    let mut request = packet.to_vec();
    request[0] = 0x45;
    request[2..4].copy_from_slice(&len.to_be_bytes());
    request[6..8].fill(0);
    request[8] = 64;
    request[9] = if packet[9] & 1 == 0 { 6 } else { 17 };
    request[10..12].fill(0);
    request[12..16].copy_from_slice(&ROUTER.octets());
    if request[9] == 17 {
        request[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    }
    let mut sum = 0_u16;
    for &word in request[..20].as_chunks::<2>().0 {
        let (low, carry) = sum.overflowing_add(u16::from_be_bytes(word));
        sum = low + u16::from(carry);
    }
    request[10..12].copy_from_slice(&(!sum).to_be_bytes());
    let mut reply = request.clone();
    reply[12..20].rotate_left(4);
    reply[20..24].rotate_left(2);
    if reply[9] == 6 && len >= 40 {
        reply[33] |= 16;
        reply[24..32].rotate_left(4);
    }
    // The raw input might already be a valid request for this tuple.
    // Test unsolicited delivery before either outbound lookup creates it.
    assert!(!table.is_allowed_source(PeerId(1), &reply));
    assert_ne!(table.lookup_destination(packet), Some(PeerId(1)));
    assert_ne!(table.lookup_destination(&request), Some(PeerId(1)));
    if table.is_allowed_source(PeerId(1), &reply) {
        assert!(table.is_allowed_source(PeerId(0), &reply));
        assert!(!table.is_allowed_source(PeerId(1), &reply));
    }
});
