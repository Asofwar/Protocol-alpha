use super::*;
use crate::{clock::tests::Sleeper, routing::RoutingTable};

const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 92, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

fn checksum(packet: &mut [u8]) {
    packet[10..12].fill(0);
    let mut sum = 0_u16;
    for &word in packet[..20].as_chunks::<2>().0 {
        let (low, carry) = sum.overflowing_add(u16::from_be_bytes(word));
        sum = low + u16::from(carry);
    }
    packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
}

fn packet(reply: bool, local: u16, remote: u16, tcp: Option<(u8, u32, u32)>) -> Vec<u8> {
    let len: u16 = if tcp.is_some() { 40 } else { 28 };
    let mut p = vec![0; len.into()];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 63;
    p[9] = if tcp.is_some() { 6 } else { 17 };
    let (src, dst, a, b) = if reply {
        (SERVER, ROUTER, remote, local)
    } else {
        (ROUTER, SERVER, local, remote)
    };
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&a.to_be_bytes());
    p[22..24].copy_from_slice(&b.to_be_bytes());
    if let Some((flags, seq, ack)) = tcp {
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
    } else {
        p[24..26].copy_from_slice(&8_u16.to_be_bytes());
    }
    checksum(&mut p);
    p
}

#[test]
fn dns_and_nonpublic_addresses_never_opt_in() {
    let table = RoutingTable::with_return_path(ROUTER);
    let check = |out: &[u8], reply: &[u8]| {
        assert_eq!(table.lookup_destination(out), Some(PeerId(0)));
        assert!(!table.is_allowed_source(PeerId(1), reply));
        assert!(table.is_allowed_source(PeerId(0), reply));
        assert_eq!(table.lookup_destination(out), Some(PeerId(0)));
    };
    for (local, remote) in [(0, 80), (53, 80), (80, 53), (853, 80), (80, 853)] {
        check(
            &packet(false, local, remote, None),
            &packet(true, local, remote, None),
        );
        check(
            &packet(false, local, remote, Some((2, 1, 0))),
            &packet(true, local, remote, Some((18, 1, 2))),
        );
    }
    for ip in [
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.2",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "198.18.0.1",
        "192.0.2.2",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut out = packet(false, 12345, 80, None);
        let mut reply = packet(true, 12345, 80, None);
        let addr = ip.parse::<Ipv4Addr>().unwrap().octets();
        out[16..20].copy_from_slice(&addr);
        reply[12..16].copy_from_slice(&addr);
        checksum(&mut out);
        checksum(&mut reply);
        check(&out, &reply);
    }
}

#[test]
fn fragments_invalid_headers_and_unrelated_addresses_cannot_authorize_a_tuple() {
    let table = RoutingTable::with_return_path(ROUTER);
    let query = packet(false, 12345, 443, None);
    let reply = packet(true, 12345, 443, None);
    for (index, replacement) in [
        (0, 0x46),
        (3, 19),
        (6, 0x20),
        (7, 1),
        (8, 0),
        (9, 1),
        (25, 9),
    ] {
        let mut invalid = query.clone();
        invalid[index] = replacement;
        checksum(&mut invalid);
        assert_eq!(table.lookup_destination(&invalid), Some(PeerId(0)));
        assert!(!table.is_allowed_source(PeerId(1), &reply));
    }
    let mut bad_sum = query.clone();
    bad_sum[10] ^= 1;
    assert_eq!(table.lookup_destination(&bad_sum), Some(PeerId(0)));
    assert!(!table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&query), Some(PeerId(0)));
    for len in 0..reply.len() {
        assert!(!table.is_allowed_source(PeerId(1), &reply[..len]));
    }
    let mut other = reply;
    other[19] ^= 1;
    checksum(&mut other);
    assert!(!table.is_allowed_source(PeerId(1), &other));
    assert!(!table.is_allowed_source(PeerId(0), &other));
    let mut bad_tcp = tcp(false, 2, 1, 0);
    bad_tcp[32] = 0xf0;
    assert_eq!(table.lookup_destination(&bad_tcp), Some(PeerId(0)));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 18, 1, 2)));
}

fn tcp(reply: bool, flags: u8, seq: u32, ack: u32) -> Vec<u8> {
    packet(reply, 12345, 443, Some((flags, seq, ack)))
}

#[test]
fn secondary_needs_a_local_request_and_an_exact_reverse_tuple() {
    let table = RoutingTable::with_return_path(ROUTER);
    let query = packet(false, 12345, 443, None);
    let reply = packet(true, 12345, 443, None);
    assert!(!table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&query), Some(PeerId(0)));
    let mut other = reply.clone();
    other[15] ^= 1;
    checksum(&mut other);
    for wrong in [
        other,
        packet(true, 12346, 443, None),
        packet(true, 12345, 444, None),
        tcp(true, 16, 1, 1),
    ] {
        assert!(!table.is_allowed_source(PeerId(1), &wrong));
    }
    assert!(!table.is_allowed_source(PeerId(2), &reply));
    assert_eq!(table.lookup_destination(&query), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&query), Some(PeerId(1)));
    assert!(table.is_allowed_source(PeerId(0), &reply));
    assert!(!table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&query), Some(PeerId(0)));
    assert_eq!(table.lookup_destination(&reply), None);
    for peer in [PeerId(0), PeerId(1)] {
        assert!(!table.is_allowed_source(peer, &query));
    }
}

#[test]
fn new_syn_replaces_old_approval_and_binds_the_ack_even_at_wraparound() {
    let table = RoutingTable::with_return_path(ROUTER);
    let syn = tcp(false, 2, 100, 0);
    let reply = tcp(true, 18, 851, 101);
    let ack = tcp(false, 16, 101, 852);
    assert_eq!(table.lookup_destination(&syn), Some(PeerId(0)));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 18, 851, 102)));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 16, 851, 101)));
    assert!(table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&ack), Some(PeerId(1)));
    assert_eq!(
        table.lookup_destination(&tcp(false, 2, u32::MAX, 0)),
        Some(PeerId(0))
    );
    assert!(!table.is_allowed_source(PeerId(1), &reply));
    assert!(table.is_allowed_source(PeerId(1), &tcp(true, 18, 888, 0)));
    assert!(table.is_allowed_source(PeerId(1), &tcp(true, 20, 889, 0)));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 16, 889, 0)));
}

#[test]
fn syn_payload_may_be_accepted_or_deferred_but_a_different_ack_is_not_a_reply() {
    let table = RoutingTable::with_return_path(ROUTER);
    let mut syn = tcp(false, 2, 100, 0);
    syn.extend_from_slice(&[4, 5, 6]);
    syn[3] = 43;
    checksum(&mut syn);
    for ack in [101, 104] {
        assert_eq!(table.lookup_destination(&syn), Some(PeerId(0)));
        assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 18, 200, 105)));
        assert!(table.is_allowed_source(PeerId(1), &tcp(true, 18, 200, ack)));
    }
}

#[test]
fn after_primary_handshake_first_data_still_requires_a_matching_reply() {
    let table = RoutingTable::with_return_path(ROUTER);
    let syn = tcp(false, 2, 100, 0);
    let syn_ack = tcp(true, 18, 851, 101);
    let ack = tcp(false, 16, 101, 852);
    let mut data = ack.clone();
    data.extend_from_slice(&[4, 5, 6]);
    data[3] = 43;
    checksum(&mut data);
    assert_eq!(table.lookup_destination(&syn), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(0), &syn_ack));
    assert!(!table.is_allowed_source(PeerId(1), &syn_ack));
    assert_eq!(table.lookup_destination(&ack), Some(PeerId(0)));
    assert_eq!(table.lookup_destination(&data), Some(PeerId(0)));
    assert!(!table.is_allowed_source(PeerId(1), &syn_ack));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 16, 851, 101)));
    assert!(table.is_allowed_source(PeerId(1), &tcp(true, 16, 852, 104)));
    assert_eq!(
        table.lookup_destination(&tcp(false, 16, 104, 852)),
        Some(PeerId(1))
    );
}

#[test]
fn retry_on_primary_and_resume_a_live_tcp_connection_without_a_new_syn() {
    let mut table = RoutingTable::with_return_path(ROUTER);
    let sleeper = Sleeper::default();
    table.return_path.as_mut().unwrap().clock = sleeper.clock();
    let request = tcp(false, 16, 101, 852);
    let response = tcp(true, 16, 852, 101);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(0)));
    assert!(!table.is_allowed_source(PeerId(1), &tcp(true, 16, 4, 5)));
    assert!(table.is_allowed_source(PeerId(1), &response));
    for _ in 0..5 {
        sleeper.sleep_secs(12);
        assert_eq!(table.lookup_destination(&request), Some(PeerId(1)));
        assert!(table.is_allowed_source(PeerId(1), &response));
    }
    // A short gap without ACKs must not put this stream back on the primary.
    sleeper.sleep_secs(118);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(1)));
    sleeper.sleep_secs(3);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(1), &response));
    sleeper.sleep_secs(121);
    assert!(!table.is_allowed_source(PeerId(1), &response));
    assert_eq!(table.lookup_destination(&request), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(1), &response));
    assert_eq!(table.lookup_destination(&request), Some(PeerId(1)));
}

#[test]
fn udp_retries_on_primary_after_fifteen_seconds_without_a_reply() {
    let mut table = RoutingTable::with_return_path(ROUTER);
    let sleeper = Sleeper::default();
    table.return_path.as_mut().unwrap().clock = sleeper.clock();
    let request = packet(false, 12345, 443, None);
    let reply = packet(true, 12345, 443, None);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(1), &reply));
    sleeper.sleep_secs(14);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(1)));
    sleeper.sleep_secs(2);
    assert_eq!(table.lookup_destination(&request), Some(PeerId(0)));
    assert!(table.is_allowed_source(PeerId(1), &reply));
    assert_eq!(table.lookup_destination(&request), Some(PeerId(1)));
}

#[test]
fn a_full_bucket_never_transfers_authorization_or_keeps_udp_alive_on_replies_alone() {
    let mut table = RoutingTable::with_return_path(ROUTER);
    let sleeper = Sleeper::default();
    let paths = table.return_path.as_mut().unwrap();
    paths.clock = sleeper.clock();
    paths.buckets = Box::new([Mutex::default()]);
    for port in 1000..1005 {
        assert_eq!(
            table.lookup_destination(&packet(false, port, 80, None)),
            Some(PeerId(0))
        );
        assert!(table.is_allowed_source(PeerId(1), &packet(true, port, 80, None)));
        sleeper.sleep_secs(1);
    }
    assert!(!table.is_allowed_source(PeerId(1), &packet(true, 1000, 80, None)));
    sleeper.sleep_secs(20);
    assert!(table.is_allowed_source(PeerId(1), &packet(true, 1004, 80, None)));
    sleeper.sleep_secs(10);
    assert!(!table.is_allowed_source(PeerId(1), &packet(true, 1004, 80, None)));
}
