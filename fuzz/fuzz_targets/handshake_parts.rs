#![no_main]

//! Unwraps handshake v0.2 parts (`SPEC.md` §6.2, §6.2.1) from arbitrary bytes
//! and feeds every accepted part into an `InitAssembler` and a
//! `Resp2Collector`. Nothing may panic, the assembly table must stay within
//! its limits, and every assembled message must carry its `msg_id` at the
//! position the first part was checked against.
//!
//! Raw input rarely passes the AEAD check, so the input is also read as a
//! list of records whose inner plaintexts are sealed under the known
//! obfuscation key before unwrapping. Record layout:
//!
//! ```text
//! type (1) || msg_len (2, LE) || control (1) || size (1) || body
//! ```
//!
//! `control` picks the source address (bits 0–1), advances virtual time by
//! 3 s (bit 2), calls `expire` (bit 3) and clears the collector (bit 4).
//! `size` sets the wire length within `1163..=1400`; `body` fills the rest of
//! the inner plaintext (zero-padded when the input ends).

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::{
    AEAD_TAG_LEN, KEY_LEN, MAX_HANDSHAKE_PAYLOAD, MAX_PART_ASSEMBLIES, XCHACHA_NONCE_LEN,
};
use alpha_core::obfs::WRAPPER_HEADER_LEN;
use alpha_core::{
    unwrap_handshake, InitAssembler, ObfsKey, PeerAddr, Resp2Collector, UnwrappedHandshake,
    MIN_WRAPPED_HANDSHAKE_LEN,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use libfuzzer_sys::fuzz_target;

/// `local_index` of the initiator's pending handshake: only Resp2 parts with
/// this `msg_id` reach the collector, as in the endpoint.
const PENDING_INDEX: u32 = 0x0403_0201;

const MAX_RECORDS: usize = 64;

fuzz_target!(|data: &[u8]| {
    let obfs_key = ObfsKey::from_bytes([0x55u8; KEY_LEN]);
    let cipher = XChaCha20Poly1305::new(obfs_key.as_bytes().into());
    let nonce = [0x24u8; XCHACHA_NONCE_LEN];
    let sock: SocketAddr = "192.0.2.1:51820".parse().expect("valid address");
    let addrs = [
        PeerAddr::Udp(sock),
        PeerAddr::Https(sock),
        PeerAddr::Udp("192.0.2.1:40000".parse().expect("valid address")),
        PeerAddr::Udp("[2001:db8::1]:51820".parse().expect("valid address")),
    ];

    let mut assembler = InitAssembler::new();
    let mut collector = Resp2Collector::default();
    let mut now = Duration::ZERO;

    // Raw bytes as a packet from the network.
    feed(
        &obfs_key,
        data,
        addrs[0],
        now,
        &mut assembler,
        &mut collector,
    );

    // Records sealed under the known key.
    let span = MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_HANDSHAKE_LEN + 1;
    let mut rest = data;
    for _ in 0..MAX_RECORDS {
        let Some((header, body)) = rest.split_first_chunk::<5>() else {
            break;
        };
        let [msg_type, len_lo, len_hi, control, size] = *header;
        let wire_len = MIN_WRAPPED_HANDSHAKE_LEN + usize::from(size) % span;
        let inner_len = wire_len - XCHACHA_NONCE_LEN - AEAD_TAG_LEN;
        let body_len = inner_len - WRAPPER_HEADER_LEN;
        let take = body.len().min(body_len);

        let mut inner = Vec::with_capacity(inner_len);
        inner.extend_from_slice(&[msg_type, len_lo, len_hi]);
        inner.extend_from_slice(&body[..take]);
        inner.resize(inner_len, 0);
        rest = &body[take..];

        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &[], &mut inner)
            .expect("encryption of a short buffer succeeds");
        let mut packet = nonce.to_vec();
        packet.extend_from_slice(&inner);
        packet.extend_from_slice(tag.as_slice());

        if control & 0x04 != 0 {
            now += Duration::from_secs(3);
        }
        if control & 0x08 != 0 {
            assembler.expire(now);
        }
        if control & 0x10 != 0 {
            collector.clear();
        }
        let addr = addrs[usize::from(control & 0x03)];
        feed(
            &obfs_key,
            &packet,
            addr,
            now,
            &mut assembler,
            &mut collector,
        );
    }
});

/// Unwraps `packet` and hands any part to the assembler or the collector,
/// checking the invariants listed in the module comment.
fn feed(
    obfs_key: &ObfsKey,
    packet: &[u8],
    addr: PeerAddr,
    now: Duration,
    assembler: &mut InitAssembler,
    collector: &mut Resp2Collector,
) {
    let Ok(unwrapped) = unwrap_handshake(obfs_key, packet) else {
        return;
    };
    assert!((MIN_WRAPPED_HANDSHAKE_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&packet.len()));
    match unwrapped {
        UnwrappedHandshake::Init2Part {
            msg_id,
            second,
            chunk,
        } => {
            if !second {
                assert_eq!(chunk[..4], msg_id.to_le_bytes());
            }
            if let Some(full) = assembler.insert(now, addr, msg_id, second, chunk) {
                assert_eq!(full[..4], msg_id.to_le_bytes());
            }
            assert!(assembler.len() <= MAX_PART_ASSEMBLIES);
            assert_eq!(assembler.is_empty(), assembler.next_deadline().is_none());
        }
        UnwrappedHandshake::Resp2Part {
            msg_id,
            second,
            chunk,
        } => {
            if !second {
                assert_eq!(chunk[4..8], msg_id.to_le_bytes());
            }
            if msg_id == PENDING_INDEX {
                if let Some(full) = collector.insert(second, chunk) {
                    assert_eq!(full[4..8], PENDING_INDEX.to_le_bytes());
                }
            }
        }
        UnwrappedHandshake::Init(_) | UnwrappedHandshake::Resp(_) => {}
    }
}
