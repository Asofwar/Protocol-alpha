#![no_main]

use alpha_core::constants::KEY_LEN;
use alpha_core::data::DATA_HEADER_LEN;
use alpha_core::{parse_header, Session, SessionKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Exercise header parser directly on arbitrary bytes.
    let _ = parse_header(data);

    // Exercise masked data packet decryption and inner frame parsing on arbitrary bytes.
    let mut session = Session::new(
        0xA1A2_A3A4,
        0x0102_0304,
        SessionKey::from_bytes([0x22; KEY_LEN]),
        SessionKey::from_bytes([0x11; KEY_LEN]),
        SessionKey::from_bytes([0x44; KEY_LEN]),
        SessionKey::from_bytes([0x33; KEY_LEN]),
    );
    let _ = session.matches_receiver_index(data);
    let mut out = Vec::new();
    let _ = session.decrypt_packet(data, &mut out);

    // Exercise the split lookup/open path used by the multi-threaded data
    // plane: the header found during lookup and a header taken from the
    // input itself (any 12 bytes, as a foreign or forged header) must never
    // open a packet without a valid tag, and must never panic.
    let recv = session.recv_cipher();
    if let Some(header) = recv.unmasked_header(data) {
        let _ = recv.open_with_header(&header, data, &mut out);
    }
    if let Some(forged) = data.get(..DATA_HEADER_LEN) {
        let mut header = [0u8; DATA_HEADER_LEN];
        header.copy_from_slice(forged);
        let rest = data.get(DATA_HEADER_LEN..).unwrap_or_default();
        assert!(recv.open_with_header(&header, rest, &mut out).is_err());
        assert!(out.is_empty());
    }
});
