#![no_main]

use alpha_core::constants::KEY_LEN;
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
});
