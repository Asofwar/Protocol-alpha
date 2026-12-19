#![no_main]

use alpha_core::constants::{KEY_LEN, SESSION_INDEX_LEN};
use alpha_core::{mask_header, Session, SessionKey, DATA_HEADER_LEN};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use libfuzzer_sys::fuzz_target;

// Fuzzes inner frame parsing past the AEAD and header-mask boundaries by
// encrypting arbitrary plaintext bytes with known session and hp keys.
fuzz_target!(|data: &[u8]| {
    let key = [0x11u8; KEY_LEN];
    let hp_key = SessionKey::from_bytes([0x33u8; KEY_LEN]);
    let local_index = 0xA1A2_A3A4u32;
    let counter = 0u64;

    let mut header = [0u8; DATA_HEADER_LEN];
    header[..SESSION_INDEX_LEN].copy_from_slice(&local_index.to_le_bytes());
    header[SESSION_INDEX_LEN..].copy_from_slice(&counter.to_le_bytes());

    let mut buf = data.to_vec();
    let cipher = ChaCha20Poly1305::new(key.as_slice().into());
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let Ok(tag) = cipher.encrypt_in_place_detached(nonce, &header, &mut buf) else {
        return;
    };

    let mut packet = Vec::with_capacity(header.len() + buf.len() + tag.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&buf);
    packet.extend_from_slice(tag.as_slice());
    let _ = mask_header(&hp_key, &mut packet);

    let mut session = Session::new(
        local_index,
        0x0102_0304,
        SessionKey::from_bytes([0x22; KEY_LEN]),
        SessionKey::from_bytes(key),
        SessionKey::from_bytes([0x44; KEY_LEN]),
        hp_key,
    );
    let mut out = Vec::new();
    let _ = session.decrypt_packet(&packet, &mut out);
});
