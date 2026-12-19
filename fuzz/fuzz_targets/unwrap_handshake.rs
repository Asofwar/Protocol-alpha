#![no_main]

use alpha_core::constants::KEY_LEN;
use alpha_core::{unwrap_handshake, ObfsKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let obfs_key = ObfsKey::from_bytes([0x55u8; KEY_LEN]);
    let _ = unwrap_handshake(&obfs_key, data);
});
