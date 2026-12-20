#![no_main]

use alpha_core::constants::{HANDSHAKE_CLOCK_SKEW_SECS, X25519_KEY_LEN};
use alpha_core::{respond, PeerHandshakeState, StaticKeyPair, Tai64n};
use libfuzzer_sys::fuzz_target;
use rand_core::{CryptoRng, RngCore};

struct ZeroRng;

impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroRng {}

fuzz_target!(|data: &[u8]| {
    let responder_key = StaticKeyPair::from_secret_bytes([0x22u8; X25519_KEY_LEN]);
    let now = Tai64n::from_unix(1_700_000_000, 0).expect("valid constant timestamp");
    let mut rng = ZeroRng;
    let _ = respond(
        &responder_key,
        data,
        0x1122_3344,
        now,
        HANDSHAKE_CLOCK_SKEW_SECS,
        &mut rng,
        |_| {
            Some(PeerHandshakeState {
                psk: None,
                last_timestamp: None,
                pq_public_key: None,
            })
        },
    );
});
