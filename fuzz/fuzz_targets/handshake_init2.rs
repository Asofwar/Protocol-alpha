#![no_main]

use alpha_core::constants::{HANDSHAKE_CLOCK_SKEW_SECS, ML_KEM_SEED_LEN, X25519_KEY_LEN};
use alpha_core::{respond2, PeerHandshakeState, PqSeed, PqStaticKeyPair, StaticKeyPair, Tai64n};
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

// Responder-side parsing of Init2 (`SPEC.md` §4.7.2), the v0.2 counterpart of
// `handshake_init`.
fuzz_target!(|data: &[u8]| {
    let responder_key = StaticKeyPair::from_secret_bytes([0x22u8; X25519_KEY_LEN]);
    let responder_pq = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x44u8; ML_KEM_SEED_LEN]));
    let peer_pq = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x33u8; ML_KEM_SEED_LEN]));
    let now = Tai64n::from_unix(1_700_000_000, 0).expect("valid constant timestamp");
    let mut rng = ZeroRng;
    let _ = respond2(
        &responder_key,
        &responder_pq,
        data,
        0x1122_3344,
        now,
        HANDSHAKE_CLOCK_SKEW_SECS,
        &mut rng,
        |_| {
            Some(PeerHandshakeState {
                psk: None,
                last_timestamp: None,
                pq_public_key: Some(peer_pq.public_key().clone()),
            })
        },
    );
});
