#![no_main]

use alpha_core::constants::X25519_KEY_LEN;
use alpha_core::{Initiator, StaticKeyPair, Tai64n};
use libfuzzer_sys::fuzz_target;
use rand_core::{CryptoRng, RngCore};

struct FixedRng(u8);

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        u32::from(self.0)
    }
    fn next_u64(&mut self) -> u64 {
        u64::from(self.0)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

fuzz_target!(|data: &[u8]| {
    let initiator_key = StaticKeyPair::from_secret_bytes([0x11u8; X25519_KEY_LEN]);
    let responder_key = StaticKeyPair::from_secret_bytes([0x22u8; X25519_KEY_LEN]);
    let now = Tai64n::from_unix(1_700_000_000, 0).expect("valid constant timestamp");
    let mut rng = FixedRng(1);
    let Ok((state, _)) = Initiator::initiate(
        &initiator_key,
        responder_key.public_bytes(),
        None,
        0x1122_3344,
        now,
        &mut rng,
    ) else {
        return;
    };
    let _ = state.complete(&initiator_key, data);
});
