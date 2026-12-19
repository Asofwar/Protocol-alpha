//! Data packet padding modes (`SPEC.md` v0.1.1, §6.4, §8.1).
//!
//! In every mode the inner frame (`len (2) || ip_packet || padding`) is bounded
//! by `tun_mtu + 2` bytes. Empty keepalive packets are padded by the same rules.

use rand_core::CryptoRngCore;

use crate::constants::{INNER_LEN_PREFIX_LEN, PAD_BUCKET, PAD_RANDOM_MAX};
use crate::obfs::uniform_usize_inclusive;
use crate::AlphaError;

/// Padding strategy for outgoing data packets (`SPEC.md` §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingMode {
    /// No padding added.
    None,
    /// Round the inner frame length up to a multiple of `bucket` bytes.
    Bucket(usize),
    /// Add a uniformly random number of bytes in `0..=max_pad`.
    Random(usize),
}

impl Default for PaddingMode {
    /// Default mode from `SPEC.md` §6.4: `bucket` with `PAD_BUCKET` (128 bytes).
    fn default() -> Self {
        Self::Bucket(PAD_BUCKET)
    }
}

impl PaddingMode {
    /// Default random padding mode from `SPEC.md` §6.4 (`0..=PAD_RANDOM_MAX`).
    #[must_use]
    pub const fn default_random() -> Self {
        Self::Random(PAD_RANDOM_MAX)
    }
}

/// Computes the number of padding bytes to append to an inner frame for an IP
/// packet of length `ip_packet_len` (`0` for keepalive).
///
/// Guarantees that `2 + ip_packet_len + padding_len <= tun_mtu + 2`.
pub fn compute_padding_len(
    ip_packet_len: usize,
    mode: PaddingMode,
    tun_mtu: u16,
    rng: &mut impl CryptoRngCore,
) -> Result<usize, AlphaError> {
    let max_frame = usize::from(tun_mtu)
        .checked_add(INNER_LEN_PREFIX_LEN)
        .ok_or(AlphaError::PacketTooLong)?;
    let base_frame = INNER_LEN_PREFIX_LEN
        .checked_add(ip_packet_len)
        .ok_or(AlphaError::PacketTooLong)?;
    if base_frame > max_frame {
        return Err(AlphaError::PacketTooLong);
    }

    let max_allowed_pad = max_frame - base_frame;
    let pad = match mode {
        PaddingMode::None => 0,
        PaddingMode::Bucket(bucket) => {
            if bucket == 0 {
                0
            } else {
                let rem = base_frame % bucket;
                let needed = if rem == 0 { 0 } else { bucket - rem };
                needed.min(max_allowed_pad)
            }
        }
        PaddingMode::Random(max_pad) => {
            let bound = max_pad.min(max_allowed_pad);
            uniform_usize_inclusive(bound, rng)
        }
    };

    Ok(pad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::DEFAULT_TUN_MTU;
    use rand_core::{CryptoRng, RngCore};

    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

    #[test]
    fn default_padding_is_bucket_128() {
        assert_eq!(PaddingMode::default(), PaddingMode::Bucket(128));
    }

    #[test]
    fn none_mode_returns_zero() {
        let mut rng = TestRng(1);
        assert_eq!(
            compute_padding_len(100, PaddingMode::None, DEFAULT_TUN_MTU, &mut rng).unwrap(),
            0
        );
    }

    #[test]
    fn bucket_mode_rounds_and_clamps_to_mtu() {
        let mut rng = TestRng(2);
        // Keepalive: base = 2 -> target 128 -> pad 126.
        assert_eq!(
            compute_padding_len(0, PaddingMode::default(), DEFAULT_TUN_MTU, &mut rng).unwrap(),
            126
        );
        // Exact multiple: base = 128 -> pad 0.
        assert_eq!(
            compute_padding_len(126, PaddingMode::default(), DEFAULT_TUN_MTU, &mut rng).unwrap(),
            0
        );
        // Near MTU: base = 1380 -> max_frame = 1382 -> pad clamped to 2.
        assert_eq!(
            compute_padding_len(1378, PaddingMode::default(), DEFAULT_TUN_MTU, &mut rng).unwrap(),
            2
        );
    }

    #[test]
    fn random_mode_stays_within_bounds() {
        let mut rng = TestRng(3);
        for _ in 0..200 {
            let pad = compute_padding_len(
                100,
                PaddingMode::default_random(),
                DEFAULT_TUN_MTU,
                &mut rng,
            )
            .unwrap();
            assert!(pad <= PAD_RANDOM_MAX);

            let clamped = compute_padding_len(
                usize::from(DEFAULT_TUN_MTU) - 5,
                PaddingMode::default_random(),
                DEFAULT_TUN_MTU,
                &mut rng,
            )
            .unwrap();
            assert!(clamped <= 5);
        }
    }

    #[test]
    fn oversized_ip_packet_rejected() {
        let mut rng = TestRng(4);
        assert_eq!(
            compute_padding_len(
                usize::from(DEFAULT_TUN_MTU) + 1,
                PaddingMode::None,
                DEFAULT_TUN_MTU,
                &mut rng
            ),
            Err(AlphaError::PacketTooLong)
        );
    }
}
