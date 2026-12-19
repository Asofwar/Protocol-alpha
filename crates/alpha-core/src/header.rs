//! Data packet header protection (`SPEC.md` v0.1.1, §6.3, §9 #4).
//!
//! Follows the QUIC ChaCha20 header protection construction (RFC 9001 §5.4.4),
//! masking all 12 bytes of `receiver_index || counter`:
//!
//! ```text
//! sample = packet[12..28]
//! mask   = ChaCha20(key = hp, counter = u32_le(sample[0..4]), nonce = sample[4..16])[0..12]
//! masked_header = header XOR mask
//! ```
//!
//! Uses [`ChaChaCore`] directly to generate a single 64-byte keystream block at
//! the requested 32-bit block counter. This avoids a `StreamCipherError` panic
//! in `chacha20` 0.9's `StreamCipher::apply_keystream` when `counter == u32::MAX`
//! (`remaining_blocks()` returns `Some(0)` even though block `u32::MAX` is valid).

use chacha20::cipher::consts::U10;
use chacha20::cipher::{
    Block, BlockSizeUser, KeyIvInit, StreamBackend, StreamCipherCore, StreamCipherSeekCore,
    StreamClosure,
};
use chacha20::ChaChaCore;

use crate::constants::{HEADER_SAMPLE_LEN, SESSION_INDEX_LEN};
use crate::data::DATA_HEADER_LEN;
use crate::{AlphaError, SessionKey};

const SAMPLE_END: usize = DATA_HEADER_LEN + HEADER_SAMPLE_LEN; // 28

/// Generates a single 64-byte ChaCha20 keystream block without checking
/// `remaining_blocks()`, so `counter == u32::MAX` succeeds without panicking.
struct SingleBlock<'a>(&'a mut Block<ChaChaCore<U10>>);

impl BlockSizeUser for SingleBlock<'_> {
    type BlockSize = <ChaChaCore<U10> as BlockSizeUser>::BlockSize;
}

impl StreamClosure for SingleBlock<'_> {
    fn call<B: StreamBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B) {
        backend.gen_ks_block(self.0);
    }
}

/// Computes the 12-byte header protection mask from a 16-byte ciphertext sample
/// (`SPEC.md` §6.3).
///
/// Handles every possible 32-bit block counter including `u32::MAX` without
/// panicking (`CLAUDE.md` §6.7).
pub fn compute_header_mask(
    hp_key: &SessionKey,
    sample: &[u8],
) -> Result<[u8; DATA_HEADER_LEN], AlphaError> {
    if sample.len() < HEADER_SAMPLE_LEN {
        return Err(AlphaError::PacketTooShort);
    }

    let counter_bytes: [u8; 4] = sample
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let nonce_bytes: [u8; 12] = sample
        .get(4..HEADER_SAMPLE_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;

    let counter = u32::from_le_bytes(counter_bytes);
    let mut core = ChaChaCore::<U10>::new(hp_key.as_bytes().into(), (&nonce_bytes).into());
    core.set_block_pos(counter);

    let mut block = Block::<ChaChaCore<U10>>::default();
    core.process_with_backend(SingleBlock(&mut block));

    let mut mask = [0u8; DATA_HEADER_LEN];
    mask.copy_from_slice(&block[..DATA_HEADER_LEN]);
    Ok(mask)
}

/// Applies the header protection mask in place to an encrypted data packet
/// (`SPEC.md` §6.3).
pub fn mask_header(hp_key: &SessionKey, packet: &mut [u8]) -> Result<(), AlphaError> {
    let sample = packet
        .get(DATA_HEADER_LEN..SAMPLE_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let mask = compute_header_mask(hp_key, sample)?;
    let header = packet
        .get_mut(..DATA_HEADER_LEN)
        .ok_or(AlphaError::PacketTooShort)?;
    for (h, m) in header.iter_mut().zip(mask.iter()) {
        *h ^= *m;
    }
    Ok(())
}

/// Removes the header protection mask from a packet without mutating it
/// (`SPEC.md` §6.3).
pub fn unmask_header(
    hp_key: &SessionKey,
    packet: &[u8],
) -> Result<[u8; DATA_HEADER_LEN], AlphaError> {
    let header = packet
        .get(..DATA_HEADER_LEN)
        .ok_or(AlphaError::PacketTooShort)?;
    let sample = packet
        .get(DATA_HEADER_LEN..SAMPLE_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let mask = compute_header_mask(hp_key, sample)?;

    let mut out = [0u8; DATA_HEADER_LEN];
    for ((o, h), m) in out.iter_mut().zip(header.iter()).zip(mask.iter()) {
        *o = *h ^ *m;
    }
    Ok(out)
}

/// Unmasks only `receiver_index` (first 4 bytes) for roaming session lookup
/// without verifying AEAD (`SPEC.md` §6.3, §9 #4).
pub fn peek_receiver_index(hp_key: &SessionKey, packet: &[u8]) -> Result<u32, AlphaError> {
    let unmasked = unmask_header(hp_key, packet)?;
    let idx_bytes: [u8; SESSION_INDEX_LEN] = unmasked
        .get(..SESSION_INDEX_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    Ok(u32::from_le_bytes(idx_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::KEY_LEN;

    #[test]
    fn mask_is_deterministic_and_involution() {
        let hp = SessionKey::from_bytes([0x42u8; KEY_LEN]);
        let original = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let mut pkt = [0u8; 30];
        pkt[..DATA_HEADER_LEN].copy_from_slice(&original);
        pkt[DATA_HEADER_LEN..SAMPLE_END].copy_from_slice(&[
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ]);

        // Reproduce with Python `cryptography`:
        // `Cipher(algorithms.ChaCha20(b"\x42"*32, bytes(range(0x10, 0x20))), None).encryptor().update(b"\x00"*12)`
        let expected_mask: [u8; DATA_HEADER_LEN] = [
            0x25, 0xc3, 0x13, 0xe5, 0xed, 0xb9, 0x54, 0x77, 0x59, 0x14, 0xf2, 0xb3,
        ];
        let expected_masked_header: [u8; DATA_HEADER_LEN] = [
            0x24, 0xc1, 0x10, 0xe1, 0xe8, 0xbf, 0x53, 0x7f, 0x50, 0x1e, 0xf9, 0xbf,
        ];
        assert_eq!(
            compute_header_mask(&hp, &pkt[DATA_HEADER_LEN..SAMPLE_END]).unwrap(),
            expected_mask
        );
        mask_header(&hp, &mut pkt).unwrap();
        assert_eq!(&pkt[..DATA_HEADER_LEN], &expected_masked_header);
        assert_eq!(peek_receiver_index(&hp, &pkt).unwrap(), 0x0403_0201);
        assert_eq!(unmask_header(&hp, &pkt).unwrap(), original);

        // Masking a second time with the same sample restores the original header.
        let mut second = pkt;
        mask_header(&hp, &mut second).unwrap();
        assert_eq!(&second[..DATA_HEADER_LEN], &original);
    }

    #[test]
    fn max_u32_counter_does_not_panic_and_matches_openssl() {
        let hp = SessionKey::from_bytes([0x42u8; KEY_LEN]);
        let sample: [u8; HEADER_SAMPLE_LEN] = [
            0xff, 0xff, 0xff, 0xff, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        // Reproduce with Python `cryptography`:
        // `Cipher(algorithms.ChaCha20(b"\x42"*32, b"\xff"*4 + bytes(range(0x14, 0x20))), None).encryptor().update(b"\x00"*12)`
        let expected_mask: [u8; DATA_HEADER_LEN] = [
            0xd5, 0x9a, 0x34, 0x11, 0x48, 0xfa, 0x65, 0x19, 0x9b, 0x2b, 0x60, 0x95,
        ];
        assert_eq!(compute_header_mask(&hp, &sample).unwrap(), expected_mask);

        let mut pkt = [0u8; 30];
        pkt[DATA_HEADER_LEN..SAMPLE_END].copy_from_slice(&sample);
        assert!(mask_header(&hp, &mut pkt).is_ok());
        assert_eq!(unmask_header(&hp, &pkt).unwrap(), [0u8; DATA_HEADER_LEN]);
    }

    #[test]
    fn negative_corrupted_sample_breaks_unmask() {
        let hp = SessionKey::from_bytes([0x42u8; KEY_LEN]);
        let mut pkt = [0xAAu8; 30];
        let original = [0x01u8; DATA_HEADER_LEN];
        pkt[..DATA_HEADER_LEN].copy_from_slice(&original);
        mask_header(&hp, &mut pkt).unwrap();
        pkt[DATA_HEADER_LEN] ^= 0x01;
        assert_ne!(unmask_header(&hp, &pkt).unwrap(), original);
    }

    #[test]
    fn negative_short_packet_rejected() {
        let hp = SessionKey::from_bytes([0x42u8; KEY_LEN]);
        assert_eq!(
            compute_header_mask(&hp, &[0u8; HEADER_SAMPLE_LEN - 1]),
            Err(AlphaError::PacketTooShort)
        );
        let mut short = [0u8; SAMPLE_END - 1];
        assert_eq!(
            mask_header(&hp, &mut short),
            Err(AlphaError::PacketTooShort)
        );
        assert_eq!(unmask_header(&hp, &short), Err(AlphaError::PacketTooShort));
        assert_eq!(
            peek_receiver_index(&hp, &short),
            Err(AlphaError::PacketTooShort)
        );
    }
}
