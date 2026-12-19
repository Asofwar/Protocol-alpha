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

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;

use crate::constants::{HEADER_SAMPLE_LEN, SESSION_INDEX_LEN};
use crate::data::DATA_HEADER_LEN;
use crate::{AlphaError, SessionKey};

const SAMPLE_END: usize = DATA_HEADER_LEN + HEADER_SAMPLE_LEN; // 28

/// Computes the 12-byte header protection mask from a 16-byte ciphertext sample
/// (`SPEC.md` §6.3).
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
    let mut cipher = ChaCha20::new(hp_key.as_bytes().into(), (&nonce_bytes).into());
    // RFC 8439 ChaCha20 blocks are 64 bytes; seeking sets the 32-bit block counter.
    cipher.seek(u64::from(counter) * 64);

    let mut mask = [0u8; DATA_HEADER_LEN];
    cipher.apply_keystream(&mut mask);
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

        // Independently computed with OpenSSL/Python `cryptography` ChaCha20:
        // key = [0x42; 32], sample = [0x10..=0x1f] (counter LE || 12-byte nonce),
        // original = [0x01..=0x0c].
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
