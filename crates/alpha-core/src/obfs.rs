//! Handshake message obfuscation wrapper (`SPEC.md` v0.1.1, §6.1–6.2).
//!
//! Wire format:
//!
//! ```text
//! inner  = type (1 byte) || msg_len (2 bytes, LE) || message || padding
//! packet = nonce (24 random bytes) || XChaCha20-Poly1305(obfs_key, nonce, inner, aad = "")
//! ```
//!
//! Padding length is chosen so that the resulting UDP payload length is
//! uniformly distributed between the minimum length for that message type
//! (`1339` for Init, `1187` for Resp) and `MAX_HANDSHAKE_PAYLOAD` (`1400`).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use rand_core::CryptoRngCore;
use zeroize::Zeroize;

use crate::constants::{
    AEAD_TAG_LEN, INIT_LEN, MAX_HANDSHAKE_PAYLOAD, RESP_LEN, XCHACHA_NONCE_LEN,
};
use crate::{AlphaError, ObfsKey};

pub use crate::kdf::derive_obfs_key;

/// Inner message type byte for handshake `Init` (`SPEC.md` §6.2).
pub const MSG_TYPE_INIT: u8 = 0x01;

/// Inner message type byte for handshake `Resp` (`SPEC.md` §6.2).
pub const MSG_TYPE_RESP: u8 = 0x02;

/// Length of the inner wrapper header: `type (1) + msg_len (2)`.
pub const WRAPPER_HEADER_LEN: usize = 3;

/// Minimum wire length of a wrapped `Init` message (`24 + 3 + 1296 + 16 = 1339`).
pub const MIN_WRAPPED_INIT_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + INIT_LEN + AEAD_TAG_LEN;

/// Minimum wire length of a wrapped `Resp` message (`24 + 3 + 1144 + 16 = 1187`).
pub const MIN_WRAPPED_RESP_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + RESP_LEN + AEAD_TAG_LEN;

/// Decrypted handshake message extracted from an obfuscation wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnwrappedHandshake {
    /// Decrypted `Init` message (`1296` bytes).
    Init(Box<[u8; INIT_LEN]>),
    /// Decrypted `Resp` message (`1144` bytes).
    Resp(Box<[u8; RESP_LEN]>),
}

/// Wraps an `Init` or `Resp` message with XChaCha20-Poly1305 and uniform random
/// padding up to `MAX_HANDSHAKE_PAYLOAD` (`SPEC.md` §6.2).
///
/// Production callers must pass `OsRng` as `rng` (`CLAUDE.md` §6.10).
pub fn wrap_handshake(
    obfs_key: &ObfsKey,
    msg_type: u8,
    message: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, AlphaError> {
    let expected_len = expected_message_len(msg_type)?;
    if message.len() != expected_len {
        return Err(AlphaError::InvalidFrame);
    }

    let min_udp_len = XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + expected_len + AEAD_TAG_LEN;
    let max_pad = MAX_HANDSHAKE_PAYLOAD
        .checked_sub(min_udp_len)
        .ok_or(AlphaError::PacketTooLong)?;
    let pad_len = uniform_usize_inclusive(max_pad, &mut *rng);

    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    wrap_handshake_with_nonce_and_padding(obfs_key, msg_type, message, &nonce_bytes, pad_len)
}

/// Wraps a handshake message with an explicit nonce and padding length.
///
/// Restricted to crate-internal use so external callers cannot reuse nonces
/// (`CLAUDE.md` §6.10).
pub(crate) fn wrap_handshake_with_nonce_and_padding(
    obfs_key: &ObfsKey,
    msg_type: u8,
    message: &[u8],
    nonce_bytes: &[u8; XCHACHA_NONCE_LEN],
    pad_len: usize,
) -> Result<Vec<u8>, AlphaError> {
    let expected_len = expected_message_len(msg_type)?;
    if message.len() != expected_len {
        return Err(AlphaError::InvalidFrame);
    }

    let inner_len = WRAPPER_HEADER_LEN
        .checked_add(expected_len)
        .and_then(|n| n.checked_add(pad_len))
        .ok_or(AlphaError::PacketTooLong)?;
    let total_len = XCHACHA_NONCE_LEN
        .checked_add(inner_len)
        .and_then(|n| n.checked_add(AEAD_TAG_LEN))
        .ok_or(AlphaError::PacketTooLong)?;
    if total_len > MAX_HANDSHAKE_PAYLOAD {
        return Err(AlphaError::PacketTooLong);
    }

    let msg_len_u16 = u16::try_from(expected_len).map_err(|_| AlphaError::InvalidFrame)?;
    let mut buffer = Vec::with_capacity(inner_len);
    buffer.push(msg_type);
    buffer.extend_from_slice(&msg_len_u16.to_le_bytes());
    buffer.extend_from_slice(message);
    buffer.resize(inner_len, 0u8);

    let cipher = XChaCha20Poly1305::new(obfs_key.as_bytes().into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &[], &mut buffer)
        .map_err(|_| {
            buffer.zeroize();
            AlphaError::AuthenticationFailed
        })?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&buffer);
    out.extend_from_slice(tag.as_slice());
    buffer.zeroize();
    Ok(out)
}

/// Removes the XChaCha20-Poly1305 wrapper and validates `type` and `msg_len`
/// (`SPEC.md` §6.2, §6.5).
///
/// Never panics on hostile input (`CLAUDE.md` §6.7).
pub fn unwrap_handshake(
    obfs_key: &ObfsKey,
    packet: &[u8],
) -> Result<UnwrappedHandshake, AlphaError> {
    if packet.len() < MIN_WRAPPED_RESP_LEN {
        return Err(AlphaError::PacketTooShort);
    }
    if packet.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(AlphaError::PacketTooLong);
    }

    let nonce_bytes = packet
        .get(..XCHACHA_NONCE_LEN)
        .ok_or(AlphaError::PacketTooShort)?;
    let body = packet
        .get(XCHACHA_NONCE_LEN..)
        .ok_or(AlphaError::PacketTooShort)?;
    let ct_len = body
        .len()
        .checked_sub(AEAD_TAG_LEN)
        .ok_or(AlphaError::PacketTooShort)?;
    let ciphertext = body.get(..ct_len).ok_or(AlphaError::PacketTooShort)?;
    let tag_bytes = body.get(ct_len..).ok_or(AlphaError::PacketTooShort)?;

    let mut plaintext = ciphertext.to_vec();
    let cipher = XChaCha20Poly1305::new(obfs_key.as_bytes().into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let tag = Tag::from_slice(tag_bytes);
    if cipher
        .decrypt_in_place_detached(nonce, &[], &mut plaintext, tag)
        .is_err()
    {
        plaintext.zeroize();
        return Err(AlphaError::AuthenticationFailed);
    }

    let result = parse_inner_wrapper(&plaintext);
    plaintext.zeroize();
    result
}

fn parse_inner_wrapper(plaintext: &[u8]) -> Result<UnwrappedHandshake, AlphaError> {
    let &msg_type = plaintext.first().ok_or(AlphaError::InvalidFrame)?;
    let len_bytes: [u8; 2] = plaintext
        .get(1..WRAPPER_HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::InvalidFrame)?;
    let msg_len = usize::from(u16::from_le_bytes(len_bytes));

    let expected_len = expected_message_len(msg_type)?;
    if msg_len != expected_len {
        return Err(AlphaError::InvalidFrame);
    }

    let end = WRAPPER_HEADER_LEN
        .checked_add(msg_len)
        .ok_or(AlphaError::InvalidFrame)?;
    let msg_slice = plaintext
        .get(WRAPPER_HEADER_LEN..end)
        .ok_or(AlphaError::InvalidFrame)?;

    match msg_type {
        MSG_TYPE_INIT => {
            let mut arr = Box::new([0u8; INIT_LEN]);
            arr.copy_from_slice(msg_slice);
            Ok(UnwrappedHandshake::Init(arr))
        }
        MSG_TYPE_RESP => {
            let mut arr = Box::new([0u8; RESP_LEN]);
            arr.copy_from_slice(msg_slice);
            Ok(UnwrappedHandshake::Resp(arr))
        }
        _ => Err(AlphaError::InvalidMessageType),
    }
}

fn expected_message_len(msg_type: u8) -> Result<usize, AlphaError> {
    match msg_type {
        MSG_TYPE_INIT => Ok(INIT_LEN),
        MSG_TYPE_RESP => Ok(RESP_LEN),
        _ => Err(AlphaError::InvalidMessageType),
    }
}

/// Returns a uniformly distributed integer in `0..=max_inclusive` using
/// rejection sampling to avoid modulo bias.
pub(crate) fn uniform_usize_inclusive(max_inclusive: usize, rng: &mut impl CryptoRngCore) -> usize {
    if max_inclusive == 0 {
        return 0;
    }
    let range = (max_inclusive as u64).saturating_add(1);
    let zone = u64::MAX - (u64::MAX % range);
    loop {
        let candidate = rng.next_u64();
        if candidate < zone {
            return (candidate % range) as usize;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::KEY_LEN;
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
    fn wrapped_min_lengths_match_spec() {
        assert_eq!(MIN_WRAPPED_INIT_LEN, 1339);
        assert_eq!(MIN_WRAPPED_RESP_LEN, 1187);
    }

    #[test]
    fn wrap_and_unwrap_init_and_resp() {
        let obfs_key = derive_obfs_key(&[0x55u8; KEY_LEN]);
        let mut rng = TestRng(42);

        let init = [0xAAu8; INIT_LEN];
        let wrapped_init = wrap_handshake(&obfs_key, MSG_TYPE_INIT, &init, &mut rng).unwrap();
        assert!((MIN_WRAPPED_INIT_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wrapped_init.len()));
        match unwrap_handshake(&obfs_key, &wrapped_init).unwrap() {
            UnwrappedHandshake::Init(got) => assert_eq!(*got, init),
            UnwrappedHandshake::Resp(_) => panic!("expected Init"),
        }

        let resp = [0xBBu8; RESP_LEN];
        let wrapped_resp = wrap_handshake(&obfs_key, MSG_TYPE_RESP, &resp, &mut rng).unwrap();
        assert!((MIN_WRAPPED_RESP_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wrapped_resp.len()));
        match unwrap_handshake(&obfs_key, &wrapped_resp).unwrap() {
            UnwrappedHandshake::Resp(got) => assert_eq!(*got, resp),
            UnwrappedHandshake::Init(_) => panic!("expected Resp"),
        }
    }

    #[test]
    fn deterministic_wrapper_test_vector() {
        let obfs_key = ObfsKey::from_bytes([0x33u8; KEY_LEN]);
        let nonce = [0x77u8; XCHACHA_NONCE_LEN];
        let resp = [0x42u8; RESP_LEN];

        let wrapped =
            wrap_handshake_with_nonce_and_padding(&obfs_key, MSG_TYPE_RESP, &resp, &nonce, 13)
                .unwrap();
        assert_eq!(wrapped.len(), MIN_WRAPPED_RESP_LEN + 13);
        assert_eq!(&wrapped[..XCHACHA_NONCE_LEN], &nonce);

        // Independently computed with HChaCha20 + OpenSSL/Python `cryptography`
        // ChaCha20Poly1305: key = [0x33; 32], nonce = [0x77; 24],
        // inner = [0x02] || LE(1144u16) || [0x42; 1144] || [0x00; 13], aad = "".
        let expected_ct_first16: [u8; 16] = [
            0x90, 0xad, 0x72, 0xa3, 0x42, 0xb5, 0x55, 0xde, 0xb9, 0x99, 0x17, 0x64, 0xdc, 0xa2,
            0x7a, 0x2b,
        ];
        let expected_tag: [u8; AEAD_TAG_LEN] = [
            0xf9, 0x83, 0xd8, 0x53, 0xb4, 0x4b, 0x0d, 0x6e, 0x9b, 0x44, 0x65, 0x12, 0x4f, 0x5a,
            0x7d, 0x27,
        ];
        assert_eq!(
            &wrapped[XCHACHA_NONCE_LEN..XCHACHA_NONCE_LEN + 16],
            &expected_ct_first16
        );
        assert_eq!(&wrapped[wrapped.len() - AEAD_TAG_LEN..], &expected_tag);

        match unwrap_handshake(&obfs_key, &wrapped).unwrap() {
            UnwrappedHandshake::Resp(got) => assert_eq!(*got, resp),
            UnwrappedHandshake::Init(_) => panic!("expected Resp"),
        }
    }

    #[test]
    fn length_distribution_covers_valid_range() {
        let obfs_key = ObfsKey::from_bytes([0x11u8; KEY_LEN]);
        let mut rng = TestRng(99);
        let init = [0u8; INIT_LEN];
        let resp = [0u8; RESP_LEN];

        let samples = 4000usize;
        let mut init_counts = vec![0usize; MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_INIT_LEN + 1];
        let mut resp_counts = vec![0usize; MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_RESP_LEN + 1];
        let mut resp_in_init_range = 0usize;

        for _ in 0..samples {
            let wi = wrap_handshake(&obfs_key, MSG_TYPE_INIT, &init, &mut rng).unwrap();
            assert!((MIN_WRAPPED_INIT_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wi.len()));
            init_counts[wi.len() - MIN_WRAPPED_INIT_LEN] += 1;

            let wr = wrap_handshake(&obfs_key, MSG_TYPE_RESP, &resp, &mut rng).unwrap();
            assert!((MIN_WRAPPED_RESP_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wr.len()));
            resp_counts[wr.len() - MIN_WRAPPED_RESP_LEN] += 1;
            if wr.len() >= MIN_WRAPPED_INIT_LEN {
                resp_in_init_range += 1;
            }
        }

        // Both edges of both ranges must be observed.
        assert!(init_counts[0] > 0 && *init_counts.last().unwrap() > 0);
        assert!(resp_counts[0] > 0 && *resp_counts.last().unwrap() > 0);
        // Every length in the overlapping [1339..=1400] range must be hit for Init and Resp.
        assert!(init_counts.iter().all(|&c| c > 0));
        let overlap_start = MIN_WRAPPED_INIT_LEN - MIN_WRAPPED_RESP_LEN;
        assert!(resp_counts[overlap_start..].iter().all(|&c| c > 0));
        // Theoretical fraction of Resp >= 1339 is 62 / 214 ≈ 0.2897.
        let fraction = resp_in_init_range as f64 / samples as f64;
        assert!(
            (0.25..=0.33).contains(&fraction),
            "unexpected overlap fraction: {fraction}"
        );
    }

    #[test]
    fn negative_wrong_key_unknown_type_bad_len_truncated() {
        let obfs_key = ObfsKey::from_bytes([0x22u8; KEY_LEN]);
        let wrong_key = ObfsKey::from_bytes([0x99u8; KEY_LEN]);
        let nonce = [0x01u8; XCHACHA_NONCE_LEN];
        let resp = [0x02u8; RESP_LEN];

        let wrapped =
            wrap_handshake_with_nonce_and_padding(&obfs_key, MSG_TYPE_RESP, &resp, &nonce, 0)
                .unwrap();
        assert_eq!(
            unwrap_handshake(&wrong_key, &wrapped),
            Err(AlphaError::AuthenticationFailed)
        );

        // Truncated and oversized packets.
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; MIN_WRAPPED_RESP_LEN - 1]),
            Err(AlphaError::PacketTooShort)
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; MAX_HANDSHAKE_PAYLOAD + 1]),
            Err(AlphaError::PacketTooLong)
        );

        // Unknown message type inside valid AEAD wrapper.
        let mut bad_inner = vec![0x99u8];
        bad_inner.extend_from_slice(&(RESP_LEN as u16).to_le_bytes());
        bad_inner.extend_from_slice(&resp);
        let cipher = XChaCha20Poly1305::new(obfs_key.as_bytes().into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &[], &mut bad_inner)
            .unwrap();
        let mut bad_pkt = nonce.to_vec();
        bad_pkt.extend_from_slice(&bad_inner);
        bad_pkt.extend_from_slice(tag.as_slice());
        assert_eq!(
            unwrap_handshake(&obfs_key, &bad_pkt),
            Err(AlphaError::InvalidMessageType)
        );

        // Valid type with mismatched msg_len inside valid AEAD wrapper.
        let mut bad_len_inner = vec![MSG_TYPE_RESP];
        bad_len_inner.extend_from_slice(&((RESP_LEN - 1) as u16).to_le_bytes());
        bad_len_inner.extend_from_slice(&resp);
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &[], &mut bad_len_inner)
            .unwrap();
        let mut bad_len_pkt = nonce.to_vec();
        bad_len_pkt.extend_from_slice(&bad_len_inner);
        bad_len_pkt.extend_from_slice(tag.as_slice());
        assert_eq!(
            unwrap_handshake(&obfs_key, &bad_len_pkt),
            Err(AlphaError::InvalidFrame)
        );
    }
}
