//! Handshake message obfuscation wrapper (`SPEC.md` v0.2.0, §6.1–6.2.1).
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
//! (`1339` for Init, `1187` for Resp, `1239` for an Init2 part, `1163` for a
//! Resp2 part) and `MAX_HANDSHAKE_PAYLOAD` (`1400`).
//!
//! Init2 and Resp2 of handshake v0.2 do not fit into one packet and are always
//! sent as exactly two parts, each wrapped on its own with
//! `message = msg_id (4 bytes, LE) || chunk` (`SPEC.md` §6.2.1). Reassembly
//! lives in [`crate::assembly`].

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use rand_core::CryptoRngCore;
use zeroize::Zeroize;

use crate::constants::{
    AEAD_TAG_LEN, INIT2_CHUNK_LEN, INIT2_LEN, INIT2_PART_LEN, INIT_LEN, MAX_HANDSHAKE_PAYLOAD,
    PART_MSG_ID_LEN, RESP2_CHUNK_LEN, RESP2_LEN, RESP2_PART_LEN, RESP_LEN, SESSION_INDEX_LEN,
    XCHACHA_NONCE_LEN,
};
use crate::{AlphaError, ObfsKey};

pub use crate::kdf::derive_obfs_key;

/// Inner message type byte for handshake `Init` (`SPEC.md` §6.2).
pub const MSG_TYPE_INIT: u8 = 0x01;

/// Inner message type byte for handshake `Resp` (`SPEC.md` §6.2).
pub const MSG_TYPE_RESP: u8 = 0x02;

/// Inner message type byte for the first part of an `Init2` (`SPEC.md` §6.2, §6.2.1).
pub const MSG_TYPE_INIT2_PART1: u8 = 0x03;

/// Inner message type byte for the second part of an `Init2` (`SPEC.md` §6.2, §6.2.1).
pub const MSG_TYPE_INIT2_PART2: u8 = 0x04;

/// Inner message type byte for the first part of a `Resp2` (`SPEC.md` §6.2, §6.2.1).
pub const MSG_TYPE_RESP2_PART1: u8 = 0x05;

/// Inner message type byte for the second part of a `Resp2` (`SPEC.md` §6.2, §6.2.1).
pub const MSG_TYPE_RESP2_PART2: u8 = 0x06;

/// Length of the inner wrapper header: `type (1) + msg_len (2)`.
pub const WRAPPER_HEADER_LEN: usize = 3;

/// Minimum wire length of a wrapped `Init` message (`24 + 3 + 1296 + 16 = 1339`).
pub const MIN_WRAPPED_INIT_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + INIT_LEN + AEAD_TAG_LEN;

/// Minimum wire length of a wrapped `Resp` message (`24 + 3 + 1144 + 16 = 1187`).
pub const MIN_WRAPPED_RESP_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + RESP_LEN + AEAD_TAG_LEN;

/// Minimum wire length of a wrapped `Init2` part (`24 + 3 + 1196 + 16 = 1239`,
/// `SPEC.md` §6.2, §7).
pub const MIN_WRAPPED_INIT2_PART_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + INIT2_PART_LEN + AEAD_TAG_LEN;

/// Minimum wire length of a wrapped `Resp2` part (`24 + 3 + 1120 + 16 = 1163`,
/// `SPEC.md` §6.2, §7).
pub const MIN_WRAPPED_RESP2_PART_LEN: usize =
    XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + RESP2_PART_LEN + AEAD_TAG_LEN;

/// Smallest wire length of any wrapped handshake packet (`1163`). Shorter
/// packets are never handshake wrappers (`SPEC.md` §6.5, step 3).
pub const MIN_WRAPPED_HANDSHAKE_LEN: usize = min_len(
    min_len(MIN_WRAPPED_INIT_LEN, MIN_WRAPPED_RESP_LEN),
    min_len(MIN_WRAPPED_INIT2_PART_LEN, MIN_WRAPPED_RESP2_PART_LEN),
);

/// Offset of the initiator's `sender_index` inside `Init2`, which is the
/// `msg_id` of both its parts (`SPEC.md` §4.7.2, §6.2.1).
const INIT2_MSG_ID_OFFSET: usize = 0;

/// Offset of `receiver_index` (the initiator's `sender_index`) inside
/// `Resp2`, which is the `msg_id` of both its parts (`SPEC.md` §4.7.3, §6.2.1).
const RESP2_MSG_ID_OFFSET: usize = SESSION_INDEX_LEN;

const fn min_len(a: usize, b: usize) -> usize {
    if a < b {
        a
    } else {
        b
    }
}

/// Decrypted handshake message extracted from an obfuscation wrapper.
#[derive(Clone, PartialEq, Eq)]
pub enum UnwrappedHandshake {
    /// Decrypted `Init` message (`1296` bytes).
    Init(Box<[u8; INIT_LEN]>),
    /// Decrypted `Resp` message (`1144` bytes).
    Resp(Box<[u8; RESP_LEN]>),
    /// One of the two parts of an `Init2` message (types `0x03` and `0x04`,
    /// `SPEC.md` §6.2.1). Reassemble with [`crate::assembly::InitAssembler`].
    Init2Part {
        /// `msg_id` of the part: the initiator's `sender_index`. For the first
        /// part it has already been checked against `Init2[0..4]`.
        msg_id: u32,
        /// `false` for the first part (`Init2[0..1192]`), `true` for the
        /// second (`Init2[1192..2384]`).
        second: bool,
        /// The `1192` bytes of `Init2` carried by this part.
        chunk: Box<[u8; INIT2_CHUNK_LEN]>,
    },
    /// One of the two parts of a `Resp2` message (types `0x05` and `0x06`,
    /// `SPEC.md` §6.2.1). Reassemble with [`crate::assembly::Resp2Collector`].
    Resp2Part {
        /// `msg_id` of the part: the initiator's `sender_index`, which is the
        /// `receiver_index` of `Resp2`. For the first part it has already been
        /// checked against `Resp2[4..8]`.
        msg_id: u32,
        /// `false` for the first part (`Resp2[0..1116]`), `true` for the
        /// second (`Resp2[1116..2232]`).
        second: bool,
        /// The `1116` bytes of `Resp2` carried by this part.
        chunk: Box<[u8; RESP2_CHUNK_LEN]>,
    },
}

impl std::fmt::Debug for UnwrappedHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep unwrapped messages and fragments out of logs and test failures.
        match self {
            Self::Init(_) => f.write_str("Init(..)"),
            Self::Resp(_) => f.write_str("Resp(..)"),
            Self::Init2Part { second, .. } => f
                .debug_struct("Init2Part")
                .field("second", second)
                .finish_non_exhaustive(),
            Self::Resp2Part { second, .. } => f
                .debug_struct("Resp2Part")
                .field("second", second)
                .finish_non_exhaustive(),
        }
    }
}

/// Wraps an `Init` or `Resp` message with XChaCha20-Poly1305 and uniform random
/// padding up to `MAX_HANDSHAKE_PAYLOAD` (`SPEC.md` §6.2).
///
/// Only the single-packet types `MSG_TYPE_INIT` and `MSG_TYPE_RESP` are
/// accepted; `Init2` and `Resp2` parts must be produced with [`wrap_init2`]
/// and [`wrap_resp2`], which derive `msg_id` and split the message
/// (`SPEC.md` §6.2.1). Any other type returns `InvalidMessageType`.
///
/// Production callers must pass `OsRng` as `rng` (`CLAUDE.md` §6.10).
pub fn wrap_handshake(
    obfs_key: &ObfsKey,
    msg_type: u8,
    message: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, AlphaError> {
    ensure_single_packet_type(msg_type)?;
    let pad_len = random_pad_len(msg_type, &mut *rng)?;
    let nonce_bytes = random_nonce(&mut *rng);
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
    ensure_single_packet_type(msg_type)?;
    seal_inner(obfs_key, msg_type, &[message], nonce_bytes, pad_len)
}

/// Splits an `Init2` message into its two parts and wraps each one with its
/// own random nonce and uniform random padding (`SPEC.md` §6.2, §6.2.1).
///
/// The parts are `msg_id || Init2[0..1192]` (type `0x03`) and
/// `msg_id || Init2[1192..2384]` (type `0x04`), where `msg_id` is the
/// initiator's `sender_index`, `Init2[0..4]`. Each wrapped part is between
/// `MIN_WRAPPED_INIT2_PART_LEN` and `MAX_HANDSHAKE_PAYLOAD` bytes. Both parts
/// must be sent back to back to the same address over the same transport.
///
/// Production callers must pass `OsRng` as `rng` (`CLAUDE.md` §6.10).
pub fn wrap_init2(
    obfs_key: &ObfsKey,
    msg: &[u8; INIT2_LEN],
    rng: &mut impl CryptoRngCore,
) -> Result<[Vec<u8>; 2], AlphaError> {
    let (nonces, pad_lens) = random_part_params(MSG_TYPE_INIT2_PART1, rng)?;
    wrap_init2_with_nonces_and_padding(obfs_key, msg, &nonces, pad_lens)
}

/// Splits a `Resp2` message into its two parts and wraps each one with its
/// own random nonce and uniform random padding (`SPEC.md` §6.2, §6.2.1).
///
/// The parts are `msg_id || Resp2[0..1116]` (type `0x05`) and
/// `msg_id || Resp2[1116..2232]` (type `0x06`), where `msg_id` is
/// `Resp2[4..8]`, the `receiver_index` (the initiator's `sender_index`). Each
/// wrapped part is between `MIN_WRAPPED_RESP2_PART_LEN` and
/// `MAX_HANDSHAKE_PAYLOAD` bytes.
///
/// Production callers must pass `OsRng` as `rng` (`CLAUDE.md` §6.10).
pub fn wrap_resp2(
    obfs_key: &ObfsKey,
    msg: &[u8; RESP2_LEN],
    rng: &mut impl CryptoRngCore,
) -> Result<[Vec<u8>; 2], AlphaError> {
    let (nonces, pad_lens) = random_part_params(MSG_TYPE_RESP2_PART1, rng)?;
    wrap_resp2_with_nonces_and_padding(obfs_key, msg, &nonces, pad_lens)
}

/// Deterministic [`wrap_init2`] with explicit nonces and padding lengths, one
/// per part. Crate-internal so external callers cannot reuse nonces
/// (`CLAUDE.md` §6.10).
pub(crate) fn wrap_init2_with_nonces_and_padding(
    obfs_key: &ObfsKey,
    msg: &[u8; INIT2_LEN],
    nonces: &[[u8; XCHACHA_NONCE_LEN]; 2],
    pad_lens: [usize; 2],
) -> Result<[Vec<u8>; 2], AlphaError> {
    wrap_parts(
        obfs_key,
        [MSG_TYPE_INIT2_PART1, MSG_TYPE_INIT2_PART2],
        msg,
        INIT2_MSG_ID_OFFSET,
        INIT2_CHUNK_LEN,
        nonces,
        pad_lens,
    )
}

/// Deterministic [`wrap_resp2`] with explicit nonces and padding lengths, one
/// per part. Crate-internal so external callers cannot reuse nonces
/// (`CLAUDE.md` §6.10).
pub(crate) fn wrap_resp2_with_nonces_and_padding(
    obfs_key: &ObfsKey,
    msg: &[u8; RESP2_LEN],
    nonces: &[[u8; XCHACHA_NONCE_LEN]; 2],
    pad_lens: [usize; 2],
) -> Result<[Vec<u8>; 2], AlphaError> {
    wrap_parts(
        obfs_key,
        [MSG_TYPE_RESP2_PART1, MSG_TYPE_RESP2_PART2],
        msg,
        RESP2_MSG_ID_OFFSET,
        RESP2_CHUNK_LEN,
        nonces,
        pad_lens,
    )
}

/// Wraps `msg_id || msg[..chunk_len]` and `msg_id || msg[chunk_len..]` with
/// the two part types (`SPEC.md` §6.2.1).
fn wrap_parts(
    obfs_key: &ObfsKey,
    part_types: [u8; 2],
    msg: &[u8],
    msg_id_offset: usize,
    chunk_len: usize,
    nonces: &[[u8; XCHACHA_NONCE_LEN]; 2],
    pad_lens: [usize; 2],
) -> Result<[Vec<u8>; 2], AlphaError> {
    let msg_id_end = msg_id_offset
        .checked_add(PART_MSG_ID_LEN)
        .ok_or(AlphaError::InvalidFrame)?;
    let msg_id = msg
        .get(msg_id_offset..msg_id_end)
        .ok_or(AlphaError::InvalidFrame)?;
    let first = msg.get(..chunk_len).ok_or(AlphaError::InvalidFrame)?;
    let second = msg.get(chunk_len..).ok_or(AlphaError::InvalidFrame)?;
    let [type1, type2] = part_types;
    let [nonce1, nonce2] = nonces;
    let [pad1, pad2] = pad_lens;

    let part1 = seal_inner(obfs_key, type1, &[msg_id, first], nonce1, pad1)?;
    let part2 = seal_inner(obfs_key, type2, &[msg_id, second], nonce2, pad2)?;
    Ok([part1, part2])
}

/// Nonce and padding length of each of the two parts.
type PartParams = ([[u8; XCHACHA_NONCE_LEN]; 2], [usize; 2]);

/// Draws one padding length and one nonce per part, in the same order as
/// [`wrap_handshake`] (padding, then nonce). Both parts of a message have the
/// same minimum length, so `part_type` may be either part type.
fn random_part_params(
    part_type: u8,
    rng: &mut impl CryptoRngCore,
) -> Result<PartParams, AlphaError> {
    let pad1 = random_pad_len(part_type, &mut *rng)?;
    let nonce1 = random_nonce(&mut *rng);
    let pad2 = random_pad_len(part_type, &mut *rng)?;
    let nonce2 = random_nonce(&mut *rng);
    Ok(([nonce1, nonce2], [pad1, pad2]))
}

/// Padding length that makes the wire length uniform in
/// `[minimum for msg_type, MAX_HANDSHAKE_PAYLOAD]` (`SPEC.md` §6.2).
fn random_pad_len(msg_type: u8, rng: &mut impl CryptoRngCore) -> Result<usize, AlphaError> {
    let expected_len = expected_message_len(msg_type)?;
    let max_pad = MAX_HANDSHAKE_PAYLOAD
        .checked_sub(XCHACHA_NONCE_LEN + WRAPPER_HEADER_LEN + expected_len + AEAD_TAG_LEN)
        .ok_or(AlphaError::PacketTooLong)?;
    Ok(uniform_usize_inclusive(max_pad, rng))
}

fn random_nonce(rng: &mut impl CryptoRngCore) -> [u8; XCHACHA_NONCE_LEN] {
    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);
    nonce_bytes
}

/// Rejects the part types in the single-packet wrapping functions.
fn ensure_single_packet_type(msg_type: u8) -> Result<(), AlphaError> {
    match msg_type {
        MSG_TYPE_INIT | MSG_TYPE_RESP => Ok(()),
        _ => Err(AlphaError::InvalidMessageType),
    }
}

/// Builds `type || msg_len || segments... || padding` and seals it under
/// `obfs_key` (`SPEC.md` §6.2). The segments together form the message and
/// must have the length expected for `msg_type`.
fn seal_inner(
    obfs_key: &ObfsKey,
    msg_type: u8,
    segments: &[&[u8]],
    nonce_bytes: &[u8; XCHACHA_NONCE_LEN],
    pad_len: usize,
) -> Result<Vec<u8>, AlphaError> {
    let expected_len = expected_message_len(msg_type)?;
    let message_len = segments
        .iter()
        .try_fold(0usize, |acc, s| acc.checked_add(s.len()))
        .ok_or(AlphaError::InvalidFrame)?;
    if message_len != expected_len {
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
    for segment in segments {
        buffer.extend_from_slice(segment);
    }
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
/// (`SPEC.md` §6.2, §6.2.1, §6.5).
///
/// Accepts wire lengths from `MIN_WRAPPED_HANDSHAKE_LEN` to
/// `MAX_HANDSHAKE_PAYLOAD`. For the first part of `Init2` or `Resp2` the
/// `msg_id` must match the initiator's `sender_index` inside the chunk
/// (`Init2[0..4]` or `Resp2[4..8]`); a mismatch is an error, which the caller
/// drops silently. Parts are not reassembled here.
///
/// Never panics on hostile input (`CLAUDE.md` §6.7).
pub fn unwrap_handshake(
    obfs_key: &ObfsKey,
    packet: &[u8],
) -> Result<UnwrappedHandshake, AlphaError> {
    if packet.len() < MIN_WRAPPED_HANDSHAKE_LEN {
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
        MSG_TYPE_INIT => Ok(UnwrappedHandshake::Init(copy_boxed(msg_slice)?)),
        MSG_TYPE_RESP => Ok(UnwrappedHandshake::Resp(copy_boxed(msg_slice)?)),
        MSG_TYPE_INIT2_PART1 | MSG_TYPE_INIT2_PART2 => {
            let second = msg_type == MSG_TYPE_INIT2_PART2;
            let (msg_id, chunk) = parse_part(msg_slice, second, INIT2_MSG_ID_OFFSET)?;
            Ok(UnwrappedHandshake::Init2Part {
                msg_id,
                second,
                chunk: copy_boxed(chunk)?,
            })
        }
        MSG_TYPE_RESP2_PART1 | MSG_TYPE_RESP2_PART2 => {
            let second = msg_type == MSG_TYPE_RESP2_PART2;
            let (msg_id, chunk) = parse_part(msg_slice, second, RESP2_MSG_ID_OFFSET)?;
            Ok(UnwrappedHandshake::Resp2Part {
                msg_id,
                second,
                chunk: copy_boxed(chunk)?,
            })
        }
        _ => Err(AlphaError::InvalidMessageType),
    }
}

/// Splits `msg_id || chunk` and, for a first part, checks that `msg_id`
/// equals the initiator's `sender_index` at `msg_id_offset` inside the chunk
/// (`SPEC.md` §6.2.1). Indices are not secret, so `==` is fine here.
fn parse_part(part: &[u8], second: bool, msg_id_offset: usize) -> Result<(u32, &[u8]), AlphaError> {
    let msg_id_bytes: [u8; PART_MSG_ID_LEN] = part
        .get(..PART_MSG_ID_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::InvalidFrame)?;
    let chunk = part
        .get(PART_MSG_ID_LEN..)
        .ok_or(AlphaError::InvalidFrame)?;
    if !second {
        let embedded_end = msg_id_offset
            .checked_add(PART_MSG_ID_LEN)
            .ok_or(AlphaError::InvalidFrame)?;
        let embedded = chunk
            .get(msg_id_offset..embedded_end)
            .ok_or(AlphaError::InvalidFrame)?;
        if embedded != msg_id_bytes {
            return Err(AlphaError::InvalidFrame);
        }
    }
    Ok((u32::from_le_bytes(msg_id_bytes), chunk))
}

/// Copies `src` into a boxed array of exactly `N` bytes.
fn copy_boxed<const N: usize>(src: &[u8]) -> Result<Box<[u8; N]>, AlphaError> {
    if src.len() != N {
        return Err(AlphaError::InvalidFrame);
    }
    let mut arr = Box::new([0u8; N]);
    arr.copy_from_slice(src);
    Ok(arr)
}

fn expected_message_len(msg_type: u8) -> Result<usize, AlphaError> {
    match msg_type {
        MSG_TYPE_INIT => Ok(INIT_LEN),
        MSG_TYPE_RESP => Ok(RESP_LEN),
        MSG_TYPE_INIT2_PART1 | MSG_TYPE_INIT2_PART2 => Ok(INIT2_PART_LEN),
        MSG_TYPE_RESP2_PART1 | MSG_TYPE_RESP2_PART2 => Ok(RESP2_PART_LEN),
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

    /// Test Init2: byte `i` is `i % 251`, so `msg_id` is `0x0302_0100`.
    fn test_init2() -> Box<[u8; INIT2_LEN]> {
        let mut msg = Box::new([0u8; INIT2_LEN]);
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        msg
    }

    /// Test Resp2: byte `i` is `(7 i + 3) mod 256`, so `msg_id` is `0x342d_261f`.
    fn test_resp2() -> Box<[u8; RESP2_LEN]> {
        let mut msg = Box::new([0u8; RESP2_LEN]);
        for (i, b) in msg.iter_mut().enumerate() {
            *b = ((i * 7 + 3) % 256) as u8;
        }
        msg
    }

    /// Seals an arbitrary inner plaintext, bypassing all wrapper checks, to
    /// build malformed packets with a valid AEAD tag.
    fn seal_raw(obfs_key: &ObfsKey, nonce: &[u8; XCHACHA_NONCE_LEN], inner: &[u8]) -> Vec<u8> {
        let mut buf = inner.to_vec();
        let cipher = XChaCha20Poly1305::new(obfs_key.as_bytes().into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(nonce), &[], &mut buf)
            .unwrap();
        let mut pkt = nonce.to_vec();
        pkt.extend_from_slice(&buf);
        pkt.extend_from_slice(tag.as_slice());
        pkt
    }

    /// Inner plaintext `type || msg_len || body`.
    fn raw_inner(msg_type: u8, msg_len: u16, body: &[u8]) -> Vec<u8> {
        let mut inner = vec![msg_type];
        inner.extend_from_slice(&msg_len.to_le_bytes());
        inner.extend_from_slice(body);
        inner
    }

    #[test]
    fn wrapped_min_lengths_match_spec() {
        assert_eq!(MIN_WRAPPED_INIT_LEN, 1339);
        assert_eq!(MIN_WRAPPED_RESP_LEN, 1187);
        assert_eq!(MIN_WRAPPED_INIT2_PART_LEN, 1239);
        assert_eq!(MIN_WRAPPED_RESP2_PART_LEN, 1163);
        assert_eq!(MIN_WRAPPED_HANDSHAKE_LEN, 1163);
    }

    #[test]
    fn part_type_bytes_match_spec() {
        assert_eq!(MSG_TYPE_INIT2_PART1, 0x03);
        assert_eq!(MSG_TYPE_INIT2_PART2, 0x04);
        assert_eq!(MSG_TYPE_RESP2_PART1, 0x05);
        assert_eq!(MSG_TYPE_RESP2_PART2, 0x06);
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
            _ => panic!("expected Init"),
        }

        let resp = [0xBBu8; RESP_LEN];
        let wrapped_resp = wrap_handshake(&obfs_key, MSG_TYPE_RESP, &resp, &mut rng).unwrap();
        assert!((MIN_WRAPPED_RESP_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wrapped_resp.len()));
        match unwrap_handshake(&obfs_key, &wrapped_resp).unwrap() {
            UnwrappedHandshake::Resp(got) => assert_eq!(*got, resp),
            _ => panic!("expected Resp"),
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
            _ => panic!("expected Resp"),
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

        // Truncated and oversized packets. Since SPEC 0.2.0 the length floor
        // is the Resp2 part minimum (1163), so a 1186-byte packet now reaches
        // the AEAD check instead of being rejected by length.
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; MIN_WRAPPED_HANDSHAKE_LEN - 1]),
            Err(AlphaError::PacketTooShort)
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; MIN_WRAPPED_RESP_LEN - 1]),
            Err(AlphaError::AuthenticationFailed)
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &wrapped[..wrapped.len() - 1]),
            Err(AlphaError::AuthenticationFailed)
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; MAX_HANDSHAKE_PAYLOAD + 1]),
            Err(AlphaError::PacketTooLong)
        );

        // Unknown message type inside valid AEAD wrapper.
        let bad_pkt = seal_raw(&obfs_key, &nonce, &raw_inner(0x99, RESP_LEN as u16, &resp));
        assert_eq!(
            unwrap_handshake(&obfs_key, &bad_pkt),
            Err(AlphaError::InvalidMessageType)
        );

        // Valid type with mismatched msg_len inside valid AEAD wrapper.
        let bad_len_pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_RESP, (RESP_LEN - 1) as u16, &resp),
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &bad_len_pkt),
            Err(AlphaError::InvalidFrame)
        );
    }

    #[test]
    fn init2_parts_unwrap_to_chunks_with_msg_id() {
        let obfs_key = ObfsKey::from_bytes([0x44u8; KEY_LEN]);
        let mut rng = TestRng(7);
        let msg = test_init2();

        let parts = wrap_init2(&obfs_key, &msg, &mut rng).unwrap();
        assert_ne!(
            parts[0][..XCHACHA_NONCE_LEN],
            parts[1][..XCHACHA_NONCE_LEN],
            "each part must get its own nonce"
        );
        for (idx, wire) in parts.iter().enumerate() {
            assert!((MIN_WRAPPED_INIT2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wire.len()));
            match unwrap_handshake(&obfs_key, wire).unwrap() {
                UnwrappedHandshake::Init2Part {
                    msg_id,
                    second,
                    chunk,
                } => {
                    assert_eq!(msg_id, 0x0302_0100);
                    assert_eq!(second, idx == 1);
                    let start = idx * INIT2_CHUNK_LEN;
                    assert_eq!(chunk[..], msg[start..start + INIT2_CHUNK_LEN]);
                }
                _ => panic!("expected Init2Part"),
            }
        }
    }

    #[test]
    fn resp2_parts_unwrap_to_chunks_with_msg_id() {
        let obfs_key = ObfsKey::from_bytes([0x45u8; KEY_LEN]);
        let mut rng = TestRng(8);
        let msg = test_resp2();

        let parts = wrap_resp2(&obfs_key, &msg, &mut rng).unwrap();
        assert_ne!(parts[0][..XCHACHA_NONCE_LEN], parts[1][..XCHACHA_NONCE_LEN]);
        for (idx, wire) in parts.iter().enumerate() {
            assert!((MIN_WRAPPED_RESP2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&wire.len()));
            match unwrap_handshake(&obfs_key, wire).unwrap() {
                UnwrappedHandshake::Resp2Part {
                    msg_id,
                    second,
                    chunk,
                } => {
                    assert_eq!(msg_id, 0x342d_261f);
                    assert_eq!(second, idx == 1);
                    let start = idx * RESP2_CHUNK_LEN;
                    assert_eq!(chunk[..], msg[start..start + RESP2_CHUNK_LEN]);
                }
                _ => panic!("expected Resp2Part"),
            }
        }
    }

    #[test]
    fn part_length_distribution_covers_valid_range() {
        let obfs_key = ObfsKey::from_bytes([0x12u8; KEY_LEN]);
        let mut rng = TestRng(1234);
        let init2 = test_init2();
        let resp2 = test_resp2();

        let samples = 4000usize;
        let mut init2_counts = vec![0usize; MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_INIT2_PART_LEN + 1];
        let mut resp2_counts = vec![0usize; MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_RESP2_PART_LEN + 1];
        let mut equal_pairs = 0usize;

        for _ in 0..samples {
            let parts = wrap_init2(&obfs_key, &init2, &mut rng).unwrap();
            for p in &parts {
                assert!((MIN_WRAPPED_INIT2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&p.len()));
                init2_counts[p.len() - MIN_WRAPPED_INIT2_PART_LEN] += 1;
            }
            if parts[0].len() == parts[1].len() {
                equal_pairs += 1;
            }

            let parts = wrap_resp2(&obfs_key, &resp2, &mut rng).unwrap();
            for p in &parts {
                assert!((MIN_WRAPPED_RESP2_PART_LEN..=MAX_HANDSHAKE_PAYLOAD).contains(&p.len()));
                resp2_counts[p.len() - MIN_WRAPPED_RESP2_PART_LEN] += 1;
            }
        }

        // Both ends and every length in between are observed for both part
        // types (8000 draws over 162 and 238 lengths).
        assert!(init2_counts[0] > 0 && *init2_counts.last().unwrap() > 0);
        assert!(resp2_counts[0] > 0 && *resp2_counts.last().unwrap() > 0);
        assert!(init2_counts.iter().all(|&c| c > 0));
        assert!(resp2_counts.iter().all(|&c| c > 0));
        // The two parts are padded independently: equal lengths should occur
        // with probability 1/162 (about 25 of 4000), not systematically.
        assert!(equal_pairs < 100, "parts padded alike: {equal_pairs}");
    }

    #[test]
    fn deterministic_part_test_vectors() {
        // Independently computed with HChaCha20 + Python `cryptography`
        // ChaCha20Poly1305 (the same generator reproduces
        // `deterministic_wrapper_test_vector`): key = [0x33; 32], aad = "",
        // Init2[i] = i % 251, Resp2[i] = (7 i + 3) % 256,
        // inner = type || LE(msg_len) || msg_id || chunk || zeros(pad).
        let obfs_key = ObfsKey::from_bytes([0x33u8; KEY_LEN]);

        let init2_nonces = [[0x77u8; XCHACHA_NONCE_LEN], [0x78u8; XCHACHA_NONCE_LEN]];
        let init2 =
            wrap_init2_with_nonces_and_padding(&obfs_key, &test_init2(), &init2_nonces, [7, 161])
                .unwrap();
        let resp2_nonces = [[0x79u8; XCHACHA_NONCE_LEN], [0x7au8; XCHACHA_NONCE_LEN]];
        let resp2 =
            wrap_resp2_with_nonces_and_padding(&obfs_key, &test_resp2(), &resp2_nonces, [0, 237])
                .unwrap();

        assert_part_vector(
            &init2[0],
            &init2_nonces[0],
            1246,
            &[
                0x91, 0x79, 0x72, 0xe1, 0x01, 0xf5, 0x14, 0x9c, 0xfa, 0xd9, 0x56, 0x22, 0x9b, 0xe6,
                0x3f, 0x61,
            ],
            &[
                0xa8, 0xdc, 0x33, 0x59, 0xd0, 0xa2, 0x00, 0xd5, 0x4c, 0xe0, 0xe0, 0x0a, 0x6d, 0xeb,
                0x06, 0xd8,
            ],
        );
        assert_part_vector(
            &init2[1],
            &init2_nonces[1],
            1400,
            &[
                0x8e, 0x1d, 0x12, 0x99, 0xca, 0x15, 0xc1, 0x37, 0xbf, 0x04, 0x75, 0xea, 0x69, 0xae,
                0x50, 0xd9,
            ],
            &[
                0x6f, 0xfe, 0x58, 0x3e, 0xf4, 0xe7, 0x60, 0x19, 0x38, 0x65, 0xdc, 0xbe, 0xe8, 0xc4,
                0xe4, 0x8a,
            ],
        );
        assert_part_vector(
            &resp2[0],
            &resp2_nonces[0],
            1163,
            &[
                0x27, 0xb4, 0xa2, 0xf2, 0x9d, 0x20, 0xe9, 0x89, 0xd8, 0x09, 0xa7, 0x5e, 0xad, 0x70,
                0x27, 0xfa,
            ],
            &[
                0x6c, 0x97, 0x95, 0x71, 0x96, 0x4d, 0xd1, 0x46, 0x25, 0xed, 0xc7, 0x0a, 0xa6, 0x7f,
                0xf7, 0x8e,
            ],
        );
        assert_part_vector(
            &resp2[1],
            &resp2_nonces[1],
            1400,
            &[
                0xec, 0xd0, 0x2e, 0x51, 0xd0, 0x44, 0xab, 0x5e, 0xf0, 0xe1, 0xa9, 0xcb, 0xcb, 0xa6,
                0x0f, 0xa0,
            ],
            &[
                0x3b, 0xe5, 0x3d, 0x86, 0x8e, 0x18, 0x58, 0x61, 0x7e, 0xe5, 0xbf, 0x49, 0x38, 0xf3,
                0x69, 0x64,
            ],
        );
    }

    /// Checks length, nonce, first 16 ciphertext bytes and tag of a wrapped part.
    fn assert_part_vector(
        wire: &[u8],
        nonce: &[u8; XCHACHA_NONCE_LEN],
        len: usize,
        ct_first16: &[u8; 16],
        tag: &[u8; AEAD_TAG_LEN],
    ) {
        assert_eq!(wire.len(), len);
        assert_eq!(&wire[..XCHACHA_NONCE_LEN], nonce);
        assert_eq!(&wire[XCHACHA_NONCE_LEN..XCHACHA_NONCE_LEN + 16], ct_first16);
        assert_eq!(&wire[wire.len() - AEAD_TAG_LEN..], tag);
    }

    #[test]
    fn wrap_handshake_rejects_part_types() {
        let obfs_key = ObfsKey::from_bytes([0x46u8; KEY_LEN]);
        let mut rng = TestRng(5);
        let nonce = [0x02u8; XCHACHA_NONCE_LEN];
        let cases = [
            (MSG_TYPE_INIT2_PART1, INIT2_PART_LEN),
            (MSG_TYPE_INIT2_PART2, INIT2_PART_LEN),
            (MSG_TYPE_RESP2_PART1, RESP2_PART_LEN),
            (MSG_TYPE_RESP2_PART2, RESP2_PART_LEN),
        ];
        for (msg_type, len) in cases {
            let body = vec![0u8; len];
            assert_eq!(
                wrap_handshake(&obfs_key, msg_type, &body, &mut rng),
                Err(AlphaError::InvalidMessageType)
            );
            assert_eq!(
                wrap_handshake_with_nonce_and_padding(&obfs_key, msg_type, &body, &nonce, 0),
                Err(AlphaError::InvalidMessageType)
            );
        }
        assert_eq!(
            wrap_handshake(&obfs_key, 0x07, &[0u8; RESP_LEN], &mut rng),
            Err(AlphaError::InvalidMessageType)
        );
    }

    #[test]
    fn part_padding_beyond_max_payload_is_rejected() {
        let obfs_key = ObfsKey::from_bytes([0x47u8; KEY_LEN]);
        let nonces = [[0x03u8; XCHACHA_NONCE_LEN], [0x04u8; XCHACHA_NONCE_LEN]];
        let max_init2_pad = MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_INIT2_PART_LEN;
        let max_resp2_pad = MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_RESP2_PART_LEN;
        assert!(wrap_init2_with_nonces_and_padding(
            &obfs_key,
            &test_init2(),
            &nonces,
            [max_init2_pad, 0]
        )
        .is_ok());
        assert_eq!(
            wrap_init2_with_nonces_and_padding(
                &obfs_key,
                &test_init2(),
                &nonces,
                [0, max_init2_pad + 1]
            ),
            Err(AlphaError::PacketTooLong)
        );
        assert_eq!(
            wrap_resp2_with_nonces_and_padding(
                &obfs_key,
                &test_resp2(),
                &nonces,
                [max_resp2_pad + 1, 0]
            ),
            Err(AlphaError::PacketTooLong)
        );
        assert_eq!(
            wrap_resp2_with_nonces_and_padding(&obfs_key, &test_resp2(), &nonces, [usize::MAX, 0]),
            Err(AlphaError::PacketTooLong)
        );
    }

    #[test]
    fn negative_part_wrong_key_and_truncated() {
        let obfs_key = ObfsKey::from_bytes([0x48u8; KEY_LEN]);
        let wrong_key = ObfsKey::from_bytes([0x49u8; KEY_LEN]);
        let nonces = [[0x05u8; XCHACHA_NONCE_LEN], [0x06u8; XCHACHA_NONCE_LEN]];
        let init2 =
            wrap_init2_with_nonces_and_padding(&obfs_key, &test_init2(), &nonces, [0, 0]).unwrap();
        let resp2 =
            wrap_resp2_with_nonces_and_padding(&obfs_key, &test_resp2(), &nonces, [0, 0]).unwrap();

        for wire in init2.iter().chain(resp2.iter()) {
            assert_eq!(
                unwrap_handshake(&wrong_key, wire),
                Err(AlphaError::AuthenticationFailed)
            );
            let mut corrupted = wire.clone();
            corrupted[XCHACHA_NONCE_LEN + 5] ^= 0x01;
            assert_eq!(
                unwrap_handshake(&obfs_key, &corrupted),
                Err(AlphaError::AuthenticationFailed)
            );
        }

        // An Init2 part cut by one byte still passes the length floor and
        // fails AEAD; a minimal Resp2 part cut by one byte (1162) is below
        // the floor.
        assert_eq!(init2[0].len(), MIN_WRAPPED_INIT2_PART_LEN);
        assert_eq!(
            unwrap_handshake(&obfs_key, &init2[0][..init2[0].len() - 1]),
            Err(AlphaError::AuthenticationFailed)
        );
        assert_eq!(resp2[0].len(), MIN_WRAPPED_RESP2_PART_LEN);
        assert_eq!(resp2[0][..resp2[0].len() - 1].len(), 1162);
        assert_eq!(
            unwrap_handshake(&obfs_key, &resp2[0][..resp2[0].len() - 1]),
            Err(AlphaError::PacketTooShort)
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; 1162]),
            Err(AlphaError::PacketTooShort)
        );
        // 1163 bytes is long enough to reach the AEAD check.
        assert_eq!(
            unwrap_handshake(&obfs_key, &[0u8; 1163]),
            Err(AlphaError::AuthenticationFailed)
        );
    }

    #[test]
    fn negative_part_bad_type_and_msg_len() {
        let obfs_key = ObfsKey::from_bytes([0x4au8; KEY_LEN]);
        let nonce = [0x07u8; XCHACHA_NONCE_LEN];
        let init2 = test_init2();
        let mut init2_part = init2[..PART_MSG_ID_LEN].to_vec();
        init2_part.extend_from_slice(&init2[..INIT2_CHUNK_LEN]);
        let resp2 = test_resp2();
        let mut resp2_part = resp2[RESP2_MSG_ID_OFFSET..RESP2_MSG_ID_OFFSET + 4].to_vec();
        resp2_part.extend_from_slice(&resp2[..RESP2_CHUNK_LEN]);

        // Sanity: the hand-built inner plaintexts are accepted as is.
        let ok = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_INIT2_PART1, INIT2_PART_LEN as u16, &init2_part),
        );
        assert!(matches!(
            unwrap_handshake(&obfs_key, &ok),
            Ok(UnwrappedHandshake::Init2Part { second: false, .. })
        ));
        let ok = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_RESP2_PART1, RESP2_PART_LEN as u16, &resp2_part),
        );
        assert!(matches!(
            unwrap_handshake(&obfs_key, &ok),
            Ok(UnwrappedHandshake::Resp2Part { second: false, .. })
        ));

        // Unknown type 0x07 (the next free value) and 0xff.
        for bad_type in [0x00, 0x07, 0xff] {
            let pkt = seal_raw(
                &obfs_key,
                &nonce,
                &raw_inner(bad_type, INIT2_PART_LEN as u16, &init2_part),
            );
            assert_eq!(
                unwrap_handshake(&obfs_key, &pkt),
                Err(AlphaError::InvalidMessageType)
            );
        }

        // Wrong msg_len for each part type, with a body of either length.
        let cases: [(u8, usize, &[u8]); 4] = [
            (MSG_TYPE_INIT2_PART1, INIT2_PART_LEN, &init2_part),
            (MSG_TYPE_INIT2_PART2, INIT2_PART_LEN, &init2_part),
            (MSG_TYPE_RESP2_PART1, RESP2_PART_LEN, &resp2_part),
            (MSG_TYPE_RESP2_PART2, RESP2_PART_LEN, &resp2_part),
        ];
        for (msg_type, good_len, body) in cases {
            let other_len = if good_len == INIT2_PART_LEN {
                RESP2_PART_LEN
            } else {
                INIT2_PART_LEN
            };
            for bad_len in [good_len - 1, good_len + 1, other_len, INIT_LEN, 0] {
                let pkt = seal_raw(
                    &obfs_key,
                    &nonce,
                    &raw_inner(msg_type, bad_len as u16, body),
                );
                assert_eq!(
                    unwrap_handshake(&obfs_key, &pkt),
                    Err(AlphaError::InvalidFrame),
                    "type {msg_type:#04x}, msg_len {bad_len}"
                );
            }
        }

        // Correct msg_len but the plaintext ends before the message does.
        let pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(
                MSG_TYPE_INIT2_PART2,
                INIT2_PART_LEN as u16,
                &init2_part[..1150],
            ),
        );
        assert!(pkt.len() >= MIN_WRAPPED_HANDSHAKE_LEN);
        assert_eq!(
            unwrap_handshake(&obfs_key, &pkt),
            Err(AlphaError::InvalidFrame)
        );
    }

    #[test]
    fn negative_first_part_msg_id_must_match_embedded_index() {
        let obfs_key = ObfsKey::from_bytes([0x4bu8; KEY_LEN]);
        let nonce = [0x08u8; XCHACHA_NONCE_LEN];
        let init2 = test_init2();
        let resp2 = test_resp2();
        let wrong_id = 0xdead_beefu32.to_le_bytes();

        // First parts: msg_id differs from Init2[0..4] or Resp2[4..8].
        let mut init2_part = wrong_id.to_vec();
        init2_part.extend_from_slice(&init2[..INIT2_CHUNK_LEN]);
        let pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_INIT2_PART1, INIT2_PART_LEN as u16, &init2_part),
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &pkt),
            Err(AlphaError::InvalidFrame)
        );

        let mut resp2_part = wrong_id.to_vec();
        resp2_part.extend_from_slice(&resp2[..RESP2_CHUNK_LEN]);
        let pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_RESP2_PART1, RESP2_PART_LEN as u16, &resp2_part),
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &pkt),
            Err(AlphaError::InvalidFrame)
        );

        // A Resp2 first part is checked against receiver_index (Resp2[4..8]),
        // not against its own sender_index (Resp2[0..4]).
        let mut resp2_part = resp2[..4].to_vec();
        resp2_part.extend_from_slice(&resp2[..RESP2_CHUNK_LEN]);
        let pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_RESP2_PART1, RESP2_PART_LEN as u16, &resp2_part),
        );
        assert_eq!(
            unwrap_handshake(&obfs_key, &pkt),
            Err(AlphaError::InvalidFrame)
        );

        // Second parts carry no index, so any msg_id is accepted here; a
        // mismatch is caught by the assembly table key instead.
        let mut init2_part = wrong_id.to_vec();
        init2_part.extend_from_slice(&init2[INIT2_CHUNK_LEN..]);
        let pkt = seal_raw(
            &obfs_key,
            &nonce,
            &raw_inner(MSG_TYPE_INIT2_PART2, INIT2_PART_LEN as u16, &init2_part),
        );
        assert!(matches!(
            unwrap_handshake(&obfs_key, &pkt),
            Ok(UnwrappedHandshake::Init2Part {
                msg_id: 0xdead_beef,
                second: true,
                ..
            })
        ));
    }
}
