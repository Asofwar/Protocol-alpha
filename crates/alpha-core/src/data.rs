//! Data packet framing, encryption, and decryption (`SPEC.md` §5).
//!
//! Wire format before header protection (`SPEC.md` §5):
//!
//! ```text
//! receiver_index (4 bytes, LE) || counter (8 bytes, LE) || ciphertext (n + 16 bytes)
//! ```
//!
//! Plaintext inner frame (`SPEC.md` §5):
//!
//! ```text
//! len (2 bytes, LE) || ip_packet (len bytes) || padding
//! ```
//!
//! The 12-byte ChaCha20-Poly1305 nonce is constructed from the 8-byte counter
//! as `[0, 0, 0, 0] || counter.to_le_bytes()`, following the WireGuard/RFC 8439
//! convention. The 12-byte unmasked header (`receiver_index || counter`) is
//! passed as AEAD associated data (AAD) so any header tampering fails
//! authentication.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use zeroize::Zeroize;

use crate::constants::{
    AEAD_TAG_LEN, COUNTER_LEN, DATA_PACKET_OVERHEAD, INNER_LEN_PREFIX_LEN, REKEY_AFTER_MESSAGES,
    SESSION_INDEX_LEN,
};
use crate::header::{mask_header, peek_receiver_index, unmask_header};
use crate::{AlphaError, ReplayWindow, SessionKey};

/// Length of the unmasked data packet header (`receiver_index || counter`).
pub const DATA_HEADER_LEN: usize = SESSION_INDEX_LEN + COUNTER_LEN;

/// An established bidirectional session holding symmetric send/receive AEAD keys,
/// header-protection mask keys, and replay protection state (`SPEC.md` §2, §5, §6.3).
///
/// Deliberately omits `Debug`, `Display`, and `Clone` so secret keys are never
/// logged or duplicated (`CLAUDE.md` §6.4, §6.6).
///
/// The AEAD instances are built once per session instead of once per packet.
/// `ChaCha20Poly1305` zeroizes its key on drop (crate feature `zeroize`,
/// enabled by default), so caching it keeps `CLAUDE.md` §6.4.
pub struct Session {
    local_index: u32,
    remote_index: u32,
    send_aead: ChaCha20Poly1305,
    recv_aead: ChaCha20Poly1305,
    send_hp: SessionKey,
    recv_hp: SessionKey,
    send_counter: u64,
    replay: ReplayWindow,
}

impl Session {
    /// Creates a new session from established directional AEAD and header-protection keys.
    ///
    /// Both `local_index` and `remote_index` are random 32-bit session
    /// identifiers exchanged during the handshake (`SPEC.md` §4.2–4.3).
    #[must_use]
    pub fn new(
        local_index: u32,
        remote_index: u32,
        send_key: SessionKey,
        recv_key: SessionKey,
        send_hp: SessionKey,
        recv_hp: SessionKey,
    ) -> Self {
        Self {
            local_index,
            remote_index,
            send_aead: ChaCha20Poly1305::new(send_key.as_bytes().into()),
            recv_aead: ChaCha20Poly1305::new(recv_key.as_bytes().into()),
            send_hp,
            recv_hp,
            send_counter: 0,
            replay: ReplayWindow::new(),
        }
    }

    /// Returns this endpoint's session identifier (`receiver_index` for incoming packets).
    #[must_use]
    pub const fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Returns the peer's session identifier (`receiver_index` for outgoing packets).
    #[must_use]
    pub const fn remote_index(&self) -> u32 {
        self.remote_index
    }

    /// Returns the next outgoing packet counter.
    #[must_use]
    pub const fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// Returns `true` if the outgoing counter has reached the rekey limit (`SPEC.md` §5).
    #[must_use]
    pub const fn needs_rekey(&self) -> bool {
        self.send_counter >= REKEY_AFTER_MESSAGES
    }

    /// Checks whether a masked incoming packet's `receiver_index` matches this
    /// session without performing AEAD verification (`SPEC.md` §6.3, §9 #4).
    #[must_use]
    pub fn matches_receiver_index(&self, packet: &[u8]) -> bool {
        peek_receiver_index(&self.recv_hp, packet)
            .map(|idx| idx == self.local_index)
            .unwrap_or(false)
    }

    /// Encrypts an IP packet (or empty keepalive) with `padding_len` zero pad bytes
    /// and applies the header protection mask (`SPEC.md` §5, §6.3).
    ///
    /// Writes `masked_header || ciphertext || tag` into `out`,
    /// replacing its previous contents.
    ///
    /// Callers are responsible for ensuring the inner frame
    /// (`len + ip_packet.len() + padding_len`) does not exceed `tun_mtu + 2`
    /// (`SPEC.md` §6.4).
    ///
    /// # Errors
    ///
    /// Returns [`AlphaError::InvalidFrame`] if `ip_packet` exceeds `u16::MAX` bytes
    /// or the total length overflows, and [`AlphaError::RekeyRequired`] if the
    /// session has reached the message rekey limit (`SPEC.md` §5, `CLAUDE.md` §6.10).
    pub fn encrypt_packet(
        &mut self,
        ip_packet: &[u8],
        padding_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<u64, AlphaError> {
        if self.send_counter >= REKEY_AFTER_MESSAGES {
            return Err(AlphaError::RekeyRequired);
        }

        let counter = self.send_counter;
        self.encrypt_with_counter(counter, ip_packet, padding_len, out)?;
        mask_header(&self.send_hp, out)?;

        self.send_counter = counter.checked_add(1).ok_or(AlphaError::RekeyRequired)?;

        Ok(counter)
    }

    /// Encrypts a data packet using an explicit counter.
    ///
    /// Used internally by [`Self::encrypt_packet`] and by deterministic test vectors.
    fn encrypt_with_counter(
        &self,
        counter: u64,
        ip_packet: &[u8],
        padding_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), AlphaError> {
        let payload_len = u16::try_from(ip_packet.len()).map_err(|_| AlphaError::InvalidFrame)?;
        let plaintext_len = INNER_LEN_PREFIX_LEN
            .checked_add(ip_packet.len())
            .and_then(|n| n.checked_add(padding_len))
            .ok_or(AlphaError::PacketTooLong)?;
        let total_len = DATA_HEADER_LEN
            .checked_add(plaintext_len)
            .and_then(|n| n.checked_add(AEAD_TAG_LEN))
            .ok_or(AlphaError::PacketTooLong)?;

        let mut header = [0u8; DATA_HEADER_LEN];
        header[..SESSION_INDEX_LEN].copy_from_slice(&self.remote_index.to_le_bytes());
        header[SESSION_INDEX_LEN..].copy_from_slice(&counter.to_le_bytes());

        // Build `header || len || ip_packet || padding` directly in `out` and
        // encrypt the plaintext part in place: no per-packet allocation once
        // `out` has grown to the path MTU.
        out.clear();
        out.reserve(total_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(ip_packet);
        out.resize(DATA_HEADER_LEN + plaintext_len, 0u8);

        let nonce = counter_to_nonce(counter);
        let body = out
            .get_mut(DATA_HEADER_LEN..)
            .ok_or(AlphaError::PacketTooShort)?;
        let tag = match self
            .send_aead
            .encrypt_in_place_detached(&nonce, &header, body)
        {
            Ok(tag) => tag,
            Err(_) => {
                out.zeroize();
                return Err(AlphaError::AuthenticationFailed);
            }
        };
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Removes the header protection mask, decrypts, and authenticates a data
    /// packet into `out` (`SPEC.md` §5, §6.3).
    ///
    /// Verification order follows `SPEC.md` §5, §6.3, and `CLAUDE.md` §6.9:
    /// 1. Check packet length and unmask header without panicking.
    /// 2. Verify `receiver_index` matches this session.
    /// 3. Check the replay window without mutating it.
    /// 4. Authenticate and decrypt with ChaCha20-Poly1305 (AAD = unmasked header).
    /// 5. Validate the inner frame length prefix.
    /// 6. Update the replay window only after all checks succeed.
    ///
    /// Returns the accepted packet counter on success.
    pub fn decrypt_packet(&mut self, packet: &[u8], out: &mut Vec<u8>) -> Result<u64, AlphaError> {
        if packet.len() < DATA_PACKET_OVERHEAD {
            return Err(AlphaError::PacketTooShort);
        }

        let unmasked_header = unmask_header(&self.recv_hp, packet)?;
        self.decrypt_with_unmasked_header(&unmasked_header, packet, out)
    }

    fn decrypt_with_unmasked_header(
        &mut self,
        header: &[u8; DATA_HEADER_LEN],
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<u64, AlphaError> {
        let (receiver_index, counter) = parse_header(header)?;

        if receiver_index != self.local_index {
            return Err(AlphaError::UnknownSession);
        }

        // Read-only replay check before expensive AEAD verification.
        self.replay.check(counter)?;

        let body = packet
            .get(DATA_HEADER_LEN..)
            .ok_or(AlphaError::PacketTooShort)?;
        let ct_len = body
            .len()
            .checked_sub(AEAD_TAG_LEN)
            .ok_or(AlphaError::PacketTooShort)?;
        let ciphertext = body.get(..ct_len).ok_or(AlphaError::PacketTooShort)?;
        let tag_bytes = body.get(ct_len..).ok_or(AlphaError::PacketTooShort)?;
        let tag = Tag::from_slice(tag_bytes);

        // Decrypt in place inside `out` to avoid a per-packet allocation.
        // On any failure `out` is wiped so no unauthenticated or partial
        // plaintext survives (`CLAUDE.md` §6.6).
        out.clear();
        out.extend_from_slice(ciphertext);
        let nonce = counter_to_nonce(counter);
        if self
            .recv_aead
            .decrypt_in_place_detached(&nonce, header, out, tag)
            .is_err()
        {
            out.zeroize();
            return Err(AlphaError::AuthenticationFailed);
        }

        let payload_len = match parse_inner_frame(out) {
            Ok(slice) => slice.len(),
            Err(err) => {
                out.zeroize();
                return Err(err);
            }
        };

        // Commit replay window only after AEAD and frame validation succeed.
        if let Err(err) = self.replay.update(counter) {
            out.zeroize();
            return Err(err);
        }

        // Move the IP packet to the front and wipe the length prefix and padding.
        // Invariant: `parse_inner_frame` succeeded, so `out` holds at least
        // `INNER_LEN_PREFIX_LEN + payload_len` bytes and neither `copy_within`
        // nor the addition below can panic on network input (`CLAUDE.md` §6.7).
        let end = INNER_LEN_PREFIX_LEN + payload_len;
        out.copy_within(INNER_LEN_PREFIX_LEN..end, 0);
        if let Some(tail) = out.get_mut(payload_len..) {
            tail.zeroize();
        }
        out.truncate(payload_len);
        Ok(counter)
    }
}

/// Parses `receiver_index` and `counter` from an unmasked data packet header.
///
/// Never panics on short slices (`CLAUDE.md` §6.7).
pub fn parse_header(header: &[u8]) -> Result<(u32, u64), AlphaError> {
    let idx_bytes: [u8; SESSION_INDEX_LEN] = header
        .get(..SESSION_INDEX_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let ctr_bytes: [u8; COUNTER_LEN] = header
        .get(SESSION_INDEX_LEN..DATA_HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;

    Ok((u32::from_le_bytes(idx_bytes), u64::from_le_bytes(ctr_bytes)))
}

/// Extracts the IP packet slice from a decrypted inner frame:
/// `len (2 bytes, LE) || ip_packet (len bytes) || padding`.
fn parse_inner_frame(plaintext: &[u8]) -> Result<&[u8], AlphaError> {
    let len_bytes: [u8; INNER_LEN_PREFIX_LEN] = plaintext
        .get(..INNER_LEN_PREFIX_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::InvalidFrame)?;
    let payload_len = usize::from(u16::from_le_bytes(len_bytes));
    let end = INNER_LEN_PREFIX_LEN
        .checked_add(payload_len)
        .ok_or(AlphaError::InvalidFrame)?;

    plaintext
        .get(INNER_LEN_PREFIX_LEN..end)
        .ok_or(AlphaError::InvalidFrame)
}

/// Maps a 64-bit packet counter to a 12-byte RFC 8439 ChaCha20-Poly1305 nonce.
#[inline]
fn counter_to_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::KEY_LEN;

    fn make_pair() -> (Session, Session) {
        let i2r = [0x11u8; KEY_LEN];
        let r2i = [0x22u8; KEY_LEN];
        let hp_i2r = [0x33u8; KEY_LEN];
        let hp_r2i = [0x44u8; KEY_LEN];
        let initiator = Session::new(
            0x0102_0304,
            0xA1A2_A3A4,
            SessionKey::from_bytes(i2r),
            SessionKey::from_bytes(r2i),
            SessionKey::from_bytes(hp_i2r),
            SessionKey::from_bytes(hp_r2i),
        );
        let responder = Session::new(
            0xA1A2_A3A4,
            0x0102_0304,
            SessionKey::from_bytes(r2i),
            SessionKey::from_bytes(i2r),
            SessionKey::from_bytes(hp_r2i),
            SessionKey::from_bytes(hp_i2r),
        );
        (initiator, responder)
    }

    #[test]
    fn fixed_test_vector_encrypt_and_decrypt() {
        // Test vector with fixed keys, indices, counter, plaintext, and padding.
        let (mut initiator, mut responder) = make_pair();
        let ip_packet = b"alpha-ip";
        let mut unmasked = Vec::new();
        initiator
            .encrypt_with_counter(0, ip_packet, 2, &mut unmasked)
            .expect("encryption succeeds");

        // Expected length: 4 (idx) + 8 (ctr) + 2 (len) + 8 (payload) + 2 (pad) + 16 (tag) = 40.
        assert_eq!(unmasked.len(), 40);

        // Independently computed with OpenSSL/Python `cryptography` ChaCha20Poly1305:
        // key = [0x11; 32], header = LE(0xA1A2A3A4) || LE(0u64), nonce = [0; 12],
        // plaintext = LE(8u16) || b"alpha-ip" || [0x00, 0x00].
        let expected: [u8; 40] = [
            0xa4, 0xa3, 0xa2, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xad, 0xbc,
            0xf6, 0xfa, 0x09, 0xf1, 0xf2, 0x74, 0xae, 0x32, 0x48, 0x02, 0xdc, 0x75, 0x41, 0x0c,
            0xb3, 0x0f, 0x4e, 0x14, 0xbf, 0xc9, 0xb2, 0x30, 0xbb, 0x81, 0xfa, 0x7b,
        ];
        assert_eq!(unmasked.as_slice(), &expected);

        // Verify masked wire packet hides the header and round-trips through Session.
        let mut wire = Vec::new();
        let ctr = initiator
            .encrypt_packet(ip_packet, 2, &mut wire)
            .expect("masked encryption succeeds");
        assert_eq!(ctr, 0);
        assert_ne!(&wire[..DATA_HEADER_LEN], &expected[..DATA_HEADER_LEN]);
        assert_eq!(&wire[DATA_HEADER_LEN..], &expected[DATA_HEADER_LEN..]);
        assert!(responder.matches_receiver_index(&wire));

        let mut plain = Vec::new();
        let rx_ctr = responder
            .decrypt_packet(&wire, &mut plain)
            .expect("decryption succeeds");
        assert_eq!(rx_ctr, 0);
        assert_eq!(plain, ip_packet);
    }

    #[test]
    fn round_trip_keepalive_and_padding() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        let mut plain = Vec::new();

        // Empty keepalive packet without padding (`SPEC.md` §5).
        assert_eq!(initiator.encrypt_packet(&[], 0, &mut wire).unwrap(), 0);
        assert_eq!(wire.len(), DATA_PACKET_OVERHEAD);
        assert_eq!(responder.decrypt_packet(&wire, &mut plain).unwrap(), 0);
        assert!(plain.is_empty());

        // Keepalive with padding.
        assert_eq!(initiator.encrypt_packet(&[], 16, &mut wire).unwrap(), 1);
        assert_eq!(wire.len(), DATA_PACKET_OVERHEAD + 16);
        assert_eq!(responder.decrypt_packet(&wire, &mut plain).unwrap(), 1);
        assert!(plain.is_empty());
    }

    #[test]
    fn out_of_order_delivery_succeeds() {
        let (mut initiator, mut responder) = make_pair();
        let mut p0 = Vec::new();
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        initiator.encrypt_packet(b"zero", 0, &mut p0).unwrap();
        initiator.encrypt_packet(b"one", 0, &mut p1).unwrap();
        initiator.encrypt_packet(b"two", 0, &mut p2).unwrap();

        let mut plain = Vec::new();
        assert_eq!(responder.decrypt_packet(&p2, &mut plain).unwrap(), 2);
        assert_eq!(plain, b"two");
        assert_eq!(responder.decrypt_packet(&p0, &mut plain).unwrap(), 0);
        assert_eq!(plain, b"zero");
        assert_eq!(responder.decrypt_packet(&p1, &mut plain).unwrap(), 1);
        assert_eq!(plain, b"one");
    }

    #[test]
    fn negative_corrupted_packet_does_not_update_replay_window() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        initiator.encrypt_packet(b"payload", 0, &mut wire).unwrap();

        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;

        let mut plain = Vec::new();
        assert_eq!(
            responder.decrypt_packet(&tampered, &mut plain),
            Err(AlphaError::AuthenticationFailed)
        );
        // Valid packet with the same counter must still be accepted!
        assert_eq!(responder.decrypt_packet(&wire, &mut plain).unwrap(), 0);
        assert_eq!(plain, b"payload");
    }

    #[test]
    fn negative_corrupted_header_counter_fails_aead() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        initiator.encrypt_packet(b"payload", 0, &mut wire).unwrap();

        let mut tampered = wire.clone();
        // Flip bit in counter field (AAD).
        tampered[SESSION_INDEX_LEN] ^= 0x01;

        let mut plain = Vec::new();
        assert_eq!(
            responder.decrypt_packet(&tampered, &mut plain),
            Err(AlphaError::AuthenticationFailed)
        );
        // Replay window must remain untouched.
        assert_eq!(responder.decrypt_packet(&wire, &mut plain).unwrap(), 0);
    }

    #[test]
    fn negative_corrupted_masked_header_and_sample_preserve_replay_window() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        initiator.encrypt_packet(b"masked", 0, &mut wire).unwrap();

        let mut plain = Vec::new();
        // Flip every byte of the 12-byte masked header.
        for pos in 0..DATA_HEADER_LEN {
            let mut tampered = wire.clone();
            tampered[pos] ^= 0x01;
            assert!(
                responder.decrypt_packet(&tampered, &mut plain).is_err(),
                "tampered masked header byte {pos} must fail"
            );
        }

        // Flip a byte inside the header-protection sample (packet[12..28]).
        let mut bad_sample = wire.clone();
        bad_sample[DATA_HEADER_LEN] ^= 0x01;
        assert!(responder.decrypt_packet(&bad_sample, &mut plain).is_err());

        // Replay window must remain unchanged; the valid packet is still accepted.
        assert_eq!(responder.decrypt_packet(&wire, &mut plain).unwrap(), 0);
        assert_eq!(plain, b"masked");
    }

    #[test]
    fn negative_replay_rejected() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        initiator.encrypt_packet(b"once", 0, &mut wire).unwrap();

        let mut plain = Vec::new();
        assert!(responder.decrypt_packet(&wire, &mut plain).is_ok());
        assert_eq!(
            responder.decrypt_packet(&wire, &mut plain),
            Err(AlphaError::ReplayedPacket)
        );
    }

    #[test]
    fn negative_wrong_key_rejected() {
        let (mut initiator, _) = make_pair();
        let mut wrong_responder = Session::new(
            0xA1A2_A3A4,
            0x0102_0304,
            SessionKey::from_bytes([0x22; KEY_LEN]),
            SessionKey::from_bytes([0x99; KEY_LEN]),
            SessionKey::from_bytes([0x44; KEY_LEN]),
            SessionKey::from_bytes([0x33; KEY_LEN]),
        );

        let mut wire = Vec::new();
        initiator.encrypt_packet(b"secret", 0, &mut wire).unwrap();

        let mut plain = Vec::new();
        assert_eq!(
            wrong_responder.decrypt_packet(&wire, &mut plain),
            Err(AlphaError::AuthenticationFailed)
        );
    }

    #[test]
    fn negative_wrong_receiver_index_rejected() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        initiator.encrypt_packet(b"hello", 0, &mut wire).unwrap();
        wire[0] ^= 0xFF;

        let mut plain = Vec::new();
        assert_eq!(
            responder.decrypt_packet(&wire, &mut plain),
            Err(AlphaError::UnknownSession)
        );
    }

    #[test]
    fn negative_truncated_packets_rejected() {
        let (_, mut responder) = make_pair();
        let mut plain = Vec::new();
        for len in [0usize, 1, 4, 11, 12, 27, 29] {
            let pkt = vec![0u8; len];
            assert_eq!(
                responder.decrypt_packet(&pkt, &mut plain),
                Err(AlphaError::PacketTooShort)
            );
        }
    }

    #[test]
    fn negative_malformed_inner_frame_rejected_without_replay_update() {
        let (initiator, mut responder) = make_pair();
        let counter = 7u64;
        let mut header = [0u8; DATA_HEADER_LEN];
        header[..SESSION_INDEX_LEN].copy_from_slice(&initiator.remote_index.to_le_bytes());
        header[SESSION_INDEX_LEN..].copy_from_slice(&counter.to_le_bytes());

        // Inner length claims 100 bytes, but only 2 bytes of payload exist.
        let mut bad_plain = Vec::new();
        bad_plain.extend_from_slice(&100u16.to_le_bytes());
        bad_plain.extend_from_slice(b"hi");

        let cipher = &initiator.send_aead;
        let nonce = counter_to_nonce(counter);
        let tag = cipher
            .encrypt_in_place_detached(&nonce, &header, &mut bad_plain)
            .unwrap();

        let mut bad_wire = Vec::new();
        bad_wire.extend_from_slice(&header);
        bad_wire.extend_from_slice(&bad_plain);
        bad_wire.extend_from_slice(tag.as_slice());
        mask_header(&initiator.send_hp, &mut bad_wire).unwrap();

        let mut out = Vec::new();
        assert_eq!(
            responder.decrypt_packet(&bad_wire, &mut out),
            Err(AlphaError::InvalidFrame)
        );
        // Valid packet with the same counter must still succeed.
        let mut good_wire = Vec::new();
        initiator
            .encrypt_with_counter(counter, b"ok", 0, &mut good_wire)
            .unwrap();
        mask_header(&initiator.send_hp, &mut good_wire).unwrap();
        assert_eq!(
            responder.decrypt_packet(&good_wire, &mut out).unwrap(),
            counter
        );
        assert_eq!(out, b"ok");
    }

    #[test]
    fn reused_buffers_hold_only_the_current_packet() {
        // The hot path reuses `wire` and `plain` between packets (T-10):
        // a short packet after a long one must not carry leftover bytes.
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        let big = vec![0xA5u8; 1380];
        initiator.encrypt_packet(&big, 7, &mut wire).unwrap();
        assert_eq!(wire.len(), DATA_PACKET_OVERHEAD + big.len() + 7);
        responder.decrypt_packet(&wire, &mut plain).unwrap();
        assert_eq!(plain, big);

        initiator.encrypt_packet(b"tiny", 0, &mut wire).unwrap();
        assert_eq!(wire.len(), DATA_PACKET_OVERHEAD + 4);
        responder.decrypt_packet(&wire, &mut plain).unwrap();
        assert_eq!(plain, b"tiny");
    }

    #[test]
    fn negative_failed_decrypt_leaves_no_plaintext_in_out() {
        let (mut initiator, mut responder) = make_pair();
        let mut wire = Vec::new();
        let mut plain = b"stale".to_vec();
        initiator.encrypt_packet(b"secret", 0, &mut wire).unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01; // break the tag
        assert_eq!(
            responder.decrypt_packet(&wire, &mut plain),
            Err(AlphaError::AuthenticationFailed)
        );
        assert!(plain.is_empty());
    }

    #[test]
    fn negative_rekey_limit_blocks_nonce_reuse() {
        let mut s = Session::new(
            1,
            2,
            SessionKey::from_bytes([0x11; KEY_LEN]),
            SessionKey::from_bytes([0x22; KEY_LEN]),
            SessionKey::from_bytes([0x33; KEY_LEN]),
            SessionKey::from_bytes([0x44; KEY_LEN]),
        );
        s.send_counter = REKEY_AFTER_MESSAGES;
        assert!(s.needs_rekey());
        let mut out = Vec::new();
        assert_eq!(
            s.encrypt_packet(b"data", 0, &mut out),
            Err(AlphaError::RekeyRequired)
        );
    }
}
