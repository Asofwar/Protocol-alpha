//! Post-quantum handshake v0.2 (`SPEC.md` v0.2.0, §4.7).
//!
//! Noise IK over X25519, as in handshake v0.1, plus the `pqIK` tokens of
//! Post-Quantum Noise (Angel et al., CCS 2022) on static ML-KEM-768 keys:
//! the initiator encapsulates to the responder's static key `P_r` in Init2,
//! the responder encapsulates to the initiator's static key `P_i` in Resp2.
//! Impersonating a side requires breaking both X25519 and ML-KEM-768.
//!
//! All secret state is zeroized on drop and never implements `Debug`,
//! `Display`, or `Clone` (`CLAUDE.md` §6.4, §6.6).

use ml_kem::kem::DecapsulationKey;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::constants::{
    AEAD_TAG_LEN, INIT2_LEN, KEY_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_PUB_KEY_LEN, PROTOCOL_INFO_V2,
    RESP2_LEN, SESSION_INDEX_LEN, TIMESTAMP_LEN, X25519_KEY_LEN,
};
use crate::handshake::{aead_open, aead_open_empty, aead_seal, aead_seal_empty, dh};
use crate::kdf::{hash, hash_three, hash_two, kdf1, kdf2, kdf3, kdf4};
use crate::kem::{decapsulate, encapsulate, parse_encapsulation_key, PqPublicKey, PqStaticKeyPair};
use crate::{
    AlphaError, HandshakeResult, PeerHandshakeState, PresharedKey, SessionKey, StaticKeyPair,
    Tai64n,
};

// Init2 field offsets (`SPEC.md` §4.7.2).
const INIT2_IDX_END: usize = SESSION_INDEX_LEN; // 4
const INIT2_EPUB_END: usize = INIT2_IDX_END + X25519_KEY_LEN; // 36
const INIT2_KPUB_END: usize = INIT2_EPUB_END + ML_KEM_768_PUB_KEY_LEN; // 1220
const INIT2_CT_R_END: usize = INIT2_KPUB_END + ML_KEM_768_CT_LEN; // 2308
const INIT2_ENC_STATIC_END: usize = INIT2_CT_R_END + X25519_KEY_LEN + AEAD_TAG_LEN; // 2356
const INIT2_ENC_TS_END: usize = INIT2_ENC_STATIC_END + TIMESTAMP_LEN + AEAD_TAG_LEN; // 2384

// Resp2 field offsets (`SPEC.md` §4.7.3).
const RESP2_SENDER_IDX_END: usize = SESSION_INDEX_LEN; // 4
const RESP2_RECV_IDX_END: usize = RESP2_SENDER_IDX_END + SESSION_INDEX_LEN; // 8
const RESP2_EPUB_END: usize = RESP2_RECV_IDX_END + X25519_KEY_LEN; // 40
const RESP2_KEM_CT_END: usize = RESP2_EPUB_END + ML_KEM_768_CT_LEN; // 1128
const RESP2_CT_I_END: usize = RESP2_KEM_CT_END + ML_KEM_768_CT_LEN; // 2216
const RESP2_ENC_EMPTY_END: usize = RESP2_CT_I_END + AEAD_TAG_LEN; // 2232

const _: () = assert!(INIT2_ENC_TS_END == INIT2_LEN);
const _: () = assert!(RESP2_ENC_EMPTY_END == RESP2_LEN);

/// Initiator state waiting for a matching Resp2 (`SPEC.md` §4.7.2–4.7.3).
///
/// All ephemeral secrets and chaining values are zeroized on drop.
pub struct Initiator2 {
    local_index: u32,
    ephemeral_secret: StaticSecret,
    kem_dk: DecapsulationKey<MlKem768Params>,
    ck: [u8; KEY_LEN],
    h: [u8; KEY_LEN],
    peer_static_pub: [u8; X25519_KEY_LEN],
    psk: PresharedKey,
}

impl Drop for Initiator2 {
    fn drop(&mut self) {
        self.ephemeral_secret.zeroize();
        self.ck.zeroize();
        self.h.zeroize();
        // `self.psk` and `kem_dk` are `ZeroizeOnDrop` (ml-kem feature `zeroize`).
    }
}

impl Initiator2 {
    /// Creates an Init2 message (2384 bytes) and returns the state waiting
    /// for Resp2 (`SPEC.md` §4.7.2).
    ///
    /// `peer_pq_pub` is the responder's static ML-KEM key `P_r.pub`, already
    /// validated by [`PqPublicKey::from_bytes`]. Randomness (ephemeral X25519
    /// key, ephemeral ML-KEM-768 key pair, encapsulation to `P_r`) is drawn
    /// from `rng` in that order. Production callers must pass `OsRng`
    /// (`CLAUDE.md` §6.10).
    pub fn initiate(
        static_key: &StaticKeyPair,
        peer_static_pub: [u8; X25519_KEY_LEN],
        peer_pq_pub: &PqPublicKey,
        psk: Option<PresharedKey>,
        local_index: u32,
        now: Tai64n,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, Box<[u8; INIT2_LEN]>), AlphaError> {
        let e_priv = StaticSecret::random_from_rng(&mut *rng);
        let e_pub = *PublicKey::from(&e_priv).as_bytes();
        let (kem_dk, kem_ek) = MlKem768::generate(&mut *rng);
        let k_pub = kem_ek.as_bytes();

        let psk = psk.unwrap_or_else(PresharedKey::zero);
        let peer_pub = PublicKey::from(peer_static_pub);

        let mut ck = Zeroizing::new(hash(PROTOCOL_INFO_V2));
        let mut h = Zeroizing::new(hash_two(&*ck, &peer_static_pub));
        *h = hash_two(&*h, peer_pq_pub.as_bytes());
        let idx_bytes = local_index.to_le_bytes();
        *h = hash_two(&*h, &idx_bytes);
        *h = hash_two(&*h, &e_pub);
        *ck = kdf1(&ck, &e_pub);
        *h = hash_two(&*h, k_pub.as_slice());

        // skem: only the holder of `P_r` can recover `ss_r`.
        let (ct_r, ss_r) = peer_pq_pub.encapsulate(&mut *rng)?;
        *h = hash_two(&*h, &ct_r);
        *ck = kdf1(&ck, &*ss_r);
        drop(ss_r);

        // es = DH(E_i.priv, S_r.pub)
        let es = Zeroizing::new(dh(&e_priv, &peer_pub)?);
        let (new_ck, k_raw) = kdf2(&ck, &*es);
        let k = Zeroizing::new(k_raw);
        *ck = new_ck;
        let enc_static: [u8; X25519_KEY_LEN + AEAD_TAG_LEN] =
            aead_seal(&k, &static_key.public_bytes(), &*h)?;
        *h = hash_two(&*h, &enc_static);

        // ss = DH(S_i.priv, S_r.pub)
        let ss = Zeroizing::new(dh(&static_key.secret, &peer_pub)?);
        let (new_ck, k_raw) = kdf2(&ck, &*ss);
        let k = Zeroizing::new(k_raw);
        *ck = new_ck;
        let enc_timestamp: [u8; TIMESTAMP_LEN + AEAD_TAG_LEN] =
            aead_seal(&k, &now.to_bytes(), &*h)?;
        *h = hash_two(&*h, &enc_timestamp);

        let mut msg = Box::new([0u8; INIT2_LEN]);
        msg[..INIT2_IDX_END].copy_from_slice(&idx_bytes);
        msg[INIT2_IDX_END..INIT2_EPUB_END].copy_from_slice(&e_pub);
        msg[INIT2_EPUB_END..INIT2_KPUB_END].copy_from_slice(k_pub.as_slice());
        msg[INIT2_KPUB_END..INIT2_CT_R_END].copy_from_slice(&ct_r);
        msg[INIT2_CT_R_END..INIT2_ENC_STATIC_END].copy_from_slice(&enc_static);
        msg[INIT2_ENC_STATIC_END..INIT2_ENC_TS_END].copy_from_slice(&enc_timestamp);

        let state = Self {
            local_index,
            ephemeral_secret: e_priv,
            kem_dk,
            ck: *ck,
            h: *h,
            peer_static_pub,
            psk,
        };
        Ok((state, msg))
    }

    /// Returns this pending handshake's local session identifier, which is
    /// also the `msg_id` of its Init2 and Resp2 parts (`SPEC.md` §6.2.1).
    #[must_use]
    pub const fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Processes a Resp2 message (2232 bytes) and derives the session keys
    /// (`SPEC.md` §4.7.3).
    ///
    /// Never mutates `self`, so a forged Resp2 with a matching
    /// `receiver_index` cannot destroy the pending handshake
    /// (`CLAUDE.md` §6.9).
    pub fn try_complete(
        &self,
        static_key: &StaticKeyPair,
        pq_static: &PqStaticKeyPair,
        resp: &[u8],
    ) -> Result<HandshakeResult, AlphaError> {
        if resp.len() < RESP2_LEN {
            return Err(AlphaError::PacketTooShort);
        }
        if resp.len() > RESP2_LEN {
            return Err(AlphaError::PacketTooLong);
        }

        let sender_idx_bytes: [u8; SESSION_INDEX_LEN] = resp
            .get(..RESP2_SENDER_IDX_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let recv_idx_bytes: [u8; SESSION_INDEX_LEN] = resp
            .get(RESP2_SENDER_IDX_END..RESP2_RECV_IDX_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let e_r_bytes: [u8; X25519_KEY_LEN] = resp
            .get(RESP2_RECV_IDX_END..RESP2_EPUB_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let kem_ct = resp
            .get(RESP2_EPUB_END..RESP2_KEM_CT_END)
            .ok_or(AlphaError::PacketTooShort)?;
        let ct_i = resp
            .get(RESP2_KEM_CT_END..RESP2_CT_I_END)
            .ok_or(AlphaError::PacketTooShort)?;
        let enc_empty = resp
            .get(RESP2_CT_I_END..RESP2_ENC_EMPTY_END)
            .ok_or(AlphaError::PacketTooShort)?;

        let remote_index = u32::from_le_bytes(sender_idx_bytes);
        if u32::from_le_bytes(recv_idx_bytes) != self.local_index {
            return Err(AlphaError::UnknownSession);
        }

        // Work on zeroizing local copies only (`CLAUDE.md` §6.9).
        let mut ck = Zeroizing::new(self.ck);
        let mut h = Zeroizing::new(self.h);

        *h = hash_three(&*h, &sender_idx_bytes, &recv_idx_bytes);
        *h = hash_two(&*h, &e_r_bytes);
        *ck = kdf1(&ck, &e_r_bytes);

        let e_r_pub = PublicKey::from(e_r_bytes);

        // ee = DH(E_i.priv, E_r.pub)
        let ee = Zeroizing::new(dh(&self.ephemeral_secret, &e_r_pub)?);
        *ck = kdf1(&ck, &*ee);

        // se = DH(S_i.priv, E_r.pub)
        let se = Zeroizing::new(dh(&static_key.secret, &e_r_pub)?);
        *ck = kdf1(&ck, &*se);

        // ekem: forward secrecy from the ephemeral ML-KEM key.
        let ss_e = decapsulate(&self.kem_dk, kem_ct)?;
        *h = hash_two(&*h, kem_ct);
        *ck = kdf1(&ck, &*ss_e);
        drop(ss_e);

        // skem: only the holder of `P_i` can recover `ss_i`.
        let ss_i = pq_static.decapsulate(ct_i)?;
        *h = hash_two(&*h, ct_i);
        *ck = kdf1(&ck, &*ss_i);
        drop(ss_i);

        let (new_ck, tau_raw, k_raw) = kdf3(&ck, self.psk.as_bytes());
        *ck = new_ck;
        let tau = Zeroizing::new(tau_raw);
        let k = Zeroizing::new(k_raw);
        *h = hash_two(&*h, &*tau);

        aead_open_empty(&k, enc_empty, &*h)?;
        *h = hash_two(&*h, enc_empty);

        Ok(split(
            &ck,
            self.local_index,
            remote_index,
            self.peer_static_pub,
        ))
    }
}

/// Processes an Init2 message (2384 bytes) on the responder side and builds
/// Resp2 (`SPEC.md` §4.7.2–4.7.4).
///
/// `lookup_peer` maps the decrypted `S_i.pub` to the peer's policy. The peer
/// must have a static ML-KEM key (`pq_public_key`), otherwise the Init2 is
/// rejected (`SPEC.md` §4.7.4). The returned [`Tai64n`] must be saved for that
/// peer only after this function returns `Ok`. Randomness (ephemeral X25519
/// key, encapsulation to `K_i`, encapsulation to `P_i`) is drawn from `rng` in
/// that order. Production callers must pass `OsRng` (`CLAUDE.md` §6.10).
#[allow(clippy::too_many_arguments)]
pub fn respond2<F>(
    static_key: &StaticKeyPair,
    pq_static: &PqStaticKeyPair,
    init: &[u8],
    local_index: u32,
    now: Tai64n,
    max_skew_secs: u64,
    rng: &mut impl CryptoRngCore,
    lookup_peer: F,
) -> Result<(Box<[u8; RESP2_LEN]>, HandshakeResult, Tai64n), AlphaError>
where
    F: FnOnce(&[u8; X25519_KEY_LEN]) -> Option<PeerHandshakeState>,
{
    if init.len() < INIT2_LEN {
        return Err(AlphaError::PacketTooShort);
    }
    if init.len() > INIT2_LEN {
        return Err(AlphaError::PacketTooLong);
    }

    let sender_idx_bytes: [u8; SESSION_INDEX_LEN] = init
        .get(..INIT2_IDX_END)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let e_i_bytes: [u8; X25519_KEY_LEN] = init
        .get(INIT2_IDX_END..INIT2_EPUB_END)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let k_i_bytes = init
        .get(INIT2_EPUB_END..INIT2_KPUB_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let ct_r = init
        .get(INIT2_KPUB_END..INIT2_CT_R_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let enc_static = init
        .get(INIT2_CT_R_END..INIT2_ENC_STATIC_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let enc_timestamp = init
        .get(INIT2_ENC_STATIC_END..INIT2_ENC_TS_END)
        .ok_or(AlphaError::PacketTooShort)?;

    let remote_index = u32::from_le_bytes(sender_idx_bytes);
    let e_i_pub = PublicKey::from(e_i_bytes);
    // FIPS 203 §7.2 check of the ephemeral key before any other work (`SPEC.md` §3).
    let kem_ek = parse_encapsulation_key(k_i_bytes)?;

    let mut ck = Zeroizing::new(hash(PROTOCOL_INFO_V2));
    let mut h = Zeroizing::new(hash_two(&*ck, &static_key.public_bytes()));
    *h = hash_two(&*h, pq_static.public_key().as_bytes());
    *h = hash_two(&*h, &sender_idx_bytes);
    *h = hash_two(&*h, &e_i_bytes);
    *ck = kdf1(&ck, &e_i_bytes);
    *h = hash_two(&*h, k_i_bytes);

    // skem: ss_r = Decaps(P_r, ct_r).
    let ss_r = pq_static.decapsulate(ct_r)?;
    *h = hash_two(&*h, ct_r);
    *ck = kdf1(&ck, &*ss_r);
    drop(ss_r);

    // es = DH(S_r.priv, E_i.pub)
    let es = Zeroizing::new(dh(&static_key.secret, &e_i_pub)?);
    let (new_ck, k_raw) = kdf2(&ck, &*es);
    let k = Zeroizing::new(k_raw);
    *ck = new_ck;

    let mut s_i_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
    aead_open(&k, enc_static, &*h, &mut s_i_bytes)?;
    *h = hash_two(&*h, enc_static);

    let PeerHandshakeState {
        psk,
        last_timestamp,
        pq_public_key,
    } = lookup_peer(&s_i_bytes).ok_or(AlphaError::AuthenticationFailed)?;
    // A peer without a static ML-KEM key may not use v0.2 (`SPEC.md` §4.7.4).
    let p_i_pub = pq_public_key.ok_or(AlphaError::AuthenticationFailed)?;
    let s_i_pub = PublicKey::from(*s_i_bytes);

    // ss = DH(S_r.priv, S_i.pub)
    let ss = Zeroizing::new(dh(&static_key.secret, &s_i_pub)?);
    let (new_ck, k_raw) = kdf2(&ck, &*ss);
    let k = Zeroizing::new(k_raw);
    *ck = new_ck;

    let mut ts_bytes = Zeroizing::new([0u8; TIMESTAMP_LEN]);
    aead_open(&k, enc_timestamp, &*h, &mut ts_bytes)?;
    *h = hash_two(&*h, enc_timestamp);

    let timestamp = Tai64n::from_bytes(&*ts_bytes)?;
    timestamp.validate(now, last_timestamp, max_skew_secs)?;

    // Build Resp2 (`SPEC.md` §4.7.3).
    let local_idx_bytes = local_index.to_le_bytes();
    *h = hash_three(&*h, &local_idx_bytes, &sender_idx_bytes);

    let e_r_priv = Zeroizing::new(StaticSecret::random_from_rng(&mut *rng));
    let e_r_pub = *PublicKey::from(&*e_r_priv).as_bytes();
    *h = hash_two(&*h, &e_r_pub);
    *ck = kdf1(&ck, &e_r_pub);

    // ee = DH(E_r.priv, E_i.pub)
    let ee = Zeroizing::new(dh(&e_r_priv, &e_i_pub)?);
    *ck = kdf1(&ck, &*ee);

    // se = DH(E_r.priv, S_i.pub)
    let se = Zeroizing::new(dh(&e_r_priv, &s_i_pub)?);
    *ck = kdf1(&ck, &*se);
    drop(e_r_priv);

    // ekem: encapsulation to the initiator's ephemeral key.
    let (kem_ct, ss_e) = encapsulate(&kem_ek, &mut *rng)?;
    *h = hash_two(&*h, &kem_ct);
    *ck = kdf1(&ck, &*ss_e);
    drop(ss_e);

    // skem: encapsulation to the initiator's static key `P_i`.
    let (ct_i, ss_i) = p_i_pub.encapsulate(&mut *rng)?;
    *h = hash_two(&*h, &ct_i);
    *ck = kdf1(&ck, &*ss_i);
    drop(ss_i);

    let psk = psk.unwrap_or_else(PresharedKey::zero);
    let (new_ck, tau_raw, k_raw) = kdf3(&ck, psk.as_bytes());
    *ck = new_ck;
    let tau = Zeroizing::new(tau_raw);
    let k = Zeroizing::new(k_raw);
    *h = hash_two(&*h, &*tau);

    let enc_empty = aead_seal_empty(&k, &*h)?;
    *h = hash_two(&*h, &enc_empty);

    let result = split(&ck, local_index, remote_index, *s_i_bytes);

    let mut msg = Box::new([0u8; RESP2_LEN]);
    msg[..RESP2_SENDER_IDX_END].copy_from_slice(&local_idx_bytes);
    msg[RESP2_SENDER_IDX_END..RESP2_RECV_IDX_END].copy_from_slice(&sender_idx_bytes);
    msg[RESP2_RECV_IDX_END..RESP2_EPUB_END].copy_from_slice(&e_r_pub);
    msg[RESP2_EPUB_END..RESP2_KEM_CT_END].copy_from_slice(&kem_ct);
    msg[RESP2_KEM_CT_END..RESP2_CT_I_END].copy_from_slice(&ct_i);
    msg[RESP2_CT_I_END..RESP2_ENC_EMPTY_END].copy_from_slice(&enc_empty);

    Ok((msg, result, timestamp))
}

/// Derives the four session keys from the final chaining key
/// (`SPEC.md` §4.7.3, last line).
fn split(
    ck: &[u8; KEY_LEN],
    local_index: u32,
    remote_index: u32,
    peer_static_pub: [u8; X25519_KEY_LEN],
) -> HandshakeResult {
    let (k_i2r, k_r2i, h_i2r, h_r2i) = kdf4(ck, &[]);
    let key_i2r = Zeroizing::new(k_i2r);
    let key_r2i = Zeroizing::new(k_r2i);
    let hp_i2r = Zeroizing::new(h_i2r);
    let hp_r2i = Zeroizing::new(h_r2i);
    HandshakeResult {
        key_i2r: SessionKey::from_bytes(*key_i2r),
        key_r2i: SessionKey::from_bytes(*key_r2i),
        hp_i2r: SessionKey::from_bytes(*hp_i2r),
        hp_r2i: SessionKey::from_bytes(*hp_r2i),
        local_index,
        remote_index,
        peer_static_pub,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        HANDSHAKE_CLOCK_SKEW_SECS, INIT_LEN, ML_KEM_SEED_LEN, PSK_LEN, RESP_LEN,
    };
    use crate::kem::PqSeed;
    use crate::{respond, Initiator};
    use rand_core::{CryptoRng, RngCore};
    use subtle::ConstantTimeEq;

    /// Deterministic PRNG strictly for reproducible tests (SplitMix64).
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

    /// Static keys of both sides: X25519 and ML-KEM.
    struct Keys {
        s_i: StaticKeyPair,
        s_r: StaticKeyPair,
        p_i: PqStaticKeyPair,
        p_r: PqStaticKeyPair,
    }

    fn keys() -> Keys {
        Keys {
            s_i: StaticKeyPair::from_secret_bytes([0x11; X25519_KEY_LEN]),
            s_r: StaticKeyPair::from_secret_bytes([0x22; X25519_KEY_LEN]),
            p_i: PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x33; ML_KEM_SEED_LEN])),
            p_r: PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x44; ML_KEM_SEED_LEN])),
        }
    }

    fn now() -> Tai64n {
        Tai64n::from_unix(1_700_000_000, 123_456_789).unwrap()
    }

    fn state_for(p_i_pub: Option<&PqPublicKey>, psk: Option<[u8; PSK_LEN]>) -> PeerHandshakeState {
        PeerHandshakeState {
            psk: psk.map(PresharedKey::from_bytes),
            last_timestamp: None,
            pq_public_key: p_i_pub.cloned(),
        }
    }

    fn init(k: &Keys, psk: Option<[u8; PSK_LEN]>, seed: u64) -> (Initiator2, Box<[u8; INIT2_LEN]>) {
        Initiator2::initiate(
            &k.s_i,
            k.s_r.public_bytes(),
            k.p_r.public_key(),
            psk.map(PresharedKey::from_bytes),
            0x1122_3344,
            now(),
            &mut TestRng(seed),
        )
        .unwrap()
    }

    fn respond_ok(
        k: &Keys,
        init_msg: &[u8],
        psk: Option<[u8; PSK_LEN]>,
    ) -> Result<(Box<[u8; RESP2_LEN]>, HandshakeResult, Tai64n), AlphaError> {
        let s_i_pub = k.s_i.public_bytes();
        let p_i_pub = k.p_i.public_key().clone();
        respond2(
            &k.s_r,
            &k.p_r,
            init_msg,
            0x5566_7788,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(900),
            |pk| (pk == &s_i_pub).then(|| state_for(Some(&p_i_pub), psk)),
        )
    }

    fn assert_same_keys(a: &HandshakeResult, b: &HandshakeResult) {
        assert!(bool::from(a.key_i2r.ct_eq(&b.key_i2r)));
        assert!(bool::from(a.key_r2i.ct_eq(&b.key_r2i)));
        assert!(bool::from(a.hp_i2r.ct_eq(&b.hp_i2r)));
        assert!(bool::from(a.hp_r2i.ct_eq(&b.hp_r2i)));
    }

    #[test]
    fn full_handshake_matches_keys_and_exchanges_data() {
        let k = keys();
        let (state, init_msg) = init(&k, None, 1);
        let (resp_msg, r_res, ts) = respond_ok(&k, &*init_msg, None).unwrap();
        assert_eq!(ts, now());
        let i_res = state.try_complete(&k.s_i, &k.p_i, &*resp_msg).unwrap();
        assert_same_keys(&i_res, &r_res);
        assert_eq!(i_res.local_index, r_res.remote_index);
        assert_eq!(i_res.remote_index, r_res.local_index);
        assert_eq!(r_res.peer_static_pub, k.s_i.public_bytes());
        assert_eq!(i_res.peer_static_pub, k.s_r.public_bytes());

        let mut i_sess = i_res.into_initiator_session();
        let mut r_sess = r_res.into_responder_session();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        i_sess.encrypt_packet(b"ping", 0, &mut wire).unwrap();
        r_sess.decrypt_packet(&wire, &mut plain).unwrap();
        assert_eq!(plain, b"ping");
        r_sess.encrypt_packet(b"pong", 4, &mut wire).unwrap();
        i_sess.decrypt_packet(&wire, &mut plain).unwrap();
        assert_eq!(plain, b"pong");
    }

    #[test]
    fn full_handshake_with_psk_matches_keys() {
        let k = keys();
        let psk = Some([0xAB; PSK_LEN]);
        let (state, init_msg) = init(&k, psk, 2);
        let (resp_msg, r_res, _) = respond_ok(&k, &*init_msg, psk).unwrap();
        let i_res = state.try_complete(&k.s_i, &k.p_i, &*resp_msg).unwrap();
        assert_same_keys(&i_res, &r_res);
    }

    /// Each v0.2 message carries exactly one more ML-KEM ciphertext than v0.1.
    #[test]
    fn v2_messages_differ_in_size_from_v1() {
        assert_eq!(INIT2_LEN, INIT_LEN + ML_KEM_768_CT_LEN);
        assert_eq!(RESP2_LEN, RESP_LEN + ML_KEM_768_CT_LEN);
    }

    #[test]
    fn negative_mismatched_psk_rejected() {
        let k = keys();
        let (state, init_msg) = init(&k, Some([0x11; PSK_LEN]), 3);
        let (resp_msg, _, _) = respond_ok(&k, &*init_msg, Some([0x22; PSK_LEN])).unwrap();
        assert_eq!(
            state.try_complete(&k.s_i, &k.p_i, &*resp_msg).err(),
            Some(AlphaError::AuthenticationFailed)
        );
    }

    /// An impostor that has the responder's X25519 key (for example a quantum
    /// attacker) but not its ML-KEM key cannot read Init2.
    #[test]
    fn negative_impostor_without_responder_pq_key_rejected() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 4);
        let wrong_p_r = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x55; ML_KEM_SEED_LEN]));
        let p_i_pub = k.p_i.public_key().clone();
        let res = respond2(
            &k.s_r,
            &wrong_p_r,
            &*init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(5),
            |_| Some(state_for(Some(&p_i_pub), None)),
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
    }

    /// An impostor that has the initiator's X25519 key but not its ML-KEM key
    /// cannot derive the session keys from Resp2.
    #[test]
    fn negative_impostor_without_initiator_pq_key_rejected() {
        let k = keys();
        let (state, init_msg) = init(&k, None, 6);
        let (resp_msg, _, _) = respond_ok(&k, &*init_msg, None).unwrap();
        let wrong_p_i = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x66; ML_KEM_SEED_LEN]));
        assert_eq!(
            state.try_complete(&k.s_i, &wrong_p_i, &*resp_msg).err(),
            Some(AlphaError::AuthenticationFailed)
        );
        // The real key still completes the same pending handshake.
        assert!(state.try_complete(&k.s_i, &k.p_i, &*resp_msg).is_ok());
    }

    #[test]
    fn negative_wrong_responder_x25519_key_rejected() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 7);
        let wrong_s_r = StaticKeyPair::from_secret_bytes([0x77; X25519_KEY_LEN]);
        let p_i_pub = k.p_i.public_key().clone();
        let res = respond2(
            &wrong_s_r,
            &k.p_r,
            &*init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(8),
            |_| Some(state_for(Some(&p_i_pub), None)),
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
    }

    #[test]
    fn negative_unknown_initiator_rejected() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 9);
        let res = respond2(
            &k.s_r,
            &k.p_r,
            &*init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(10),
            |_| None,
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
    }

    /// `SPEC.md` §4.7.4: Init2 from a peer without a configured ML-KEM key is
    /// rejected.
    #[test]
    fn negative_peer_without_pq_key_rejected_in_v2() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 11);
        let res = respond2(
            &k.s_r,
            &k.p_r,
            &*init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(12),
            |_| Some(state_for(None, None)),
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
    }

    /// `SPEC.md` §4.7.4: v0.1 Init from a peer with a configured ML-KEM key is
    /// rejected (downgrade protection), before the timestamp is accepted.
    #[test]
    fn negative_downgrade_to_v1_rejected() {
        let k = keys();
        let (_, init_msg) = Initiator::initiate(
            &k.s_i,
            k.s_r.public_bytes(),
            None,
            1,
            now(),
            &mut TestRng(13),
        )
        .unwrap();
        let p_i_pub = k.p_i.public_key().clone();
        let res = respond(
            &k.s_r,
            &init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(14),
            |_| Some(state_for(Some(&p_i_pub), None)),
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
        // Without the ML-KEM key the same Init is accepted by v0.1.
        let res = respond(
            &k.s_r,
            &init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(14),
            |_| Some(state_for(None, None)),
        );
        assert!(res.is_ok());
    }

    #[test]
    fn negative_replay_and_timestamp_checks() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 15);
        let p_i_pub = k.p_i.public_key().clone();
        let (_, _, ts) = respond_ok(&k, &*init_msg, None).unwrap();

        let replay = respond2(
            &k.s_r,
            &k.p_r,
            &*init_msg,
            3,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(16),
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: Some(ts),
                    pq_public_key: Some(p_i_pub.clone()),
                })
            },
        );
        assert_eq!(replay.err(), Some(AlphaError::InvalidTimestamp));

        let future = Tai64n::from_unix(1_700_000_000 + HANDSHAKE_CLOCK_SKEW_SECS + 1, 0).unwrap();
        let stale = respond2(
            &k.s_r,
            &k.p_r,
            &*init_msg,
            4,
            future,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(17),
            |_| Some(state_for(Some(&p_i_pub), None)),
        );
        assert_eq!(stale.err(), Some(AlphaError::InvalidTimestamp));
    }

    #[test]
    fn negative_corrupted_bytes_in_init2_and_resp2_rejected() {
        let k = keys();
        let (state, init_msg) = init(&k, None, 18);

        // Every field of Init2: index, E_i, K_i, ct_r, enc_static, enc_timestamp.
        for pos in [
            0, 3, 4, 35, 36, 700, 1219, 1220, 1800, 2307, 2308, 2355, 2356, 2383,
        ] {
            let mut bad = init_msg.clone();
            bad[pos] ^= 0x01;
            assert!(
                respond_ok(&k, &*bad, None).is_err(),
                "corrupted Init2 byte at {pos} must fail"
            );
        }

        let (resp_msg, _, _) = respond_ok(&k, &*init_msg, None).unwrap();
        // Every field of Resp2: sender, receiver, E_r, kem_ct, ct_i, enc_empty.
        for pos in [
            0, 3, 4, 7, 8, 39, 40, 600, 1127, 1128, 1700, 2215, 2216, 2231,
        ] {
            let mut bad = resp_msg.clone();
            bad[pos] ^= 0x01;
            assert!(
                state.try_complete(&k.s_i, &k.p_i, &*bad).is_err(),
                "corrupted Resp2 byte at {pos} must fail"
            );
        }

        // The pending state survives all forged Resp2 (`CLAUDE.md` §6.9).
        assert!(state.try_complete(&k.s_i, &k.p_i, &*resp_msg).is_ok());
    }

    /// `SPEC.md` §3: an ephemeral key that fails the FIPS 203 §7.2 check is
    /// rejected, also in v0.1.
    #[test]
    fn negative_invalid_ephemeral_kem_key_rejected() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 19);
        let mut bad = init_msg.clone();
        bad[INIT2_EPUB_END] = 0xFF;
        bad[INIT2_EPUB_END + 1] |= 0x0F;
        assert_eq!(
            respond_ok(&k, &*bad, None).err(),
            Some(AlphaError::AuthenticationFailed)
        );

        let (_, v1_init) = Initiator::initiate(
            &k.s_i,
            k.s_r.public_bytes(),
            None,
            1,
            now(),
            &mut TestRng(20),
        )
        .unwrap();
        let mut bad_v1 = v1_init;
        bad_v1[INIT2_EPUB_END] = 0xFF;
        bad_v1[INIT2_EPUB_END + 1] |= 0x0F;
        let res = respond(
            &k.s_r,
            &bad_v1,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(21),
            |_| Some(state_for(None, None)),
        );
        assert_eq!(res.err(), Some(AlphaError::AuthenticationFailed));
    }

    #[test]
    fn negative_wrong_receiver_index_is_unknown_session() {
        let k = keys();
        let (state, init_msg) = init(&k, None, 22);
        let (resp_msg, _, _) = respond_ok(&k, &*init_msg, None).unwrap();
        let mut bad = resp_msg.clone();
        bad[RESP2_SENDER_IDX_END] ^= 0xFF;
        assert_eq!(
            state.try_complete(&k.s_i, &k.p_i, &*bad).err(),
            Some(AlphaError::UnknownSession)
        );
    }

    #[test]
    fn negative_truncated_oversized_and_v1_sized_messages_rejected() {
        let k = keys();
        let (state, init_msg) = init(&k, None, 23);
        assert_eq!(
            respond_ok(&k, &init_msg[..INIT2_LEN - 1], None).err(),
            Some(AlphaError::PacketTooShort)
        );
        let mut long = init_msg.to_vec();
        long.push(0);
        assert_eq!(
            respond_ok(&k, &long, None).err(),
            Some(AlphaError::PacketTooLong)
        );
        assert_eq!(
            respond_ok(&k, &[0u8; INIT_LEN], None).err(),
            Some(AlphaError::PacketTooShort)
        );

        let (resp_msg, _, _) = respond_ok(&k, &*init_msg, None).unwrap();
        assert_eq!(
            state
                .try_complete(&k.s_i, &k.p_i, &resp_msg[..RESP2_LEN - 1])
                .err(),
            Some(AlphaError::PacketTooShort)
        );
        let mut long = resp_msg.to_vec();
        long.push(0);
        assert_eq!(
            state.try_complete(&k.s_i, &k.p_i, &long).err(),
            Some(AlphaError::PacketTooLong)
        );
        assert_eq!(
            state.try_complete(&k.s_i, &k.p_i, &[0u8; RESP_LEN]).err(),
            Some(AlphaError::PacketTooShort)
        );

        // A v0.2 message is never accepted by the v0.1 functions.
        let res = respond(
            &k.s_r,
            &*init_msg,
            2,
            now(),
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut TestRng(24),
            |_| Some(state_for(None, None)),
        );
        assert_eq!(res.err(), Some(AlphaError::PacketTooLong));
    }

    /// Init2 hides the initiator's identity behind `ss_r`: without `P_r` the
    /// `enc_static` key cannot be derived even with `S_r` (checked above), and
    /// the X25519 public key never appears in clear.
    #[test]
    fn init2_does_not_contain_initiator_static_key_in_clear() {
        let k = keys();
        let (_, init_msg) = init(&k, None, 25);
        let s_i_pub = k.s_i.public_bytes();
        assert!(!init_msg
            .windows(X25519_KEY_LEN)
            .any(|w| w == s_i_pub.as_slice()));
    }

    #[test]
    fn initiator_state_is_independent_of_rng_across_attempts() {
        let k = keys();
        let (a, msg_a) = init(&k, None, 26);
        let (b, msg_b) = init(&k, None, 27);
        assert_ne!(*msg_a, *msg_b);
        let (resp_b, _, _) = respond_ok(&k, &*msg_b, None).unwrap();
        // Resp2 for one attempt does not complete another attempt with the
        // same index.
        assert!(a.try_complete(&k.s_i, &k.p_i, &*resp_b).is_err());
        assert!(b.try_complete(&k.s_i, &k.p_i, &*resp_b).is_ok());
    }
}
