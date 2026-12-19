//! Hybrid X25519 + ML-KEM-768 handshake v0.1 (`SPEC.md` v0.2.0, §3.1, §3.2, §4.1–4.6).
//!
//! The post-quantum handshake v0.2 (§4.7) lives in [`crate::handshake_v2`] and
//! reuses the timestamp, key and AEAD helpers from this module.
//!
//! Built on Noise IK with an ephemeral ML-KEM-768 key exchange and optional
//! 32-byte preshared key (`psk`). All secret state is zeroized on drop and
//! never implements `Debug`, `Display`, or `Clone` (`CLAUDE.md` §6.4, §6.6).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::CryptoRngCore;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{
    AEAD_TAG_LEN, INIT_LEN, KEY_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_PUB_KEY_LEN, PROTOCOL_INFO,
    RESP_LEN, SESSION_INDEX_LEN, TIMESTAMP_LEN, X25519_KEY_LEN,
};
use crate::kdf::{hash, hash_three, hash_two, kdf1, kdf2, kdf3, kdf4};
use crate::kem::{encapsulate, parse_encapsulation_key, PqPublicKey};
use crate::{AlphaError, PresharedKey, Session, SessionKey};

// Init field offsets (`SPEC.md` §4.2).
const INIT_IDX_END: usize = SESSION_INDEX_LEN; // 4
const INIT_EPUB_END: usize = INIT_IDX_END + X25519_KEY_LEN; // 36
const INIT_KPUB_END: usize = INIT_EPUB_END + ML_KEM_768_PUB_KEY_LEN; // 1220
const INIT_ENC_STATIC_END: usize = INIT_KPUB_END + X25519_KEY_LEN + AEAD_TAG_LEN; // 1268
const INIT_ENC_TS_END: usize = INIT_ENC_STATIC_END + TIMESTAMP_LEN + AEAD_TAG_LEN; // 1296

// Resp field offsets (`SPEC.md` §4.3).
const RESP_SENDER_IDX_END: usize = SESSION_INDEX_LEN; // 4
const RESP_RECV_IDX_END: usize = RESP_SENDER_IDX_END + SESSION_INDEX_LEN; // 8
const RESP_EPUB_END: usize = RESP_RECV_IDX_END + X25519_KEY_LEN; // 40
const RESP_KEM_CT_END: usize = RESP_EPUB_END + ML_KEM_768_CT_LEN; // 1128
const RESP_ENC_EMPTY_END: usize = RESP_KEM_CT_END + AEAD_TAG_LEN; // 1144

/// Number of nanoseconds in one second.
const NANOS_PER_SEC: u32 = 1_000_000_000;

/// Offset added to Unix seconds to produce TAI64 seconds (`2^62`).
const TAI64_EPOCH_OFFSET: u64 = 1u64 << 62;

/// TAI64N timestamp used to prevent handshake replay (`SPEC.md` §4.4).
///
/// Encoded on the wire in **big-endian** (the sole exception to little-endian
/// encoding, `SPEC.md` §3.2): 8-byte TAI64 seconds followed by 4-byte nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tai64n {
    seconds: u64,
    nanos: u32,
}

impl Tai64n {
    /// Constructs a `Tai64n` from raw TAI64 seconds and nanoseconds.
    ///
    /// Returns [`AlphaError::InvalidTimestamp`] if `nanos >= 1_000_000_000`.
    pub fn new(seconds: u64, nanos: u32) -> Result<Self, AlphaError> {
        if nanos >= NANOS_PER_SEC {
            return Err(AlphaError::InvalidTimestamp);
        }
        Ok(Self { seconds, nanos })
    }

    /// Constructs a `Tai64n` from Unix seconds and nanoseconds (without leap-second table).
    pub fn from_unix(unix_secs: u64, nanos: u32) -> Result<Self, AlphaError> {
        let seconds = unix_secs
            .checked_add(TAI64_EPOCH_OFFSET)
            .ok_or(AlphaError::InvalidTimestamp)?;
        Self::new(seconds, nanos)
    }

    /// Encodes the timestamp as 12 big-endian bytes (`SPEC.md` §4.4).
    #[must_use]
    pub fn to_bytes(self) -> [u8; TIMESTAMP_LEN] {
        let mut out = [0u8; TIMESTAMP_LEN];
        out[..8].copy_from_slice(&self.seconds.to_be_bytes());
        out[8..].copy_from_slice(&self.nanos.to_be_bytes());
        out
    }

    /// Parses a 12-byte big-endian TAI64N timestamp (`SPEC.md` §4.4).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AlphaError> {
        let sec_bytes: [u8; 8] = bytes
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::InvalidTimestamp)?;
        let ns_bytes: [u8; 4] = bytes
            .get(8..TIMESTAMP_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::InvalidTimestamp)?;
        if bytes.len() != TIMESTAMP_LEN {
            return Err(AlphaError::InvalidTimestamp);
        }
        Self::new(u64::from_be_bytes(sec_bytes), u32::from_be_bytes(ns_bytes))
    }

    /// Validates this timestamp against `now`, the peer's `last_accepted` timestamp,
    /// and the maximum allowed clock skew in seconds (`SPEC.md` §4.4).
    pub fn validate(
        self,
        now: Self,
        last_accepted: Option<Self>,
        max_skew_secs: u64,
    ) -> Result<(), AlphaError> {
        if let Some(prev) = last_accepted {
            if self <= prev {
                return Err(AlphaError::InvalidTimestamp);
            }
        }

        let (abs_secs, abs_nanos) = abs_diff(self, now);
        if abs_secs > max_skew_secs || (abs_secs == max_skew_secs && abs_nanos > 0) {
            return Err(AlphaError::InvalidTimestamp);
        }

        Ok(())
    }
}

fn abs_diff(a: Tai64n, b: Tai64n) -> (u64, u32) {
    let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
    if hi.nanos >= lo.nanos {
        (hi.seconds - lo.seconds, hi.nanos - lo.nanos)
    } else {
        (
            hi.seconds - lo.seconds - 1,
            hi.nanos + NANOS_PER_SEC - lo.nanos,
        )
    }
}

/// Static X25519 key pair held by an initiator or responder (`SPEC.md` §4.1).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticKeyPair {
    pub(crate) secret: StaticSecret,
    #[zeroize(skip)]
    public: PublicKey,
}

impl StaticKeyPair {
    /// Generates a new random static X25519 key pair from `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let secret = StaticSecret::random_from_rng(rng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Constructs a static key pair from raw 32-byte secret key material.
    #[must_use]
    pub fn from_secret_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Returns the raw 32-byte public key.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; X25519_KEY_LEN] {
        *self.public.as_bytes()
    }
}

/// Completed handshake output containing directional data and header-protection
/// keys (`SPEC.md` §4.3).
///
/// Deliberately omits `Debug`, `Display`, and `Clone` (`CLAUDE.md` §6.4, §6.6).
pub struct HandshakeResult {
    /// Data AEAD key from initiator to responder.
    pub key_i2r: SessionKey,
    /// Data AEAD key from responder to initiator.
    pub key_r2i: SessionKey,
    /// Header protection mask key from initiator to responder (`SPEC.md` §6.3).
    pub hp_i2r: SessionKey,
    /// Header protection mask key from responder to initiator (`SPEC.md` §6.3).
    pub hp_r2i: SessionKey,
    /// This endpoint's session identifier (`receiver_index` for incoming packets).
    pub local_index: u32,
    /// Peer's session identifier (`receiver_index` for outgoing packets).
    pub remote_index: u32,
    /// Peer's static X25519 public key (`S_r.pub` for initiator, `S_i.pub` for responder).
    pub peer_static_pub: [u8; X25519_KEY_LEN],
}

impl HandshakeResult {
    /// Builds an initiator [`Session`] (sends with `key_i2r`/`hp_i2r`, receives with `key_r2i`/`hp_r2i`).
    #[must_use]
    pub fn into_initiator_session(self) -> Session {
        Session::new(
            self.local_index,
            self.remote_index,
            self.key_i2r,
            self.key_r2i,
            self.hp_i2r,
            self.hp_r2i,
        )
    }

    /// Builds a responder [`Session`] (sends with `key_r2i`/`hp_r2i`, receives with `key_i2r`/`hp_i2r`).
    #[must_use]
    pub fn into_responder_session(self) -> Session {
        Session::new(
            self.local_index,
            self.remote_index,
            self.key_r2i,
            self.key_i2r,
            self.hp_r2i,
            self.hp_i2r,
        )
    }
}

/// Peer policy data returned by the responder's lookup callback when an Init
/// message's static public key is decrypted (`SPEC.md` §4.2, §4.4).
pub struct PeerHandshakeState {
    /// Optional preshared key configured for this peer.
    pub psk: Option<PresharedKey>,
    /// Last accepted TAI64N timestamp for this peer, if any.
    pub last_timestamp: Option<Tai64n>,
    /// The peer's static ML-KEM-768 public key `P_i.pub`, if configured
    /// (`SPEC.md` §4.7.4). A peer with this key must use handshake v0.2:
    /// [`respond`] (v0.1) rejects it, [`crate::handshake_v2::respond2`] requires it.
    pub pq_public_key: Option<PqPublicKey>,
}

/// Initiator state waiting for a matching `Resp` message (`SPEC.md` §4.2–4.3).
///
/// All ephemeral secrets and chaining values are zeroized on drop.
pub struct Initiator {
    local_index: u32,
    ephemeral_secret: StaticSecret,
    kem_dk: DecapsulationKey<MlKem768Params>,
    ck: [u8; KEY_LEN],
    h: [u8; KEY_LEN],
    peer_static_pub: [u8; X25519_KEY_LEN],
    psk: PresharedKey,
}

impl Drop for Initiator {
    fn drop(&mut self) {
        self.ephemeral_secret.zeroize();
        self.ck.zeroize();
        self.h.zeroize();
        // `self.psk` and `kem_dk` are `ZeroizeOnDrop` (ml-kem feature `zeroize`).
    }
}

impl Initiator {
    /// Creates an `Init` message (`1296` bytes) and returns the state waiting for `Resp`.
    ///
    /// Randomness (ephemeral X25519 key, ephemeral ML-KEM-768 key pair) is drawn
    /// from `rng`. Production callers must pass `OsRng` (`CLAUDE.md` §6.10).
    pub fn initiate(
        static_key: &StaticKeyPair,
        peer_static_pub: [u8; X25519_KEY_LEN],
        psk: Option<PresharedKey>,
        local_index: u32,
        now: Tai64n,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, [u8; INIT_LEN]), AlphaError> {
        let e_priv = StaticSecret::random_from_rng(&mut *rng);
        let e_pub = *PublicKey::from(&e_priv).as_bytes();
        let (kem_dk, kem_ek) = MlKem768::generate(&mut *rng);
        let k_pub = kem_ek.as_bytes();

        let psk = psk.unwrap_or_else(PresharedKey::zero);
        let peer_pub = PublicKey::from(peer_static_pub);

        let mut ck = Zeroizing::new(hash(PROTOCOL_INFO));
        let mut h = Zeroizing::new(hash_two(&*ck, &peer_static_pub));
        let idx_bytes = local_index.to_le_bytes();
        *h = hash_two(&*h, &idx_bytes);
        *h = hash_two(&*h, &e_pub);
        *ck = kdf1(&ck, &e_pub);
        *h = hash_two(&*h, k_pub.as_slice());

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
        let ts_bytes = now.to_bytes();
        let enc_timestamp: [u8; TIMESTAMP_LEN + AEAD_TAG_LEN] = aead_seal(&k, &ts_bytes, &*h)?;
        *h = hash_two(&*h, &enc_timestamp);

        let mut init_msg = [0u8; INIT_LEN];
        init_msg[..INIT_IDX_END].copy_from_slice(&idx_bytes);
        init_msg[INIT_IDX_END..INIT_EPUB_END].copy_from_slice(&e_pub);
        init_msg[INIT_EPUB_END..INIT_KPUB_END].copy_from_slice(k_pub.as_slice());
        init_msg[INIT_KPUB_END..INIT_ENC_STATIC_END].copy_from_slice(&enc_static);
        init_msg[INIT_ENC_STATIC_END..INIT_ENC_TS_END].copy_from_slice(&enc_timestamp);

        let state = Self {
            local_index,
            ephemeral_secret: e_priv,
            kem_dk,
            ck: *ck,
            h: *h,
            peer_static_pub,
            psk,
        };
        Ok((state, init_msg))
    }

    /// Returns this pending handshake's local session identifier.
    #[must_use]
    pub const fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Processes a `Resp` message (`1144` bytes) and derives final session keys
    /// without mutating `self` on failure (`CLAUDE.md` §6.9).
    ///
    /// A forged `Resp` with a matching `receiver_index` will therefore not
    /// destroy the pending handshake state. Callers should drop `self` only
    /// after this method returns `Ok`.
    pub fn try_complete(
        &self,
        static_key: &StaticKeyPair,
        resp: &[u8],
    ) -> Result<HandshakeResult, AlphaError> {
        if resp.len() < RESP_LEN {
            return Err(AlphaError::PacketTooShort);
        }
        if resp.len() > RESP_LEN {
            return Err(AlphaError::PacketTooLong);
        }

        let sender_idx_bytes: [u8; SESSION_INDEX_LEN] = resp
            .get(..RESP_SENDER_IDX_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let recv_idx_bytes: [u8; SESSION_INDEX_LEN] = resp
            .get(RESP_SENDER_IDX_END..RESP_RECV_IDX_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let e_r_bytes: [u8; X25519_KEY_LEN] = resp
            .get(RESP_RECV_IDX_END..RESP_EPUB_END)
            .and_then(|s| s.try_into().ok())
            .ok_or(AlphaError::PacketTooShort)?;
        let kem_ct_bytes = resp
            .get(RESP_EPUB_END..RESP_KEM_CT_END)
            .ok_or(AlphaError::PacketTooShort)?;
        let enc_empty = resp
            .get(RESP_KEM_CT_END..RESP_ENC_EMPTY_END)
            .ok_or(AlphaError::PacketTooShort)?;

        let remote_index = u32::from_le_bytes(sender_idx_bytes);
        let receiver_index = u32::from_le_bytes(recv_idx_bytes);
        if receiver_index != self.local_index {
            return Err(AlphaError::UnknownSession);
        }

        // Work purely on zeroizing local copies so `self` is never corrupted
        // by a forged or invalid Resp (`CLAUDE.md` §6.9).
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

        // ML-KEM-768 decapsulation (implicit rejection on tampered ciphertext).
        let kem_ct = ml_kem::Ciphertext::<MlKem768>::try_from(kem_ct_bytes)
            .map_err(|_| AlphaError::AuthenticationFailed)?;
        let mut ss_pq = self
            .kem_dk
            .decapsulate(&kem_ct)
            .map_err(|_| AlphaError::AuthenticationFailed)?;
        *h = hash_two(&*h, kem_ct_bytes);
        *ck = kdf1(&ck, ss_pq.as_slice());
        ss_pq.zeroize();

        let (new_ck, tau_raw, k_raw) = kdf3(&ck, self.psk.as_bytes());
        *ck = new_ck;
        let tau = Zeroizing::new(tau_raw);
        let k = Zeroizing::new(k_raw);
        *h = hash_two(&*h, &*tau);

        aead_open_empty(&k, enc_empty, &*h)?;
        *h = hash_two(&*h, enc_empty);

        let (k_i2r, k_r2i, h_i2r, h_r2i) = kdf4(&ck, &[]);
        let key_i2r = Zeroizing::new(k_i2r);
        let key_r2i = Zeroizing::new(k_r2i);
        let hp_i2r = Zeroizing::new(h_i2r);
        let hp_r2i = Zeroizing::new(h_r2i);

        Ok(HandshakeResult {
            key_i2r: SessionKey::from_bytes(*key_i2r),
            key_r2i: SessionKey::from_bytes(*key_r2i),
            hp_i2r: SessionKey::from_bytes(*hp_i2r),
            hp_r2i: SessionKey::from_bytes(*hp_r2i),
            local_index: self.local_index,
            remote_index,
            peer_static_pub: self.peer_static_pub,
        })
    }

    /// Consuming convenience wrapper around [`Self::try_complete`].
    pub fn complete(
        self,
        static_key: &StaticKeyPair,
        resp: &[u8],
    ) -> Result<HandshakeResult, AlphaError> {
        self.try_complete(static_key, resp)
    }
}

/// Processes an `Init` message (`1296` bytes) on the responder side (`SPEC.md` §4.2–4.4).
///
/// The `lookup_peer` callback checks whether the decrypted `S_i.pub` belongs to
/// an authorized peer and returns its optional PSK and last accepted timestamp.
/// The returned [`Tai64n`] must be saved for that peer only after this function
/// returns `Ok`.
pub fn respond<F>(
    static_key: &StaticKeyPair,
    init: &[u8],
    local_index: u32,
    now: Tai64n,
    max_skew_secs: u64,
    rng: &mut impl CryptoRngCore,
    lookup_peer: F,
) -> Result<([u8; RESP_LEN], HandshakeResult, Tai64n), AlphaError>
where
    F: FnOnce(&[u8; X25519_KEY_LEN]) -> Option<PeerHandshakeState>,
{
    if init.len() < INIT_LEN {
        return Err(AlphaError::PacketTooShort);
    }
    if init.len() > INIT_LEN {
        return Err(AlphaError::PacketTooLong);
    }

    let sender_idx_bytes: [u8; SESSION_INDEX_LEN] = init
        .get(..INIT_IDX_END)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let e_i_bytes: [u8; X25519_KEY_LEN] = init
        .get(INIT_IDX_END..INIT_EPUB_END)
        .and_then(|s| s.try_into().ok())
        .ok_or(AlphaError::PacketTooShort)?;
    let k_i_bytes = init
        .get(INIT_EPUB_END..INIT_KPUB_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let enc_static = init
        .get(INIT_KPUB_END..INIT_ENC_STATIC_END)
        .ok_or(AlphaError::PacketTooShort)?;
    let enc_timestamp = init
        .get(INIT_ENC_STATIC_END..INIT_ENC_TS_END)
        .ok_or(AlphaError::PacketTooShort)?;

    let remote_index = u32::from_le_bytes(sender_idx_bytes);
    let e_i_pub = PublicKey::from(e_i_bytes);

    let mut ck = Zeroizing::new(hash(PROTOCOL_INFO));
    let mut h = Zeroizing::new(hash_two(&*ck, &static_key.public_bytes()));
    *h = hash_two(&*h, &sender_idx_bytes);
    *h = hash_two(&*h, &e_i_bytes);
    *ck = kdf1(&ck, &e_i_bytes);
    *h = hash_two(&*h, k_i_bytes);

    // es = DH(S_r.priv, E_i.pub)
    let es = Zeroizing::new(dh(&static_key.secret, &e_i_pub)?);
    let (new_ck, k_raw) = kdf2(&ck, &*es);
    let k = Zeroizing::new(k_raw);
    *ck = new_ck;

    let mut s_i_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
    aead_open(&k, enc_static, &*h, &mut s_i_bytes)?;
    *h = hash_two(&*h, enc_static);

    let peer_state = lookup_peer(&s_i_bytes).ok_or(AlphaError::AuthenticationFailed)?;
    // Downgrade protection: a peer with a configured ML-KEM key may only use
    // handshake v0.2. Checked before the timestamp is validated or saved
    // (`SPEC.md` §4.7.4).
    if peer_state.pq_public_key.is_some() {
        return Err(AlphaError::AuthenticationFailed);
    }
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
    timestamp.validate(now, peer_state.last_timestamp, max_skew_secs)?;

    // Build Resp (`SPEC.md` §4.3).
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

    // ML-KEM-768 encapsulation to the checked ephemeral key (`SPEC.md` §3).
    let kem_ek = parse_encapsulation_key(k_i_bytes)?;
    let (kem_ct, ss_pq) = encapsulate(&kem_ek, &mut *rng)?;
    *h = hash_two(&*h, &kem_ct);
    *ck = kdf1(&ck, &*ss_pq);
    drop(ss_pq);

    let psk = peer_state.psk.unwrap_or_else(PresharedKey::zero);
    let (new_ck, tau_raw, k_raw) = kdf3(&ck, psk.as_bytes());
    *ck = new_ck;
    let tau = Zeroizing::new(tau_raw);
    let k = Zeroizing::new(k_raw);
    *h = hash_two(&*h, &*tau);

    let enc_empty = aead_seal_empty(&k, &*h)?;
    *h = hash_two(&*h, &enc_empty);

    let (k_i2r, k_r2i, h_i2r, h_r2i) = kdf4(&ck, &[]);
    let key_i2r = Zeroizing::new(k_i2r);
    let key_r2i = Zeroizing::new(k_r2i);
    let hp_i2r = Zeroizing::new(h_i2r);
    let hp_r2i = Zeroizing::new(h_r2i);

    let result = HandshakeResult {
        key_i2r: SessionKey::from_bytes(*key_i2r),
        key_r2i: SessionKey::from_bytes(*key_r2i),
        hp_i2r: SessionKey::from_bytes(*hp_i2r),
        hp_r2i: SessionKey::from_bytes(*hp_r2i),
        local_index,
        remote_index,
        peer_static_pub: *s_i_bytes,
    };

    let mut resp_msg = [0u8; RESP_LEN];
    resp_msg[..RESP_SENDER_IDX_END].copy_from_slice(&local_idx_bytes);
    resp_msg[RESP_SENDER_IDX_END..RESP_RECV_IDX_END].copy_from_slice(&sender_idx_bytes);
    resp_msg[RESP_RECV_IDX_END..RESP_EPUB_END].copy_from_slice(&e_r_pub);
    resp_msg[RESP_EPUB_END..RESP_KEM_CT_END].copy_from_slice(&kem_ct);
    resp_msg[RESP_KEM_CT_END..RESP_ENC_EMPTY_END].copy_from_slice(&enc_empty);

    Ok((resp_msg, result, timestamp))
}

/// Computes X25519 DH and rejects all-zero (low-order point) outputs in constant
/// time (`SPEC.md` §3.1, `CLAUDE.md` §6.5).
pub(crate) fn dh(
    secret: &StaticSecret,
    peer: &PublicKey,
) -> Result<[u8; X25519_KEY_LEN], AlphaError> {
    let shared = secret.diffie_hellman(peer);
    let bytes = *shared.as_bytes();
    if bool::from(bytes.ct_eq(&[0u8; X25519_KEY_LEN])) {
        return Err(AlphaError::AuthenticationFailed);
    }
    Ok(bytes)
}

/// ChaCha20-Poly1305 with a zero 12-byte nonce (`SPEC.md` §3.1).
/// Safe because every handshake key is used exactly once.
pub(crate) fn aead_seal<const N: usize, const M: usize>(
    key: &[u8; KEY_LEN],
    plaintext: &[u8; N],
    aad: &[u8],
) -> Result<[u8; M], AlphaError> {
    let mut buf = [0u8; M];
    let pt = buf.get_mut(..N).ok_or(AlphaError::InvalidFrame)?;
    pt.copy_from_slice(plaintext);

    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, pt)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    buf.get_mut(N..N + AEAD_TAG_LEN)
        .ok_or(AlphaError::InvalidFrame)?
        .copy_from_slice(tag.as_slice());
    Ok(buf)
}

pub(crate) fn aead_seal_empty(
    key: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<[u8; AEAD_TAG_LEN], AlphaError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let mut empty = [];
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, &mut empty)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    let mut out = [0u8; AEAD_TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

pub(crate) fn aead_open<const N: usize>(
    key: &[u8; KEY_LEN],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8; N],
) -> Result<(), AlphaError> {
    let ct = ciphertext_and_tag
        .get(..N)
        .ok_or(AlphaError::PacketTooShort)?;
    let tag_bytes = ciphertext_and_tag
        .get(N..N + AEAD_TAG_LEN)
        .ok_or(AlphaError::PacketTooShort)?;
    if ciphertext_and_tag.len() != N + AEAD_TAG_LEN {
        return Err(AlphaError::PacketTooShort);
    }

    out.copy_from_slice(ct);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let tag = Tag::from_slice(tag_bytes);
    if cipher
        .decrypt_in_place_detached(nonce, aad, out, tag)
        .is_err()
    {
        out.zeroize();
        return Err(AlphaError::AuthenticationFailed);
    }
    Ok(())
}

pub(crate) fn aead_open_empty(
    key: &[u8; KEY_LEN],
    tag_bytes: &[u8],
    aad: &[u8],
) -> Result<(), AlphaError> {
    if tag_bytes.len() != AEAD_TAG_LEN {
        return Err(AlphaError::PacketTooShort);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let tag = Tag::from_slice(tag_bytes);
    let mut empty = [];
    cipher
        .decrypt_in_place_detached(nonce, aad, &mut empty, tag)
        .map_err(|_| AlphaError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{HANDSHAKE_CLOCK_SKEW_SECS, PSK_LEN};
    use rand_core::{CryptoRng, RngCore};

    /// Compile-time guard: the ML-KEM decapsulation key must wipe itself on drop
    /// (CLAUDE.md section 6.4). Fails to build if the `zeroize` feature of `ml-kem` is lost.
    #[test]
    fn kem_decapsulation_key_is_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DecapsulationKey<MlKem768Params>>();
    }

    /// Deterministic PRNG strictly for reproducible tests and test vectors.
    #[derive(Clone)]
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            // SplitMix64 (test-only deterministic stream, never used in production).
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

    fn sample_keys() -> (StaticKeyPair, StaticKeyPair) {
        let mut i_rng = TestRng::new(1);
        let mut r_rng = TestRng::new(2);
        (
            StaticKeyPair::generate(&mut i_rng),
            StaticKeyPair::generate(&mut r_rng),
        )
    }

    fn run_handshake(
        psk_i: Option<[u8; PSK_LEN]>,
        psk_r: Option<[u8; PSK_LEN]>,
    ) -> (HandshakeResult, HandshakeResult) {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(100);
        let mut r_rng = TestRng::new(200);
        let now = Tai64n::from_unix(1_700_000_000, 123_456_789).unwrap();

        let (init_state, init_msg) = Initiator::initiate(
            &s_i,
            s_r.public_bytes(),
            psk_i.map(PresharedKey::from_bytes),
            0x1122_3344,
            now,
            &mut i_rng,
        )
        .unwrap();

        let s_i_pub = s_i.public_bytes();
        let (resp_msg, r_res, accepted_ts) = respond(
            &s_r,
            &init_msg,
            0x5566_7788,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |pub_key| {
                if pub_key == &s_i_pub {
                    Some(PeerHandshakeState {
                        psk: psk_r.map(PresharedKey::from_bytes),
                        last_timestamp: None,
                        pq_public_key: None,
                    })
                } else {
                    None
                }
            },
        )
        .unwrap();
        assert_eq!(accepted_ts, now);

        let i_res = init_state.complete(&s_i, &resp_msg).unwrap();
        (i_res, r_res)
    }

    #[test]
    fn full_handshake_matches_keys_and_exchanges_data() {
        let (i_res, r_res) = run_handshake(None, None);
        assert!(bool::from(i_res.key_i2r.ct_eq(&r_res.key_i2r)));
        assert!(bool::from(i_res.key_r2i.ct_eq(&r_res.key_r2i)));
        assert!(bool::from(i_res.hp_i2r.ct_eq(&r_res.hp_i2r)));
        assert!(bool::from(i_res.hp_r2i.ct_eq(&r_res.hp_r2i)));
        assert_eq!(i_res.local_index, r_res.remote_index);
        assert_eq!(i_res.remote_index, r_res.local_index);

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
        let psk = [0xAB; PSK_LEN];
        let (i_res, r_res) = run_handshake(Some(psk), Some(psk));
        assert!(bool::from(i_res.key_i2r.ct_eq(&r_res.key_i2r)));
        assert!(bool::from(i_res.key_r2i.ct_eq(&r_res.key_r2i)));
        assert!(bool::from(i_res.hp_i2r.ct_eq(&r_res.hp_i2r)));
        assert!(bool::from(i_res.hp_r2i.ct_eq(&r_res.hp_r2i)));
    }

    #[test]
    fn negative_mismatched_psk_rejected() {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(10);
        let mut r_rng = TestRng::new(20);
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

        let (init_state, init_msg) = Initiator::initiate(
            &s_i,
            s_r.public_bytes(),
            Some(PresharedKey::from_bytes([0x11; PSK_LEN])),
            1,
            now,
            &mut i_rng,
        )
        .unwrap();

        let (resp_msg, _, _) = respond(
            &s_r,
            &init_msg,
            2,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: Some(PresharedKey::from_bytes([0x22; PSK_LEN])),
                    last_timestamp: None,
                    pq_public_key: None,
                })
            },
        )
        .unwrap();

        assert!(matches!(
            init_state.complete(&s_i, &resp_msg),
            Err(AlphaError::AuthenticationFailed)
        ));
    }

    #[test]
    fn negative_unknown_initiator_rejected() {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(11);
        let mut r_rng = TestRng::new(21);
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

        let (_, init_msg) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();

        let res = respond(
            &s_r,
            &init_msg,
            2,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| None,
        );
        assert!(matches!(res, Err(AlphaError::AuthenticationFailed)));
    }

    #[test]
    fn negative_wrong_responder_static_key_rejected() {
        let (s_i, s_r) = sample_keys();
        let wrong_s_r = StaticKeyPair::from_secret_bytes([0x77; X25519_KEY_LEN]);
        let mut i_rng = TestRng::new(12);
        let mut r_rng = TestRng::new(22);
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

        let (_, init_msg) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();

        let res = respond(
            &wrong_s_r,
            &init_msg,
            2,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: None,
                    pq_public_key: None,
                })
            },
        );
        assert!(matches!(res, Err(AlphaError::AuthenticationFailed)));
    }

    #[test]
    fn negative_replay_and_timestamp_checks() {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(13);
        let mut r_rng = TestRng::new(23);
        let now = Tai64n::from_unix(1_700_000_000, 500).unwrap();

        let (_, init_msg) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();

        // First Init accepted.
        let (_, _, ts) = respond(
            &s_r,
            &init_msg,
            2,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: None,
                    pq_public_key: None,
                })
            },
        )
        .unwrap();

        // Exact replay rejected because timestamp is not strictly greater.
        let replay = respond(
            &s_r,
            &init_msg,
            3,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: Some(ts),
                    pq_public_key: None,
                })
            },
        );
        assert!(matches!(replay, Err(AlphaError::InvalidTimestamp)));

        // Timestamp outside clock skew rejected.
        let future_now =
            Tai64n::from_unix(1_700_000_000 + HANDSHAKE_CLOCK_SKEW_SECS + 1, 0).unwrap();
        let stale = respond(
            &s_r,
            &init_msg,
            4,
            future_now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: None,
                    pq_public_key: None,
                })
            },
        );
        assert!(matches!(stale, Err(AlphaError::InvalidTimestamp)));
    }

    #[test]
    fn negative_corrupted_bytes_in_init_and_resp_rejected() {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(14);
        let mut r_rng = TestRng::new(24);
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

        let (init_state, init_msg) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();

        // Sample positions across every field of Init (index, E_i, K_i, enc_static, enc_ts).
        for pos in [0, 3, 4, 35, 36, 500, 1219, 1220, 1267, 1268, 1295] {
            let mut bad = init_msg;
            bad[pos] ^= 0x01;
            let res = respond(
                &s_r,
                &bad,
                2,
                now,
                HANDSHAKE_CLOCK_SKEW_SECS,
                &mut r_rng,
                |_| {
                    Some(PeerHandshakeState {
                        psk: None,
                        last_timestamp: None,
                        pq_public_key: None,
                    })
                },
            );
            assert!(res.is_err(), "corrupted Init byte at {pos} must fail");
        }

        let (resp_msg, _, _) = respond(
            &s_r,
            &init_msg,
            2,
            now,
            HANDSHAKE_CLOCK_SKEW_SECS,
            &mut r_rng,
            |_| {
                Some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: None,
                    pq_public_key: None,
                })
            },
        )
        .unwrap();

        // Sample positions across every field of Resp (sender_idx, recv_idx, E_r, kem_ct, enc_empty).
        for pos in [0, 3, 4, 7, 8, 39, 40, 600, 1127, 1128, 1143] {
            let mut bad = resp_msg;
            bad[pos] ^= 0x01;
            assert!(
                init_state.try_complete(&s_i, &bad).is_err(),
                "corrupted Resp byte at {pos} must fail"
            );
        }

        // Uncorrupted Resp still succeeds on the same pending Initiator state!
        assert!(init_state.complete(&s_i, &resp_msg).is_ok());
    }

    #[test]
    fn negative_low_order_zero_dh_rejected() {
        let sk = StaticSecret::from([0x42u8; X25519_KEY_LEN]);
        let zero_pub = PublicKey::from([0u8; X25519_KEY_LEN]);
        assert!(matches!(
            dh(&sk, &zero_pub),
            Err(AlphaError::AuthenticationFailed)
        ));
    }

    #[test]
    fn negative_truncated_and_oversized_messages_rejected() {
        let (s_i, s_r) = sample_keys();
        let mut i_rng = TestRng::new(15);
        let mut r_rng = TestRng::new(25);
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

        assert!(matches!(
            respond(&s_r, &[0u8; INIT_LEN - 1], 2, now, 180, &mut r_rng, |_| {
                None
            }),
            Err(AlphaError::PacketTooShort)
        ));
        assert!(matches!(
            respond(&s_r, &[0u8; INIT_LEN + 1], 2, now, 180, &mut r_rng, |_| {
                None
            }),
            Err(AlphaError::PacketTooLong)
        ));

        let (state1, _) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();
        assert!(matches!(
            state1.complete(&s_i, &[0u8; RESP_LEN - 1]),
            Err(AlphaError::PacketTooShort)
        ));
        let (state2, _) =
            Initiator::initiate(&s_i, s_r.public_bytes(), None, 1, now, &mut i_rng).unwrap();
        assert!(matches!(
            state2.complete(&s_i, &[0u8; RESP_LEN + 1]),
            Err(AlphaError::PacketTooLong)
        ));
    }

    #[test]
    fn tai64n_validation_rules() {
        let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();
        assert!(now.validate(now, None, 180).is_ok());
        assert!(now.validate(now, Some(now), 180).is_err());

        let exact_pos = Tai64n::from_unix(1_700_000_180, 0).unwrap();
        let exact_neg = Tai64n::from_unix(1_700_000_000 - 180, 0).unwrap();
        let over_pos = Tai64n::from_unix(1_700_000_180, 1).unwrap();
        assert!(exact_pos.validate(now, None, 180).is_ok());
        assert!(exact_neg.validate(now, None, 180).is_ok());
        assert!(over_pos.validate(now, None, 180).is_err());

        assert!(Tai64n::new(1, NANOS_PER_SEC).is_err());
        assert!(Tai64n::from_bytes(&now.to_bytes()).unwrap() == now);
        assert!(Tai64n::from_bytes(&[0u8; 11]).is_err());
    }
}
