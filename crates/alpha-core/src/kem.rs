//! ML-KEM-768 keys and operations for the post-quantum handshake v0.2
//! (`SPEC.md` v0.2.0, §3, §3.1, §4.1, §4.7).
//!
//! A static ML-KEM-768 key pair is stored as its 64-byte seed `d || z` and
//! regenerated with `ML-KEM.KeyGen_internal(d, z)` from FIPS 203. Every
//! encapsulation key that comes from the network or from a config passes the
//! FIPS 203 §7.2 modulus check before use.
//!
//! Secret types deliberately omit `Debug`, `Display`, and `Clone`
//! (`CLAUDE.md` §6.4, §6.6).

use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params, B32};
use rand_core::CryptoRngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{KEY_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_PUB_KEY_LEN, ML_KEM_SEED_LEN};
use crate::AlphaError;

/// Half of the seed: `d` or `z` (FIPS 203, `ML-KEM.KeyGen_internal`).
const SEED_HALF_LEN: usize = ML_KEM_SEED_LEN / 2;

/// 64-byte seed `d || z` of a static ML-KEM-768 key pair (`SPEC.md` §3, §4.1).
///
/// This is the private key as stored in a key file. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSeed([u8; ML_KEM_SEED_LEN]);

impl PqSeed {
    /// Draws a fresh seed from `rng`. Production callers must pass `OsRng`
    /// (`SPEC.md` §3, `CLAUDE.md` §6.10).
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut seed = Self([0u8; ML_KEM_SEED_LEN]);
        rng.fill_bytes(&mut seed.0);
        seed
    }

    /// Wraps raw seed bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_KEM_SEED_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a seed straight out of `bytes`, so the caller can keep its
    /// only other copy in a zeroizing buffer (`CLAUDE.md` §6.4). Returns
    /// [`AlphaError::InvalidFrame`] unless `bytes` is `ML_KEM_SEED_LEN`
    /// bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AlphaError> {
        if bytes.len() != ML_KEM_SEED_LEN {
            return Err(AlphaError::InvalidFrame);
        }
        let mut seed = Self([0u8; ML_KEM_SEED_LEN]);
        seed.0.copy_from_slice(bytes);
        Ok(seed)
    }

    /// Borrows the raw seed bytes, for writing a key file.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_SEED_LEN] {
        &self.0
    }
}

/// Validated ML-KEM-768 encapsulation (public) key, 1184 bytes
/// (`SPEC.md` §3, §4.1). Public data: may be cloned and compared.
#[derive(Clone, PartialEq, Eq)]
pub struct PqPublicKey(Box<[u8; ML_KEM_768_PUB_KEY_LEN]>);

impl PqPublicKey {
    /// Parses and validates an encapsulation key with the FIPS 203 §7.2
    /// modulus check (`SPEC.md` §3).
    ///
    /// Returns [`AlphaError::InvalidFrame`] for a wrong length and
    /// [`AlphaError::AuthenticationFailed`] for a key that fails the check.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AlphaError> {
        let array: [u8; ML_KEM_768_PUB_KEY_LEN] =
            bytes.try_into().map_err(|_| AlphaError::InvalidFrame)?;
        parse_encapsulation_key(&array)?;
        Ok(Self(Box::new(array)))
    }

    /// Borrows the 1184 raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_PUB_KEY_LEN] {
        &self.0
    }

    /// Encapsulates a fresh shared secret to this key (`SPEC.md` §3.1, `Encaps`).
    pub(crate) fn encapsulate(
        &self,
        rng: &mut impl CryptoRngCore,
    ) -> Result<([u8; ML_KEM_768_CT_LEN], Zeroizing<[u8; KEY_LEN]>), AlphaError> {
        let ek = parse_encapsulation_key(self.as_bytes())?;
        encapsulate(&ek, rng)
    }
}

/// Static ML-KEM-768 key pair `P_i` or `P_r` (`SPEC.md` §4.1, §4.7).
///
/// The decapsulation key is zeroized on drop (`ml-kem` feature `zeroize`).
pub struct PqStaticKeyPair {
    dk: DecapsulationKey<MlKem768Params>,
    public: PqPublicKey,
}

impl PqStaticKeyPair {
    /// Regenerates the key pair from its seed with `ML-KEM.KeyGen_internal(d, z)`
    /// (FIPS 203; `SPEC.md` §3).
    #[must_use]
    pub fn from_seed(seed: &PqSeed) -> Self {
        let (d_bytes, z_bytes) = seed.0.split_at(SEED_HALF_LEN);
        let mut d = B32::default();
        let mut z = B32::default();
        d.copy_from_slice(d_bytes);
        z.copy_from_slice(z_bytes);
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        d.as_mut_slice().zeroize();
        z.as_mut_slice().zeroize();

        let mut public = Box::new([0u8; ML_KEM_768_PUB_KEY_LEN]);
        public.copy_from_slice(ek.as_bytes().as_slice());
        Self {
            dk,
            public: PqPublicKey(public),
        }
    }

    /// Generates a new key pair from `rng` and returns it with its seed.
    /// Production callers must pass `OsRng` (`CLAUDE.md` §6.10).
    pub fn generate(rng: &mut impl CryptoRngCore) -> (Self, PqSeed) {
        let seed = PqSeed::generate(rng);
        (Self::from_seed(&seed), seed)
    }

    /// Returns the public half, to be given to the other side's config.
    #[must_use]
    pub fn public_key(&self) -> &PqPublicKey {
        &self.public
    }

    /// Decapsulates `ct` with the static key (`SPEC.md` §3.1, `Decaps`).
    pub(crate) fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, AlphaError> {
        decapsulate(&self.dk, ct)
    }
}

/// Parses an encapsulation key and applies the FIPS 203 §7.2 modulus check:
/// `ByteEncode12(ByteDecode12(ek)) == ek` (`SPEC.md` §3).
///
/// `ml-kem` reduces every decoded 12-bit value modulo `q`, so a key with an
/// out-of-range coefficient re-encodes to different bytes.
pub(crate) fn parse_encapsulation_key(
    bytes: &[u8],
) -> Result<EncapsulationKey<MlKem768Params>, AlphaError> {
    let encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(bytes)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded);
    if ek.as_bytes().as_slice() != bytes {
        return Err(AlphaError::AuthenticationFailed);
    }
    Ok(ek)
}

/// `Encaps(pk)` for an already validated key (`SPEC.md` §3.1).
pub(crate) fn encapsulate(
    ek: &EncapsulationKey<MlKem768Params>,
    rng: &mut impl CryptoRngCore,
) -> Result<([u8; ML_KEM_768_CT_LEN], Zeroizing<[u8; KEY_LEN]>), AlphaError> {
    let (ct, mut ss) = ek
        .encapsulate(rng)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    let mut ct_out = [0u8; ML_KEM_768_CT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = Zeroizing::new([0u8; KEY_LEN]);
    ss_out.copy_from_slice(ss.as_slice());
    ss.as_mut_slice().zeroize();
    Ok((ct_out, ss_out))
}

/// `Decaps(sk, ct)` (`SPEC.md` §3.1). A tampered `ct` yields an unrelated
/// secret (implicit rejection); only a wrong length is an error here.
pub(crate) fn decapsulate(
    dk: &DecapsulationKey<MlKem768Params>,
    ct: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, AlphaError> {
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    let mut ss = dk
        .decapsulate(&ct)
        .map_err(|_| AlphaError::AuthenticationFailed)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(ss.as_slice());
    ss.as_mut_slice().zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn seed_round_trip_regenerates_same_key() {
        let (pair, seed) = PqStaticKeyPair::generate(&mut OsRng);
        let again = PqStaticKeyPair::from_seed(&PqSeed::from_bytes(*seed.as_bytes()));
        assert!(pair.public_key() == again.public_key());
    }

    #[test]
    fn different_seeds_give_different_keys() {
        assert_eq!(
            PqSeed::from_slice(&[1u8; ML_KEM_SEED_LEN])
                .unwrap()
                .as_bytes(),
            &[1u8; ML_KEM_SEED_LEN]
        );
        assert!(PqSeed::from_slice(&[1u8; ML_KEM_SEED_LEN - 1]).is_err());
        assert!(PqSeed::from_slice(&[1u8; ML_KEM_SEED_LEN + 1]).is_err());
        let a = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([1u8; ML_KEM_SEED_LEN]));
        let b = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([2u8; ML_KEM_SEED_LEN]));
        assert!(a.public_key() != b.public_key());
    }

    #[test]
    fn encapsulate_decapsulate_agree() {
        let (pair, _) = PqStaticKeyPair::generate(&mut OsRng);
        let (ct, ss) = pair.public_key().encapsulate(&mut OsRng).unwrap();
        let ss2 = pair.decapsulate(&ct).unwrap();
        assert_eq!(*ss, *ss2);
    }

    #[test]
    fn tampered_ciphertext_gives_other_secret() {
        let (pair, _) = PqStaticKeyPair::generate(&mut OsRng);
        let (mut ct, ss) = pair.public_key().encapsulate(&mut OsRng).unwrap();
        ct[100] ^= 0x01;
        let ss2 = pair.decapsulate(&ct).unwrap();
        assert_ne!(*ss, *ss2);
        assert!(pair.decapsulate(&ct[..ML_KEM_768_CT_LEN - 1]).is_err());
    }

    #[test]
    fn public_key_parse_round_trip() {
        let (pair, _) = PqStaticKeyPair::generate(&mut OsRng);
        let bytes = *pair.public_key().as_bytes();
        let parsed = PqPublicKey::from_bytes(&bytes).unwrap();
        assert!(parsed == *pair.public_key());
    }

    #[test]
    fn public_key_wrong_length_rejected() {
        assert_eq!(
            PqPublicKey::from_bytes(&[0u8; ML_KEM_768_PUB_KEY_LEN - 1]).err(),
            Some(AlphaError::InvalidFrame)
        );
        assert_eq!(
            PqPublicKey::from_bytes(&[0u8; ML_KEM_768_PUB_KEY_LEN + 1]).err(),
            Some(AlphaError::InvalidFrame)
        );
    }

    /// FIPS 203 §7.2: a coefficient `>= q` (3329) must fail the modulus check.
    #[test]
    fn public_key_with_out_of_range_coefficient_rejected() {
        let (pair, _) = PqStaticKeyPair::generate(&mut OsRng);
        let mut bytes = *pair.public_key().as_bytes();
        // First 12-bit coefficient = 0xFFF (4095 >= q): low byte and the low
        // nibble of the second byte.
        bytes[0] = 0xFF;
        bytes[1] |= 0x0F;
        assert_eq!(
            PqPublicKey::from_bytes(&bytes).err(),
            Some(AlphaError::AuthenticationFailed)
        );

        // The largest valid coefficient (q - 1 = 3328 = 0xD00) passes.
        bytes[0] = 0x00;
        bytes[1] = (bytes[1] & 0xF0) | 0x0D;
        assert!(PqPublicKey::from_bytes(&bytes).is_ok());
        // Exactly q (0xD01) fails.
        bytes[0] = 0x01;
        assert!(PqPublicKey::from_bytes(&bytes).is_err());
    }

    #[test]
    fn static_decapsulation_key_is_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DecapsulationKey<MlKem768Params>>();
        assert_zeroize_on_drop::<PqSeed>();
    }
}
