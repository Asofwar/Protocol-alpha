//! Zeroizing wrappers for secret key material (`SPEC.md` §3, `CLAUDE.md` §6.4–6.6).
//!
//! Secret types deliberately omit `Debug`, `Display`, and `Clone` so key bytes
//! cannot accidentally leak into logs, error messages, or copies.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{KEY_LEN, PSK_LEN};

/// Symmetric key used for session AEAD encryption/decryption (`SPEC.md` §4.3, §5).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; KEY_LEN]);

impl SessionKey {
    /// Wraps raw key bytes in a zeroizing `SessionKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes for use by cryptographic primitives.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for SessionKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Symmetric key used to wrap handshake messages (`SPEC.md` §6.1–6.2).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ObfsKey([u8; KEY_LEN]);

impl ObfsKey {
    /// Wraps raw key bytes in a zeroizing `ObfsKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes for use by cryptographic primitives.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for ObfsKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Optional 32-byte preshared key for post-quantum authentication (`SPEC.md` §4.1, §4.4).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PresharedKey([u8; PSK_LEN]);

impl PresharedKey {
    /// Wraps raw PSK bytes in a zeroizing `PresharedKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; PSK_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns an all-zero PSK, used when no PSK is configured (`SPEC.md` §4.3).
    #[must_use]
    pub fn zero() -> Self {
        Self([0u8; PSK_LEN])
    }

    /// Borrows the raw PSK bytes for use by cryptographic primitives.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PSK_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for PresharedKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_works_for_session_keys() {
        let a = SessionKey::from_bytes([0x42; KEY_LEN]);
        let b = SessionKey::from_bytes([0x42; KEY_LEN]);
        let c = SessionKey::from_bytes([0x43; KEY_LEN]);
        assert!(bool::from(a.ct_eq(&b)));
        assert!(!bool::from(a.ct_eq(&c)));
    }

    #[test]
    fn constant_time_eq_works_for_obfs_keys() {
        let a = ObfsKey::from_bytes([0x11; KEY_LEN]);
        let b = ObfsKey::from_bytes([0x11; KEY_LEN]);
        let c = ObfsKey::from_bytes([0x12; KEY_LEN]);
        assert!(bool::from(a.ct_eq(&b)));
        assert!(!bool::from(a.ct_eq(&c)));
    }

    #[test]
    fn psk_zero_and_ct_eq() {
        let z1 = PresharedKey::zero();
        let z2 = PresharedKey::from_bytes([0u8; PSK_LEN]);
        let nz = PresharedKey::from_bytes([1u8; PSK_LEN]);
        assert!(bool::from(z1.ct_eq(&z2)));
        assert!(!bool::from(z1.ct_eq(&nz)));
    }

    #[test]
    fn zeroize_clears_key_bytes() {
        let mut key = SessionKey::from_bytes([0xAA; KEY_LEN]);
        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; KEY_LEN]);

        let mut obfs = ObfsKey::from_bytes([0xBB; KEY_LEN]);
        obfs.zeroize();
        assert_eq!(obfs.as_bytes(), &[0u8; KEY_LEN]);

        let mut psk = PresharedKey::from_bytes([0xCC; PSK_LEN]);
        psk.zeroize();
        assert_eq!(psk.as_bytes(), &[0u8; PSK_LEN]);
    }
}
