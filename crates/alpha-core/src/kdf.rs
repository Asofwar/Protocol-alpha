//! Hash and HKDF helpers matching `SPEC.md` v0.1.1 (§3.1, §6.1).
//!
//! - `HASH(x)`: BLAKE2s-256 (32 bytes).
//! - `KDFn(ck, input)`: HKDF-BLAKE2s using `SimpleHmac<Blake2s256>` with
//!   `salt = ck`, `ikm = input`, empty `info`, and `32 * n` bytes of output.
//!
//! All temporary outputs are zeroized before being discarded (`CLAUDE.md` §6.4).

use blake2::{Blake2s256, Digest};
use hkdf::Hkdf;
use hmac::SimpleHmac;
use zeroize::Zeroize;

use crate::constants::{KEY_LEN, OBFS_INFO, WS_PATH_INFO, WS_PATH_SECRET_LEN};
use crate::ObfsKey;

type HkdfBlake2s = Hkdf<Blake2s256, SimpleHmac<Blake2s256>>;

/// Computes `HASH(input)` = BLAKE2s-256 (`SPEC.md` §3.1).
#[must_use]
pub fn hash(input: &[u8]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2s256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Computes `HASH(a || b)` without allocating an intermediate buffer (`SPEC.md` §3.1).
#[must_use]
pub fn hash_two(a: &[u8], b: &[u8]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2s256::new();
    hasher.update(a);
    hasher.update(b);
    let digest = hasher.finalize();
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Computes `HASH(a || b || c)` without allocating an intermediate buffer (`SPEC.md` §3.1).
#[must_use]
pub fn hash_three(a: &[u8], b: &[u8], c: &[u8]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2s256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.update(c);
    let digest = hasher.finalize();
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Computes `KDF1(ck, input)` returning one 32-byte key (`SPEC.md` §3.1).
#[must_use]
pub fn kdf1(ck: &[u8; KEY_LEN], input: &[u8]) -> [u8; KEY_LEN] {
    let hk = HkdfBlake2s::new(Some(ck), input);
    let mut okm = [0u8; KEY_LEN];
    // Output length is a fixed valid multiple of the hash output (32 <= 255 * 32).
    let _ = hk.expand(&[], &mut okm);
    okm
}

/// Computes `KDF2(ck, input)` returning two 32-byte keys (`SPEC.md` §3.1).
#[must_use]
pub fn kdf2(ck: &[u8; KEY_LEN], input: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let hk = HkdfBlake2s::new(Some(ck), input);
    let mut okm = [0u8; KEY_LEN * 2];
    let _ = hk.expand(&[], &mut okm);
    let mut t1 = [0u8; KEY_LEN];
    let mut t2 = [0u8; KEY_LEN];
    t1.copy_from_slice(&okm[..KEY_LEN]);
    t2.copy_from_slice(&okm[KEY_LEN..]);
    okm.zeroize();
    (t1, t2)
}

/// Computes `KDF3(ck, input)` returning three 32-byte keys (`SPEC.md` §3.1).
#[must_use]
pub fn kdf3(ck: &[u8; KEY_LEN], input: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN]) {
    let hk = HkdfBlake2s::new(Some(ck), input);
    let mut okm = [0u8; KEY_LEN * 3];
    let _ = hk.expand(&[], &mut okm);
    let mut t1 = [0u8; KEY_LEN];
    let mut t2 = [0u8; KEY_LEN];
    let mut t3 = [0u8; KEY_LEN];
    t1.copy_from_slice(&okm[..KEY_LEN]);
    t2.copy_from_slice(&okm[KEY_LEN..KEY_LEN * 2]);
    t3.copy_from_slice(&okm[KEY_LEN * 2..]);
    okm.zeroize();
    (t1, t2, t3)
}

/// Computes `KDF4(ck, input)` returning four 32-byte keys (`SPEC.md` §3.1, §4.3).
#[must_use]
pub fn kdf4(
    ck: &[u8; KEY_LEN],
    input: &[u8],
) -> ([u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN]) {
    let hk = HkdfBlake2s::new(Some(ck), input);
    let mut okm = [0u8; KEY_LEN * 4];
    let _ = hk.expand(&[], &mut okm);
    let mut t1 = [0u8; KEY_LEN];
    let mut t2 = [0u8; KEY_LEN];
    let mut t3 = [0u8; KEY_LEN];
    let mut t4 = [0u8; KEY_LEN];
    t1.copy_from_slice(&okm[..KEY_LEN]);
    t2.copy_from_slice(&okm[KEY_LEN..KEY_LEN * 2]);
    t3.copy_from_slice(&okm[KEY_LEN * 2..KEY_LEN * 3]);
    t4.copy_from_slice(&okm[KEY_LEN * 3..]);
    okm.zeroize();
    (t1, t2, t3, t4)
}

/// Derives the handshake wrapper obfuscation key (`SPEC.md` §6.1):
/// `HKDF-BLAKE2s(salt = "ProtocolAlpha obfs", ikm = server_static_pub, info = "", L = 32)`.
#[must_use]
pub fn derive_obfs_key(server_static_pub: &[u8; KEY_LEN]) -> ObfsKey {
    let hk = HkdfBlake2s::new(Some(OBFS_INFO), server_static_pub);
    let mut okm = [0u8; KEY_LEN];
    let _ = hk.expand(&[], &mut okm);
    let key = ObfsKey::from_bytes(okm);
    okm.zeroize();
    key
}

/// Derives the secret part of the HTTPS transport's WebSocket path from the
/// server static public key (`SPEC.md` §12.3):
/// `HKDF-BLAKE2s(salt = WS_PATH_INFO, ikm = S_r.pub, info = "", L = 16)`.
///
/// The path is `"/"` followed by these bytes in base64url without padding.
/// It is not key material: like the server public key it only hides the
/// endpoint from probes, so it is returned as a plain array.
#[must_use]
pub fn derive_ws_path_secret(server_static_pub: &[u8; KEY_LEN]) -> [u8; WS_PATH_SECRET_LEN] {
    let hk = HkdfBlake2s::new(Some(WS_PATH_INFO), server_static_pub);
    let mut okm = [0u8; WS_PATH_SECRET_LEN];
    // 16 bytes is far below HKDF's 255 * 32 byte limit, so expand cannot fail.
    let _ = hk.expand(&[], &mut okm);
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::PROTOCOL_INFO;

    /// Fixed vector, cross-checked with Python's `hmac` + `hashlib.blake2s`
    /// HKDF; base64url form `/MURfGs3qREjqZ6pPuvcofg`.
    #[test]
    fn ws_path_secret_matches_fixed_vector() {
        let mut server_pub = [0u8; KEY_LEN];
        for (i, b) in server_pub.iter_mut().enumerate() {
            *b = u8::try_from(i + 1).unwrap();
        }
        let expected: [u8; WS_PATH_SECRET_LEN] = [
            0x31, 0x44, 0x5f, 0x1a, 0xcd, 0xea, 0x44, 0x48, 0xea, 0x67, 0xaa, 0x4f, 0xba, 0xf7,
            0x28, 0x7e,
        ];
        assert_eq!(derive_ws_path_secret(&server_pub), expected);
        assert_ne!(derive_ws_path_secret(&[0u8; KEY_LEN]), expected);
    }

    #[test]
    fn blake2s_empty_matches_rfc7693_vector() {
        // RFC 7693 Appendix A: BLAKE2s-256("").
        let expected: [u8; 32] = [
            0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94, 0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35,
            0x4a, 0x7c, 0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e, 0x1b, 0x25, 0x0d, 0xfd,
            0x1e, 0xd0, 0xee, 0xf9,
        ];
        assert_eq!(hash(b""), expected);
    }

    #[test]
    fn hash_two_and_three_equal_concatenated_hash() {
        let a = b"alpha";
        let b = b"-beta";
        let c = b"-gamma";
        let mut ab = Vec::new();
        ab.extend_from_slice(a);
        ab.extend_from_slice(b);
        assert_eq!(hash_two(a, b), hash(&ab));

        ab.extend_from_slice(c);
        assert_eq!(hash_three(a, b, c), hash(&ab));
    }

    #[test]
    fn kdf_prefixes_match_each_other() {
        let ck = hash(PROTOCOL_INFO);
        let ikm = [0x42u8; KEY_LEN];
        let k1 = kdf1(&ck, &ikm);
        let (k2_1, k2_2) = kdf2(&ck, &ikm);
        let (k3_1, k3_2, k3_3) = kdf3(&ck, &ikm);
        let (k4_1, k4_2, k4_3, _k4_4) = kdf4(&ck, &ikm);

        assert_eq!(k1, k2_1);
        assert_eq!(k2_1, k3_1);
        assert_eq!(k2_2, k3_2);
        assert_eq!(k3_1, k4_1);
        assert_eq!(k3_2, k4_2);
        assert_eq!(k3_3, k4_3);
    }
}
