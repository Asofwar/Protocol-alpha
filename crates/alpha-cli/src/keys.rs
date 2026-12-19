//! Key generation, encoding, decoding, and secret file I/O (`ROADMAP.md` T-06,
//! T-18).
//!
//! Secret keys are stored in memory only in zeroizing wrappers (`StaticKeyPair`,
//! `PqStaticKeyPair`, `PresharedKey`, `Zeroizing`) and are never logged
//! (`CLAUDE.md` §6.4, §6.6). On Unix platforms, secret files are created with
//! mode `0600`.
//!
//! The static ML-KEM-768 private key is stored as its 64-byte seed `d || z`
//! in base64 (`SPEC.md` §3); the public key is 1184 bytes in base64.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use alpha_core::constants::{ML_KEM_768_PUB_KEY_LEN, ML_KEM_SEED_LEN, PSK_LEN, X25519_KEY_LEN};
use alpha_core::{PqPublicKey, PqSeed, PqStaticKeyPair, PresharedKey, StaticKeyPair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// Errors returned by key parsing and file operations.
///
/// Error messages never include secret key material (`CLAUDE.md` §6.6).
#[derive(Debug)]
pub enum KeyError {
    /// Base64 decoding failed or decoded length was not 32 bytes.
    InvalidKeyFormat(&'static str),
    /// Filesystem I/O error.
    Io(std::io::Error),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyFormat(msg) => f.write_str(msg),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for KeyError {}

impl From<std::io::Error> for KeyError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Generates a random 32-byte X25519 private key encoded as base64 using `OsRng`.
#[must_use]
pub fn generate_private_key_b64() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
    OsRng.fill_bytes(&mut *raw);
    Zeroizing::new(STANDARD.encode(*raw))
}

/// Generates a random 32-byte preshared key encoded as base64 using `OsRng`.
#[must_use]
pub fn generate_psk_b64() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; PSK_LEN]);
    OsRng.fill_bytes(&mut *raw);
    Zeroizing::new(STANDARD.encode(*raw))
}

/// Generates a new static ML-KEM-768 private key (its 64-byte seed) encoded
/// as base64 using `OsRng` (`SPEC.md` §3, §4.1).
#[must_use]
pub fn generate_pq_private_key_b64() -> Zeroizing<String> {
    let seed = PqSeed::generate(&mut OsRng);
    Zeroizing::new(STANDARD.encode(seed.as_bytes()))
}

/// Parses a base64-encoded 64-byte ML-KEM-768 seed into a
/// [`PqStaticKeyPair`] (`SPEC.md` §3).
pub fn parse_pq_private_key_b64(input: &str) -> Result<PqStaticKeyPair, KeyError> {
    let err = "invalid ML-KEM private key: expected 64-byte base64";
    let decoded = decode_b64(input, err)?;
    if decoded.len() != ML_KEM_SEED_LEN {
        return Err(KeyError::InvalidKeyFormat(err));
    }
    let mut bytes = Zeroizing::new([0u8; ML_KEM_SEED_LEN]);
    bytes.copy_from_slice(&decoded);
    let seed = PqSeed::from_bytes(*bytes);
    Ok(PqStaticKeyPair::from_seed(&seed))
}

/// Parses a base64-encoded ML-KEM-768 public key (1184 bytes) and runs the
/// FIPS 203 §7.2 modulus check on it (`SPEC.md` §3).
pub fn parse_pq_public_key_b64(input: &str) -> Result<PqPublicKey, KeyError> {
    let err = "invalid ML-KEM public key: expected 1184-byte base64 of a valid key";
    let decoded = decode_b64(input, err)?;
    if decoded.len() != ML_KEM_768_PUB_KEY_LEN {
        return Err(KeyError::InvalidKeyFormat(err));
    }
    PqPublicKey::from_bytes(&decoded).map_err(|_| KeyError::InvalidKeyFormat(err))
}

/// Derives the base64-encoded ML-KEM-768 public key from a base64 seed.
pub fn derive_pq_public_key_b64(private_b64: &str) -> Result<String, KeyError> {
    let pair = parse_pq_private_key_b64(private_b64)?;
    Ok(STANDARD.encode(pair.public_key().as_bytes()))
}

/// Reads and validates an ML-KEM private key file (a base64 seed).
pub fn read_pq_private_key_file(path: &Path) -> Result<PqStaticKeyPair, KeyError> {
    let content = Zeroizing::new(fs::read_to_string(path)?);
    parse_pq_private_key_b64(&content)
}

/// Parses a base64-encoded 32-byte X25519 private key into a [`StaticKeyPair`].
pub fn parse_private_key_b64(input: &str) -> Result<StaticKeyPair, KeyError> {
    let bytes = decode_key32(input, "invalid private key: expected 32-byte base64")?;
    Ok(StaticKeyPair::from_secret_bytes(*bytes))
}

/// Parses a base64-encoded 32-byte preshared key into a [`PresharedKey`].
pub fn parse_psk_b64(input: &str) -> Result<PresharedKey, KeyError> {
    let bytes = decode_key32(input, "invalid PSK: expected 32-byte base64")?;
    Ok(PresharedKey::from_bytes(*bytes))
}

/// Parses a base64-encoded 32-byte X25519 public key.
pub fn parse_public_key_b64(input: &str) -> Result<[u8; X25519_KEY_LEN], KeyError> {
    let bytes = decode_key32(input, "invalid public key: expected 32-byte base64")?;
    Ok(*bytes)
}

/// Derives the base64-encoded X25519 public key from a base64 private key.
pub fn derive_public_key_b64(private_b64: &str) -> Result<String, KeyError> {
    let kp = parse_private_key_b64(private_b64)?;
    Ok(STANDARD.encode(kp.public_bytes()))
}

/// Reads and validates a private key file.
pub fn read_private_key_file(path: &Path) -> Result<StaticKeyPair, KeyError> {
    let content = Zeroizing::new(fs::read_to_string(path)?);
    parse_private_key_b64(&content)
}

/// Reads and validates a preshared key file.
pub fn read_psk_file(path: &Path) -> Result<PresharedKey, KeyError> {
    let content = Zeroizing::new(fs::read_to_string(path)?);
    parse_psk_b64(&content)
}

/// Writes a secret string (followed by a newline) to `path` with mode `0600` on Unix.
pub fn write_secret_file(path: &Path, secret_b64: &str) -> Result<(), KeyError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(secret_b64.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

/// Decodes base64 (surrounding whitespace allowed) into a zeroizing buffer.
fn decode_b64(input: &str, err_msg: &'static str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    STANDARD
        .decode(input.trim())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::InvalidKeyFormat(err_msg))
}

fn decode_key32(input: &str, err_msg: &'static str) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let trimmed = input.trim();
    let decoded = Zeroizing::new(
        STANDARD
            .decode(trimmed)
            .map_err(|_| KeyError::InvalidKeyFormat(err_msg))?,
    );
    if decoded.len() != 32 {
        return Err(KeyError::InvalidKeyFormat(err_msg));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_generation_and_round_trip() {
        let priv_b64 = generate_private_key_b64();
        let kp = parse_private_key_b64(&priv_b64).expect("valid generated private key");
        let pub_b64 = derive_public_key_b64(&priv_b64).expect("derive public key");
        assert_eq!(parse_public_key_b64(&pub_b64).unwrap(), kp.public_bytes());

        // Check whitespace tolerance (stdin trailing newline).
        let with_nl = Zeroizing::new(format!("{}\n", priv_b64.as_str()));
        assert_eq!(derive_public_key_b64(&with_nl).unwrap(), pub_b64);
    }

    #[test]
    fn pubkey_matches_x25519_dalek_rfc7748_vector() {
        // RFC 7748 §6.1 Alice private/public key vector (independent of alpha-core).
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let alice_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let priv_b64 = STANDARD.encode(alice_priv);
        let pub_b64 = derive_public_key_b64(&priv_b64).unwrap();
        assert_eq!(pub_b64, STANDARD.encode(alice_pub));
    }

    #[test]
    fn psk_generation_and_round_trip() {
        let psk_b64 = generate_psk_b64();
        let psk = parse_psk_b64(&psk_b64).unwrap();
        assert_eq!(STANDARD.encode(psk.as_bytes()), psk_b64.as_str());
    }

    #[test]
    fn negative_invalid_keys_rejected() {
        assert!(parse_private_key_b64("not-base64!!!").is_err());
        assert!(parse_private_key_b64(&STANDARD.encode([0u8; 31])).is_err());
        assert!(parse_private_key_b64(&STANDARD.encode([0u8; 33])).is_err());
        assert!(parse_psk_b64("").is_err());
        assert!(parse_public_key_b64(&STANDARD.encode([0u8; 16])).is_err());
    }

    #[test]
    fn pq_key_generation_and_round_trip() {
        let seed_b64 = generate_pq_private_key_b64();
        assert_eq!(STANDARD.decode(seed_b64.as_str()).unwrap().len(), 64);
        let pair = parse_pq_private_key_b64(&seed_b64).unwrap();
        let pub_b64 = derive_pq_public_key_b64(&seed_b64).unwrap();
        assert!(&parse_pq_public_key_b64(&pub_b64).unwrap() == pair.public_key());
        // Trailing newline from a file or stdin is fine.
        let with_nl = Zeroizing::new(format!("{}\n", seed_b64.as_str()));
        assert_eq!(derive_pq_public_key_b64(&with_nl).unwrap(), pub_b64);
        // Two generated keys differ.
        assert_ne!(
            derive_pq_public_key_b64(&generate_pq_private_key_b64()).unwrap(),
            pub_b64
        );
    }

    /// Reads a hex field of the handshake v0.2 test vector.
    fn vector_hex(name: &str) -> Vec<u8> {
        let json = include_str!("../../alpha-core/tests/vectors/handshake_v0_2.json");
        let key = format!("\"{name}\": \"");
        let start = json.find(&key).expect("field present") + key.len();
        let hex = &json[start..start + json[start..].find('"').expect("closing quote")];
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn pq_pubkey_matches_handshake_v0_2_vector() {
        // The vector's ML-KEM keys were reproduced independently (kyber-py
        // and OpenSSL), so this checks the seed format end to end.
        for (seed, public) in [
            ("initiator_pq_seed", "initiator_pq_public"),
            ("responder_pq_seed", "responder_pq_public"),
        ] {
            let seed_b64 = STANDARD.encode(vector_hex(seed));
            let expected = STANDARD.encode(vector_hex(public));
            assert_eq!(derive_pq_public_key_b64(&seed_b64).unwrap(), expected);
        }
    }

    #[test]
    fn negative_invalid_pq_keys_rejected() {
        assert!(parse_pq_private_key_b64("not-base64!!!").is_err());
        assert!(parse_pq_private_key_b64(&STANDARD.encode([0u8; 63])).is_err());
        assert!(parse_pq_private_key_b64(&STANDARD.encode([0u8; 65])).is_err());
        // An X25519 key is not an ML-KEM key.
        assert!(parse_pq_private_key_b64(&generate_private_key_b64()).is_err());

        let pub_b64 = derive_pq_public_key_b64(&generate_pq_private_key_b64()).unwrap();
        let mut raw = STANDARD.decode(&pub_b64).unwrap();
        assert!(parse_pq_public_key_b64(&STANDARD.encode(&raw[..1183])).is_err());
        assert!(parse_pq_public_key_b64("").is_err());
        // A coefficient of 0xFFF (>= q = 3329) fails the FIPS 203 §7.2 check.
        raw[0] = 0xFF;
        raw[1] |= 0x0F;
        assert!(parse_pq_public_key_b64(&STANDARD.encode(&raw)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pq_secret_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("alpha-cli-pq-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("pq.key");
        let _ = fs::remove_file(&path);

        let seed = generate_pq_private_key_b64();
        write_secret_file(&path, &seed).unwrap();
        let loaded = read_pq_private_key_file(&path).unwrap();
        assert_eq!(
            STANDARD.encode(loaded.public_key().as_bytes()),
            derive_pq_public_key_b64(&seed).unwrap()
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_created_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("alpha-cli-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("test.key");
        let _ = fs::remove_file(&path);

        let key = generate_private_key_b64();
        write_secret_file(&path, &key).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = read_private_key_file(&path).unwrap();
        assert_eq!(
            derive_public_key_b64(&key).unwrap(),
            STANDARD.encode(loaded.public_bytes())
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}
