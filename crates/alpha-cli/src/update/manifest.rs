//! The signed update file: format, signature and strict parsing
//! (`docs/updates.md`).
//!
//! The file is one line with the base64 Ed25519 signature, a `\n`, and then
//! the JSON text. The signature covers [`SIGNATURE_CONTEXT`] followed by the
//! exact JSON bytes, so nothing of the JSON is parsed before the signature
//! has been checked, and a signature made with the same key for another
//! purpose is never valid here.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use ring::digest;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;

use crate::diagnose::parse_https_url;

/// Largest update file that is read.
pub const MAX_MANIFEST_LEN: usize = 64 * 1024;

/// Largest package a manifest may name: several times the size of the
/// biggest one of today (about 100 MB).
pub const MAX_PACKAGE_LEN: u64 = 1 << 30;

/// Signed in front of the JSON bytes: binds the signature to this purpose
/// and to this format.
pub const SIGNATURE_CONTEXT: &[u8] = b"protocol-alpha client update v1\n";

/// The only value of `format` this build understands.
const FORMAT: u32 = 1;

/// Longest URL of a package.
const MAX_URL_LEN: usize = 1024;

/// Length of an Ed25519 signature in base64.
const SIGNATURE_B64_LEN: usize = 88;

/// Each part of a version stays below this: the Android `versionCode` is
/// `MAJOR * 1_000_000 + MINOR * 1_000 + PATCH`, and Windows Installer allows
/// at most 255 for the first two.
const VERSION_PART_LIMIT: u16 = 1000;

/// Name of the Windows installer in `files`.
pub const WINDOWS_X64_MSI: &str = "windows-x64-msi";

/// Name of the Android app in `files`.
pub const ANDROID_APK: &str = "android-apk";

/// Why an update file was refused. Never quotes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// Longer than [`MAX_MANIFEST_LEN`] or without a signature line.
    Malformed,
    /// The build trusts no key, so updates are turned off.
    NoKeys,
    /// The signature belongs to none of the trusted keys.
    Signature,
    /// Signed, but of a newer format than this build understands.
    Format,
    /// Signed, but a field is missing or breaks a limit.
    Invalid,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "this is not an update file",
            Self::NoKeys => "this build has no update key, so updates are off",
            Self::Signature => "the signature of the update file is not valid",
            Self::Format => "the update file has a newer format than this program understands",
            Self::Invalid => "the update file has a missing or wrong field",
        })
    }
}

impl std::error::Error for ManifestError {}

/// An Ed25519 public key that may sign update files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateKey(pub [u8; 32]);

impl FromStr for UpdateKey {
    type Err = &'static str;

    /// Parses the base64 of the 32 key bytes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        BASE64_STANDARD
            .decode(text)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Self)
            .ok_or("an update key is 32 bytes in base64")
    }
}

/// `MAJOR.MINOR.PATCH`, each part a plain number below 1000. Compares by
/// number, not by text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u16,
    minor: u16,
    patch: u16,
}

impl Version {
    /// The version of this build.
    ///
    /// # Panics
    ///
    /// Never: a test checks that the version of the crate parses.
    #[must_use]
    pub fn current() -> Self {
        // A compile-time constant, not data from the network.
        #[allow(clippy::expect_used)]
        env!("CARGO_PKG_VERSION")
            .parse()
            .expect("the version of the crate is MAJOR.MINOR.PATCH")
    }
}

impl FromStr for Version {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const ERROR: &str = "a version is MAJOR.MINOR.PATCH, each part below 1000";
        let part = |text: Option<&str>| {
            let text = text.ok_or(ERROR)?;
            let plain = !text.is_empty()
                && text.len() <= 3
                && text.bytes().all(|b| b.is_ascii_digit())
                && (text == "0" || !text.starts_with('0'));
            let number = if plain {
                text.parse::<u16>().ok()
            } else {
                None
            };
            number.filter(|&n| n < VERSION_PART_LIMIT).ok_or(ERROR)
        };
        let mut parts = text.split('.');
        let version = Self {
            major: part(parts.next())?,
            minor: part(parts.next())?,
            patch: part(parts.next())?,
        };
        if parts.next().is_some() {
            return Err(ERROR);
        }
        Ok(version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// One downloadable package of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Where to download it: an `https://` URL in printable ASCII without
    /// spaces.
    pub url: String,
    /// Its exact length in bytes, from 1 to [`MAX_PACKAGE_LEN`].
    pub size: u64,
    /// SHA-256 of its contents.
    pub sha256: [u8; digest::SHA256_OUTPUT_LEN],
}

impl Package {
    /// The last part of the URL as a file name: ASCII letters, digits, `.`,
    /// `_` and `-`, not starting with a dot. `None` if it is anything else.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        let name = self.url.rsplit('/').next()?;
        let plain = !name.is_empty()
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        plain.then_some(name)
    }
}

/// The contents of an update file: the newest release for the clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Version of the release.
    pub version: Version,
    /// Whether clients may install it without asking. `false` for a release
    /// that needs something from the person first, such as new servers.
    pub automatic: bool,
    /// Packages by target, for example [`WINDOWS_X64_MSI`]. Targets this
    /// build does not know are kept: they are for other clients.
    pub packages: BTreeMap<String, Package>,
}

/// The JSON text. Unknown fields are ignored, so that later releases can add
/// some without breaking the clients already installed.
#[derive(Deserialize)]
struct RawManifest {
    format: u32,
    version: Option<String>,
    automatic: Option<bool>,
    files: Option<BTreeMap<String, RawPackage>>,
}

#[derive(Deserialize)]
struct RawPackage {
    url: String,
    size: u64,
    sha256: String,
}

impl Manifest {
    /// Checks the signature of an update file against `keys` and parses it.
    ///
    /// # Errors
    ///
    /// See [`ManifestError`]. With no keys nothing is accepted.
    pub fn open(file: &[u8], keys: &[UpdateKey]) -> Result<Self, ManifestError> {
        if keys.is_empty() {
            return Err(ManifestError::NoKeys);
        }
        if file.len() > MAX_MANIFEST_LEN {
            return Err(ManifestError::Malformed);
        }
        let split = file
            .iter()
            .position(|&b| b == b'\n')
            .filter(|&at| at == SIGNATURE_B64_LEN)
            .ok_or(ManifestError::Malformed)?;
        let (signature, json) = file.split_at(split);
        let signature = BASE64_STANDARD
            .decode(signature)
            .map_err(|_| ManifestError::Malformed)?;
        let json = json.get(1..).unwrap_or_default();
        let signed = [SIGNATURE_CONTEXT, json].concat();
        let valid = keys.iter().any(|key| {
            UnparsedPublicKey::new(&ED25519, key.0)
                .verify(&signed, &signature)
                .is_ok()
        });
        if !valid {
            return Err(ManifestError::Signature);
        }
        Self::parse(json)
    }

    /// Parses the JSON text of an update file. Call it only on text whose
    /// signature has been checked ([`Manifest::open`]); public for the fuzz
    /// target `update_manifest`.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Format`] or [`ManifestError::Invalid`].
    pub fn parse(json: &[u8]) -> Result<Self, ManifestError> {
        let raw: RawManifest = serde_json::from_slice(json).map_err(|_| ManifestError::Invalid)?;
        if raw.format != FORMAT {
            return Err(ManifestError::Format);
        }
        let version = raw
            .version
            .and_then(|text| text.parse().ok())
            .ok_or(ManifestError::Invalid)?;
        let packages = raw
            .files
            .ok_or(ManifestError::Invalid)?
            .into_iter()
            .map(|(target, package)| Ok((target, package.check()?)))
            .collect::<Result<_, ManifestError>>()?;
        Ok(Self {
            version,
            automatic: raw.automatic.ok_or(ManifestError::Invalid)?,
            packages,
        })
    }

    /// The package for `target`, if this release is newer than `installed`.
    /// An older or equal release is never offered: a signed file of the past
    /// must not bring an old version back.
    #[must_use]
    pub fn update_for(&self, target: &str, installed: Version) -> Option<&Package> {
        self.packages
            .get(target)
            .filter(|_| self.version > installed)
    }
}

impl RawPackage {
    fn check(self) -> Result<Package, ManifestError> {
        // `parse_https_url` drops the fragment unchecked, and the whole URL is
        // kept here.
        let valid = self.url.len() <= MAX_URL_LEN
            && self.url.bytes().all(|b| b.is_ascii_graphic())
            && parse_https_url(&self.url).is_ok()
            && (1..=MAX_PACKAGE_LEN).contains(&self.size);
        match parse_sha256(&self.sha256) {
            Some(sha256) if valid => Ok(Package {
                url: self.url,
                size: self.size,
                sha256,
            }),
            _ => Err(ManifestError::Invalid),
        }
    }
}

/// Parses 64 lowercase hex digits, as `sha256sum` prints them.
fn parse_sha256(text: &str) -> Option<[u8; digest::SHA256_OUTPUT_LEN]> {
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; digest::SHA256_OUTPUT_LEN];
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != out.len() {
        return None;
    }
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = nibble(*high)? << 4 | nibble(*low)?;
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests;
