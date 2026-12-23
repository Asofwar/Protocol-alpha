//! Finding and checking updates of the clients (`ROADMAP.md` T-26,
//! `docs/updates.md`).
//!
//! Every release puts one small signed file at a fixed address
//! ([`UPDATE_URL`]). It names the newest version and the packages of each
//! client with their SHA-256. A client accepts it only with a valid
//! signature of a key built into the program ([`UPDATE_KEYS`]), and only for
//! a version newer than its own. What to do with a new version is up to the
//! client: the service of the desktop app on Windows installs it, the
//! Android app hands it to the system installer.

pub mod fetch;
pub mod manifest;

use std::fmt;
use std::path::Path;

use fetch::{FetchError, Fetcher};
use manifest::{Manifest, ManifestError, UpdateKey, Version};

/// Where the newest update file is.
pub const UPDATE_URL: &str =
    "https://github.com/Asofwar/Protocol-alpha/releases/download/updates/clients-v1";

/// Keys that may sign update files. More than one lets a new key be
/// introduced before the old one is retired. The private key is a secret of
/// the GitHub environment `release` (docs/development.md).
pub const UPDATE_KEYS: &[UpdateKey] = &[UpdateKey([
    0xa4, 0x40, 0x8c, 0xf9, 0xe0, 0x2b, 0x79, 0x05, 0x87, 0xa4, 0x37, 0x42, 0x13, 0x8c, 0x46, 0xeb,
    0x9f, 0xf2, 0xd4, 0x10, 0xe8, 0xfe, 0x5a, 0x78, 0x1e, 0xa2, 0x6a, 0xb9, 0xd1, 0x62, 0x67, 0xe3,
])];

/// Why there is no answer about updates.
#[derive(Debug)]
pub enum UpdateError {
    /// The update file could not be downloaded.
    Fetch(FetchError),
    /// The update file was refused.
    Manifest(ManifestError),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(err) => err.fmt(f),
            Self::Manifest(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<FetchError> for UpdateError {
    fn from(err: FetchError) -> Self {
        Self::Fetch(err)
    }
}

impl From<ManifestError> for UpdateError {
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

/// Downloads the update file from `url` and checks it against `keys`.
///
/// # Errors
///
/// See [`UpdateError`]. Without keys nothing is downloaded.
pub async fn latest(
    fetcher: &Fetcher,
    url: &str,
    keys: &[UpdateKey],
) -> Result<Manifest, UpdateError> {
    if keys.is_empty() {
        return Err(ManifestError::NoKeys.into());
    }
    let file = fetcher.manifest(url).await?;
    Ok(Manifest::open(&file, keys)?)
}

/// Downloads the package for `target` to `path`, if the newest release has
/// one and is newer than `installed`. Returns that release, or `None` when
/// there is nothing to download. Whatever was at `path` is gone after the
/// call; only `Ok(Some(_))` leaves a file there, the checked package.
///
/// # Errors
///
/// See [`UpdateError`].
pub async fn download(
    fetcher: &Fetcher,
    url: &str,
    keys: &[UpdateKey],
    target: &str,
    installed: Version,
    path: &Path,
) -> Result<Option<Manifest>, UpdateError> {
    let _ = tokio::fs::remove_file(path).await;
    let manifest = latest(fetcher, url, keys).await?;
    let Some(package) = manifest.update_for(target, installed) else {
        return Ok(None);
    };
    let write = async {
        let mut file = tokio::fs::File::create(path)
            .await
            .map_err(FetchError::Write)?;
        fetcher.package(package, &mut file, |_| {}).await
    };
    if let Err(err) = write.await {
        // Nothing may take a part of a package for the package.
        let _ = tokio::fs::remove_file(path).await;
        return Err(err.into());
    }
    Ok(Some(manifest))
}
