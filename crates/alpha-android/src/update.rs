//! New versions of the Android app (`ROADMAP.md` T-26.4, `docs/updates.md`).
//!
//! The app asks for the newest version ([`check`]) and gets its APK
//! ([`download`]) here, so that the signature and the SHA-256 are checked by
//! the same code as on the desktop. The APK then goes to the installer of
//! Android, which accepts it only with the certificate of the installed app
//! and a higher version code.
//!
//! Both functions block. Their answer is JSON:
//!
//! ```json
//! {"update": {"version": "0.2.0", "automatic": true, "size": 31457280}}
//! {"problem": "network"}
//! {}
//! ```
//!
//! The last one means that there is nothing newer.

use std::future::Future;
use std::path::Path;

use alpha_cli::service::protocol::UpdateProblem;
use alpha_cli::service::updates::problem_of;
use alpha_cli::update::fetch::Fetcher;
use alpha_cli::update::manifest::{Manifest, Version, ANDROID_APK};
use alpha_cli::update::{self, UpdateError, UPDATE_KEYS, UPDATE_URL};
use serde::Serialize;

/// What the app learns from [`check`] and [`download`].
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct Answer {
    #[serde(skip_serializing_if = "Option::is_none")]
    update: Option<Offer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<UpdateProblem>,
}

/// A version newer than this one.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct Offer {
    version: String,
    /// Whether it may be installed without asking the user.
    automatic: bool,
    /// Length of the APK in bytes.
    size: u64,
}

/// Asks for the newest version.
#[must_use]
pub fn check() -> String {
    answer(async {
        let newest = update::latest(&Fetcher::new(), UPDATE_URL, UPDATE_KEYS).await?;
        Ok(Some(newest))
    })
}

/// Downloads the APK of the newest version to `path`. A file is there only
/// if the answer names an update.
#[must_use]
pub fn download(path: &Path) -> String {
    answer(async {
        let fetcher = Fetcher::new();
        let installed = Version::current();
        update::download(
            &fetcher,
            UPDATE_URL,
            UPDATE_KEYS,
            ANDROID_APK,
            installed,
            path,
        )
        .await
    })
}

/// Runs `work` on this thread and writes down how it went.
fn answer(work: impl Future<Output = Result<Option<Manifest>, UpdateError>>) -> String {
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_or(Err(UpdateProblem::Network), |runtime| {
            runtime.block_on(work).map_err(|err| problem_of(&err))
        });
    let answer = match result {
        Ok(newest) => Answer {
            update: newest.and_then(|manifest| offer(&manifest, Version::current())),
            problem: None,
        },
        Err(problem) => Answer {
            update: None,
            problem: Some(problem),
        },
    };
    // Plain strings and numbers: this cannot fail.
    serde_json::to_string(&answer).unwrap_or_default()
}

/// What `manifest` has for an app of version `installed`.
fn offer(manifest: &Manifest, installed: Version) -> Option<Offer> {
    let package = manifest.update_for(ANDROID_APK, installed)?;
    Some(Offer {
        version: manifest.version.to_string(),
        automatic: manifest.automatic,
        size: package.size,
    })
}

#[cfg(test)]
mod tests;
