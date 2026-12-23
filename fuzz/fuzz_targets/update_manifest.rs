#![no_main]

//! Drives the parser of client update files (`docs/updates.md`) with
//! arbitrary bytes from an untrusted server: as a whole file, whose
//! signature can never be right here, and as the JSON text behind the
//! signature. It must never panic, and whatever it accepts must keep the
//! limits that the installers rely on.

use alpha_cli::update::manifest::{Manifest, MAX_PACKAGE_LEN};
use alpha_cli::update::UPDATE_KEYS;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(Manifest::open(data, UPDATE_KEYS).is_err());

    let Ok(manifest) = Manifest::parse(data) else {
        return;
    };
    let version = manifest.version;
    assert_eq!(version.to_string().parse(), Ok(version));
    for (target, package) in &manifest.packages {
        assert!(package.url.starts_with("https://"));
        assert!(package.url.bytes().all(|b| b.is_ascii_graphic()));
        assert!((1..=MAX_PACKAGE_LEN).contains(&package.size));
        assert!(manifest.update_for(target, version).is_none());
    }
});
