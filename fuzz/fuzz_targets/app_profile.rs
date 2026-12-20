#![no_main]

//! Drives the profile parsers of the apps (`alpha_cli::profile`, `docs/android.md`)
//! with arbitrary text: the TOML profile imported from a file or a QR code
//! (`Profile::from_toml`, `parseProfile`) and the JSON view the app passes
//! to `startTunnel` and `toToml` (`ProfileView::from_json`). They must never
//! panic, and whatever they accept must survive the trips the app makes:
//! TOML → profile → TOML, and view + keys → TOML → profile.

use alpha_cli::profile::{Profile, ProfileView};
use libfuzzer_sys::fuzz_target;

/// Fuzz-only key (`CLAUDE.md` §6.11), never used outside this target.
const FUZZ_KEY: [u8; 32] = [0x5a; 32];

fuzz_target!(|data: &[u8]| {
    // Both inputs reach the core as Java strings, so always as UTF-8.
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(profile) = Profile::from_toml(text) {
        let written = profile.to_toml().expect("an accepted profile writes back");
        let again = Profile::from_toml(&written).expect("a written profile parses");
        assert_eq!(again.view(), profile.view());
        assert_eq!(again.private_key_bytes(), profile.private_key_bytes());
        assert_eq!(again.psk_bytes(), profile.psk_bytes());
        let json = profile.view().to_json().expect("a view encodes");
        assert_eq!(
            &ProfileView::from_json(&json).expect("an encoded view parses"),
            profile.view()
        );
    }

    if let Ok(view) = ProfileView::from_json(text) {
        if let Ok(profile) = Profile::new(view.clone(), &FUZZ_KEY, Some(&FUZZ_KEY)) {
            let written = profile.to_toml().expect("an accepted profile writes back");
            let again = Profile::from_toml(&written).expect("a written profile parses");
            assert_eq!(again.view(), &view);
            assert_eq!(again.private_key_bytes(), &FUZZ_KEY);
            assert_eq!(again.psk_bytes(), Some(&FUZZ_KEY));
        }
    }
});
