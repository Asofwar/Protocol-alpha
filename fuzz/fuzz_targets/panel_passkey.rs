#![no_main]

use libfuzzer_sys::fuzz_target;

#[cfg(target_os = "linux")]
use webauthn_rs_proto::{PublicKeyCredential, RegisterPublicKeyCredential};

#[cfg(target_os = "linux")]
#[path = "../../crates/alpha-cli/src/admin/passkeys/wire.rs"]
mod wire;

fuzz_target!(|data: &[u8]| {
    #[cfg(target_os = "linux")]
    {
        const DOMAIN: &str = "panel.example.test";
        if let Ok(s) = std::str::from_utf8(data) {
            if wire::valid_name(s) {
                assert!(!s.is_empty() && s.len() <= 48 * 4);
                assert!(!s.chars().any(char::is_control));
            }
        }
        if wire::registration(data, DOMAIN).is_some() {
            assert!(wire::registration(data, "other.example.test").is_none());
        }
        if wire::assertion(data, DOMAIN, &[1; 16]).is_some() {
            assert!(wire::assertion(data, "other.example.test", &[1; 16]).is_none());
        }
    }
});
