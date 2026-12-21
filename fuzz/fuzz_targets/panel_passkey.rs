#![no_main]

use libfuzzer_sys::fuzz_target;

#[cfg(target_os = "linux")]
use webauthn_rs_proto::{PublicKeyCredential, RegisterPublicKeyCredential};

#[cfg(target_os = "linux")]
#[path = "../../crates/alpha-cli/src/admin/passkeys/wire.rs"]
mod wire;

#[cfg(target_os = "linux")]
#[path = "../../crates/alpha-cli/src/admin/web/key_request.rs"]
mod key_request;

fuzz_target!(|data: &[u8]| {
    #[cfg(target_os = "linux")]
    {
        if let Some(p) = key_request::proof(data) {
            assert!(data.len() <= key_request::PROOF_LIMIT);
            assert_eq!(p.ticket.len(), 43);
            assert!(p.credential.get().starts_with('{'));
            assert!(p.code.len() == 6 || p.code.is_empty());
        }
        if let Some(command) = key_request::change(data) {
            assert!(data.len() <= 1024);
            match command {
                key_request::Change::Login {} => {}
                key_request::Change::Add { key, name, code } => {
                    let _ = (key, code, wire::valid_name(&name));
                }
                key_request::Change::Remove { key, id, code } => {
                    let _ = (key, code);
                    assert_eq!(id.len(), 43);
                }
            }
        }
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
