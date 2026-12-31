#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/platform/keenetic/panel/request.rs"]
pub mod request;

fuzz_target!(|data: &[u8]| {
    if let Some(change) = request::parse(data) {
        assert!(change.slot <= 15);
        if let request::Action::Import { profile, .. } = change.action {
            let _ = alpha_cli::profile::Profile::from_toml(&profile);
        }
    }
});
