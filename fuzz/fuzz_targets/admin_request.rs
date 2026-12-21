#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/admin/request.rs"]
mod request;

fuzz_target!(|data: &[u8]| {
    if let Some(action) = request::parse(data) {
        let canonical = serde_json::to_vec(&action).unwrap();
        assert!(request::parse(&canonical).is_some());
    }
});
