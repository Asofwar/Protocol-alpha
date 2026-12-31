#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/admin/request.rs"]
mod request;

fuzz_target!(|data: &[u8]| {
    let _ = request::decode_link(1, data);
    if let Some(reply) = request::release_reply(data, 1) {
        assert_eq!(serde_json::to_vec(&reply).unwrap(), data);
        assert!(request::release_reply(data, 2).is_none());
    }
    let _ = request::security(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = request::login(text);
    }
    let _ = request::session_target(data);
    let _ = request::delivery_hop(data);
    if let Some(action) = request::parse(data) {
        if let request::Request::ReleaseStatus { hop } = &action {
            assert!((1..=8).contains(hop));
        }
        if let request::Request::ApplyPrepared { id } = &action {
            assert_eq!(id.len(), 64);
            assert!(id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        }
        let canonical = serde_json::to_vec(&action).unwrap();
        assert!(request::parse(&canonical).is_some());
    }
});
