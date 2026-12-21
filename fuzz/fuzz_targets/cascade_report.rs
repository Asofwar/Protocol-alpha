#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/admin/observation.rs"]
mod observation;

fuzz_target!(|data: &[u8]| {
    let _ = observation::parse(data, observation::RESERVE, 100);
    if let Some(report) = observation::parse(data, 1, 100) {
        let wire = serde_json::to_vec(&report).unwrap();
        assert!(observation::parse(&wire, 1, 100).is_some());
    }
});
