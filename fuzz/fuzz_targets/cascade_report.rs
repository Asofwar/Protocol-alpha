#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/admin/observation.rs"]
mod observation;

fuzz_target!(|data: &[u8]| {
    if let Some((last, size)) = data.split_last() {
        if let Ok(bytes) = size.try_into() {
            if let Some(payload) = observation::complete(usize::from_be_bytes(bytes), *last) {
                assert!(payload <= observation::LIMIT && payload > 0);
                assert_eq!(*last, 0xff);
            }
        }
    }
    let _ = observation::parse(data, observation::RESERVE, 100);
    if let Some(report) = observation::parse(data, 1, 100) {
        let wire = serde_json::to_vec(&report).unwrap();
        assert!(observation::parse(&wire, 1, 100).is_some());
    }
});
