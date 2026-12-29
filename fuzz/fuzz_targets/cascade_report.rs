#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/alpha-cli/src/admin/observation.rs"]
mod observation;

fuzz_target!(|data: &[u8]| {
    if let Some((&here, frame)) = data.split_first() {
        if let Some(hops) = observation::chain_request(frame, here, true, true) {
            assert!((1..hops).contains(&here) && hops <= 8);
        }
        assert!(observation::chain_request(frame, here, true, false).is_none());
        if let Some(hops) = observation::chain_request(frame, here, false, false) {
            assert_eq!(hops, here);
        }
    }
    if let Some(payload) = observation::sample_chunk(data) {
        assert!(payload.len() <= observation::BLOCK && payload.iter().all(|b| *b == 0));
    }
    if let Some((last, size)) = data.split_last() {
        if let Ok(bytes) = size.try_into() {
            if let Some(payload) = observation::complete(usize::from_be_bytes(bytes), *last) {
                assert!(payload <= observation::LIMIT && payload > 0);
                assert_eq!(*last, 0xff);
            }
        }
    }
    if let Some(speed) = observation::measurement(data,1) {
        assert_eq!(speed.hop,1);
        assert!(observation::measurement(&serde_json::to_vec(&speed).unwrap(),1).is_some());
    }
    let _ = observation::parse(data, 0, 100);
    let _ = observation::parse(data, observation::RESERVE, 100);
    if let Some(report) = observation::parse(data, 1, 100) {
        let wire = serde_json::to_vec(&report).unwrap();
        assert!(observation::parse(&wire, 1, 100).is_some());
    }
});
