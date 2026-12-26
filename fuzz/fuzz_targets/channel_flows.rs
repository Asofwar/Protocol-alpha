#![no_main]

//! Exercise inner IP header lengths, extension chains and fragments.
//! A live flow must stay pinned even as additional channels become ready.

use alpha_cli::flow::FlowMap;
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

fuzz_target!(|input: &[u8]| {
    let Some((&mask, packet)) = input.split_first() else {
        return;
    };
    let mut map = FlowMap::new(mask & 0x80 != 0);
    if let Some(i) = map.select(packet, mask, Duration::ZERO) {
        assert!(i < 4 && mask & (1 << i) != 0);
        assert_eq!(map.select(packet, 15, Duration::from_secs(10)), Some(i));
        let other = 15 ^ (1 << i);
        let j = map.select(packet, other, Duration::from_secs(11));
        assert!(j.is_some_and(|j| j < 4 && j != i));
    }
    assert!(map.select(packet, 0, Duration::MAX).is_none());
});
