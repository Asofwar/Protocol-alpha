#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    if let Some(exit) = alpha_cli::trace::parse(body) {
        assert_eq!(exit.country.len(), 2);
        assert!(exit.country.bytes().all(|b| b.is_ascii_uppercase()));
    }
});
