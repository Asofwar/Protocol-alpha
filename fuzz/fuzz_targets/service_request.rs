#![no_main]

//! Drives the request parser of the `alpha service` control channel
//! (`ROADMAP.md` T-20.4) with arbitrary lines. Only administrators and the
//! service group reach the channel, but the service still must never panic
//! on what they send, and an error must never echo the input, which may
//! hold keys.

use alpha_cli::service::protocol::{error_line, parse_request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(bad) = parse_request(data) {
        let line = error_line(bad.id, &bad.message);
        assert!(line.ends_with(b"\n"));
        // Every error message is one of a few fixed texts.
        assert!(bad.message.len() < 64, "{}", bad.message);
    }
});
