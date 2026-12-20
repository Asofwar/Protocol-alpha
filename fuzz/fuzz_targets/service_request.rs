#![no_main]

//! Drives the request parser of the `alpha service` control channel
//! (`ROADMAP.md` T-20.4) with arbitrary lines, and the key and profile calls
//! of the desktop GUI (`ROADMAP.md` T-20.5) with whatever it accepts. Only
//! administrators and the service group reach the channel, but the service
//! still must never panic on what they send, and an error must never echo
//! the input, which may hold keys.

use alpha_cli::service::codec;
use alpha_cli::service::protocol::{error_line, parse_request, Request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_request(data) {
        Err(bad) => {
            let line = error_line(bad.id, &bad.message);
            assert!(line.ends_with(b"\n"));
            // Every error message is one of a few fixed texts.
            assert!(bad.message.len() < 64, "{}", bad.message);
        }
        Ok((id, Request::Codec(request))) => {
            let line = codec::answer(id, request);
            assert!(line.ends_with(b"\n"));
            assert!(line.starts_with(b"{\"id\":"), "one answer object");
        }
        Ok(_) => {}
    }
});
