#![no_main]

//! Drives `alpha diagnose`'s HTTP response parsing (`SPEC.md` §12.9) with
//! arbitrary bytes from an untrusted server, fed in arbitrary chunks: it must
//! never panic, must accept only an `HTTP/1.x` status line with a three-digit
//! code in `100..=999`, must never keep more than `MAX_HTTP_HEAD` bytes, and
//! must not depend on how the bytes were split into reads.

use alpha_cli::diagnose::{feed_status_head, parse_status_line, MAX_HTTP_HEAD};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Layout: one byte of chunk size (0 means 1), then the response bytes.
    let Some((&size, stream)) = data.split_first() else {
        return;
    };
    let size = usize::from(size).max(1);

    let whole = parse_status_line(stream);
    if let Ok(Some(code)) = whole {
        assert!((100..=999).contains(&code));
        assert!(stream.starts_with(b"HTTP/1."));
        let line_end = stream.windows(2).position(|w| w == b"\r\n").unwrap();
        let line = &stream[..line_end];
        let code_field = line.split(|&b| b == b' ').nth(1).unwrap();
        assert_eq!(code_field, code.to_string().as_bytes());
    }

    // Feeding the same bytes read by read, as `http_get` does.
    let mut head = Vec::new();
    let mut fed = Ok(None);
    for chunk in stream.chunks(size) {
        fed = feed_status_head(&mut head, chunk);
        assert!(head.len() <= MAX_HTTP_HEAD);
        if !matches!(fed, Ok(None)) {
            break;
        }
    }
    let capped = &stream[..stream.len().min(MAX_HTTP_HEAD)];
    assert_eq!(fed, parse_status_line(capped));
    assert!(stream.starts_with(&head));
});
