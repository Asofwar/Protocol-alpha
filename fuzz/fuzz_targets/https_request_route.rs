#![no_main]

//! Drives the HTTPS transport's request routing (`SPEC.md` §12.3, §12.6)
//! with arbitrary method, path and headers: it must never panic, must only
//! pick the WebSocket on the exact secret path, and must never map a path
//! outside the decoy site directory.

use std::path::Component;

use alpha_cli::transport::https::{classify_request, site_relative_path, RequestRoute};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::Method;
use libfuzzer_sys::fuzz_target;

const WS_PATH: &str = "/MURfGs3qREjqZ6pPuvcofg";

fuzz_target!(|data: &[u8]| {
    // Layout: method line, path line, then "name: value" header lines.
    let mut lines = data.split(|&b| b == b'\n');
    let method = lines
        .next()
        .and_then(|m| Method::from_bytes(m).ok())
        .unwrap_or(Method::GET);
    let path = lines
        .next()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_default();
    let mut headers = HeaderMap::new();
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let value = value.get(1..).unwrap_or_default();
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            headers.append(name, value);
        }
    }

    if let RequestRoute::WebSocket { accept } = classify_request(&method, &path, &headers, WS_PATH)
    {
        assert_eq!(path, WS_PATH);
        assert_eq!(method, Method::GET);
        assert!(!accept.is_empty());
    }
    if let Some(rel) = site_relative_path(&path) {
        assert!(rel.components().all(|c| matches!(c, Component::Normal(_))));
    }
});
