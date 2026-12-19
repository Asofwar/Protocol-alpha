#![no_main]

//! Drives the record decoder of the HTTP/2 tunnel stream (`SPEC.md`
//! §12.4.2) with arbitrary body bytes cut into arbitrary chunks, as DATA
//! frames would cut them. It must never panic, must only return records of
//! 1..=MAX_RECORD bytes, and the records it returns, encoded again, must be
//! exactly the prefix of the stream it consumed.

use alpha_cli::transport::records::{encode_record, RecordDecoder, RecordError, MAX_RECORD};
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;

/// Most chunk boundaries taken from the input.
const MAX_CUTS: usize = 16;

fuzz_target!(|data: &[u8]| {
    // Layout: one byte with the number of cuts, that many bytes choosing
    // where the cuts fall, then the body bytes.
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let n = usize::from(n) % (MAX_CUTS + 1);
    let (cut_bytes, stream) = rest.split_at(n.min(rest.len()));
    let mut cuts: Vec<usize> = cut_bytes
        .iter()
        .map(|&c| usize::from(c) * stream.len() / 256)
        .collect();
    cuts.sort_unstable();
    cuts.push(stream.len());

    let mut dec = RecordDecoder::new();
    let mut reencoded = BytesMut::new();
    let mut failed = None;
    let mut start = 0;
    'chunks: for &end in &cuts {
        let Some(chunk) = stream.get(start..end) else {
            continue;
        };
        start = end;
        dec.push(chunk);
        loop {
            match dec.next_record() {
                Ok(Some(record)) => {
                    assert!(!record.is_empty() && record.len() <= MAX_RECORD);
                    assert!(encode_record(&record, &mut reencoded));
                }
                Ok(None) => break,
                Err(e) => {
                    failed = Some(e);
                    break 'chunks;
                }
            }
        }
    }

    // The records came from the front of the stream, in order.
    assert!(stream.starts_with(&reencoded));
    match failed {
        // Everything not returned is still buffered: a partial record.
        None => assert_eq!(reencoded.len() + dec.buffered(), stream.len()),
        // The stream is dead; the bad length prefix follows the records.
        Some(e) => {
            let prefix = stream
                .get(reencoded.len()..reencoded.len() + 2)
                .and_then(|p| <[u8; 2]>::try_from(p).ok())
                .map(|p| usize::from(u16::from_be_bytes(p)));
            match e {
                RecordError::Empty => assert_eq!(prefix, Some(0)),
                RecordError::TooLong(len) => {
                    assert!(len > MAX_RECORD);
                    assert_eq!(prefix, Some(len));
                }
            }
            assert_eq!(dec.next_record(), Err(e));
            assert_eq!(dec.buffered(), 0);
        }
    }
});
