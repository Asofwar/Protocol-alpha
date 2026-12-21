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

    // push + next_record is the oracle for streaming delivery, including
    // one early stop selected by the input (n == 0 means no stop).
    let mut dec = RecordDecoder::new();
    let mut streaming = RecordDecoder::new();
    let mut count = 0;
    let mut stopped = false;
    let mut reencoded = BytesMut::new();
    let mut failed = None;
    let mut start = 0;
    'chunks: for &end in &cuts {
        let Some(chunk) = stream.get(start..end) else {
            continue;
        };
        start = end;
        dec.push(chunk);
        let mut input = chunk;
        loop {
            let result = streaming.push_and_drain(input, |record| {
                assert!(!record.is_empty() && record.len() <= MAX_RECORD);
                assert!(encode_record(&record, &mut reencoded));
                assert_eq!(dec.next_record(), Ok(Some(record)));
                count += 1;
                count != n
            });
            if result == Ok(false) {
                assert!(!stopped && count == n);
                stopped = true;
                assert_eq!(streaming.buffered(), dec.buffered());
                input = &[];
                continue;
            }
            assert_eq!(result, dec.next_record().map(|extra| extra.is_none()));
            assert_eq!(streaming.buffered(), dec.buffered());
            if let Err(e) = result {
                failed = Some(e);
                break 'chunks;
            }
            break;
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
            assert_eq!(streaming.push_and_drain(&[0, 1, 42], |_| false), Err(e));
            assert_eq!(streaming.buffered(), 0);
            assert_eq!(dec.buffered(), 0);
        }
    }
});
