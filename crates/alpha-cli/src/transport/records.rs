//! Record framing of the HTTP/2 transport stream (`SPEC.md` §12.4.2).
//!
//! Inside the body of the tunnel stream every protocol message travels as one
//! record: a 2-byte big-endian length, then exactly that many message bytes.
//! HTTP/2 does not keep DATA frame boundaries, so a record may span several
//! DATA frames and one DATA frame may carry several records.
//!
//! The decoder is fed raw body chunks straight from the network and is
//! therefore hostile-input code (`CLAUDE.md` §6.7): it never panics, never
//! indexes without a length check and keeps at most one chunk plus one
//! partial record buffered.
//!
//! The module also holds what the server and the client share for sending:
//! `BatchEncoder`, which packs queued messages into one body chunk, and
//! the channel-backed body that carries those chunks.

use std::convert::Infallible;
use std::fmt;
use std::io::Cursor;
use std::pin::Pin;
use std::task::{Context, Poll};

use alpha_core::constants::MAX_WS_MESSAGE;
use bytes::{buf::Chain, Buf, BufMut as _, Bytes, BytesMut};
use hyper::body::{Body, Frame};
use tokio::sync::mpsc;

/// Size of the record length prefix.
pub const RECORD_HEADER_LEN: usize = 2;

/// Largest message a record may carry: the same limit as one WebSocket
/// message (`MAX_WS_MESSAGE`, `SPEC.md` §12.4).
pub const MAX_RECORD: usize = MAX_WS_MESSAGE;

/// Largest body chunk [`encode_batch`] builds: one HTTP/2 DATA frame at the
/// default `SETTINGS_MAX_FRAME_SIZE` (16 KiB), so a batch normally leaves in
/// a single frame (`SPEC.md` §12.7).
pub const BATCH_LIMIT: usize = 16 * 1024;

/// A record the decoder refuses. Either one ends the stream: a legitimate
/// peer never sends it (`SPEC.md` §12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// Length prefix 0.
    Empty,
    /// Length prefix above [`MAX_RECORD`]; carries the announced length.
    TooLong(usize),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::Empty => write!(f, "empty record"),
            RecordError::TooLong(len) => {
                write!(f, "record of {len} bytes exceeds {MAX_RECORD}")
            }
        }
    }
}

impl std::error::Error for RecordError {}

fn record_len(msg: &[u8]) -> Option<u16> {
    if msg.is_empty() || msg.len() > MAX_RECORD {
        return None;
    }
    u16::try_from(msg.len()).ok()
}

/// Appends `msg` as one record to `out`.
///
/// Returns `false` and leaves `out` unchanged if `msg` is empty or longer
/// than [`MAX_RECORD`]; the caller drops such a message like a lost UDP
/// packet. The protocol core never produces one.
pub fn encode_record(msg: &[u8], out: &mut BytesMut) -> bool {
    let Some(len) = record_len(msg) else {
        return false;
    };
    let extra = RECORD_HEADER_LEN + msg.len();
    if !out.try_reclaim(extra) {
        grow_records(out, extra);
    }
    out.put_u16(len);
    out.extend_from_slice(msg);
    true
}

// A short first record can underestimate a batch. Avoid doubling the
// allocation past one HTTP/2 frame when the batch still fits (SPEC §12.7).
#[cold]
fn grow_records(out: &mut BytesMut, extra: usize) {
    let size = out.len() + extra;
    if size > BATCH_LIMIT {
        out.reserve(extra);
        return;
    }
    let mut grown = BytesMut::with_capacity(size.next_power_of_two().min(BATCH_LIMIT));
    grown.extend_from_slice(out);
    *out = grown;
}

/// Encodes `first` and then further messages taken from `next` as records
/// into one body chunk (`SPEC.md` §12.7: several records may share a DATA
/// frame).
///
/// Another message is taken only while a record of the largest size still
/// fits into [`BATCH_LIMIT`], so the chunk never exceeds it. `next` is a
/// non-blocking poll of the send queue (`try_recv`); messages it does not
/// hand out stay queued for the next batch. Messages that cannot be encoded
/// (empty or longer than [`MAX_RECORD`]) are dropped like lost UDP packets.
/// The result is empty only if every message taken was dropped.
pub fn encode_batch(first: &[u8], next: impl FnMut() -> Option<Bytes>) -> Bytes {
    let mut out = BytesMut::with_capacity(RECORD_HEADER_LEN + first.len().min(MAX_RECORD));
    append_batch(&mut out, first, next);
    out.freeze()
}

fn append_batch(out: &mut BytesMut, first: &[u8], mut next: impl FnMut() -> Option<Bytes>) {
    encode_record(first, out);
    while out.len() + RECORD_HEADER_LEN + MAX_RECORD <= BATCH_LIMIT {
        let Some(msg) = next() else { break };
        encode_record(&msg, out);
    }
}

/// One HTTP/2 body chunk. Hyper consumes both parts as a single `Buf`.
pub(super) type BodyChunk = Chain<Cursor<[u8; RECORD_HEADER_LEN]>, Bytes>;

/// A complete batch or a static page already contains all its body bytes.
pub(super) fn unprefixed(data: Bytes) -> BodyChunk {
    let mut chunk = Cursor::new([0; RECORD_HEADER_LEN]).chain(data);
    chunk.advance(RECORD_HEADER_LEN);
    chunk
}

/// Reusable space for queued records on one tunnel (SPEC §12.4.2, §12.7).
#[derive(Default)]
pub(super) struct BatchEncoder {
    buf: BytesMut,
}

impl BatchEncoder {
    /// Send an isolated packet immediately. For a burst, use the queue depth
    /// as a size hint and keep polling without waiting for another packet.
    pub(super) fn encode(
        &mut self,
        first: Bytes,
        queued: usize,
        next: impl FnMut() -> Option<Bytes>,
    ) -> BodyChunk {
        if queued == 0 {
            let Some(len) = record_len(&first) else {
                return unprefixed(Bytes::new());
            };
            return Cursor::new(len.to_be_bytes()).chain(first);
        }

        // A previous chunk may still be owned by hyper. Only reclaim space
        // that is no longer in use, otherwise start a separate allocation.
        let record = RECORD_HEADER_LEN + first.len().min(MAX_RECORD);
        let hint = record
            .saturating_mul(queued.saturating_add(1))
            .min(BATCH_LIMIT);
        if !self.buf.try_reclaim(hint) {
            self.buf = BytesMut::with_capacity(hint);
        }
        append_batch(&mut self.buf, &first, next);
        unprefixed(self.buf.split().freeze())
    }
}

/// Incremental record decoder for one direction of one stream.
#[derive(Default)]
pub struct RecordDecoder {
    buf: BytesMut,
    /// Set after the first error; the stream is dead from then on.
    failed: Option<RecordError>,
}

impl RecordDecoder {
    /// A decoder with an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one body chunk as received from the network.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.failed.is_none() {
            self.buf.extend_from_slice(chunk);
        }
    }

    /// Takes the next complete record, if any.
    ///
    /// `Ok(None)` means more bytes are needed. After an error every later
    /// call returns the same error: the caller must end the stream.
    ///
    /// # Errors
    ///
    /// [`RecordError`] for a length prefix of 0 or above [`MAX_RECORD`].
    pub fn next_record(&mut self) -> Result<Option<Bytes>, RecordError> {
        let Some(size) = self.record_size(&[])? else {
            return Ok(None);
        };
        if self.buf.len() < size {
            return Ok(None);
        }
        self.buf.advance(RECORD_HEADER_LEN);
        Ok(Some(self.buf.split_to(size - RECORD_HEADER_LEN).freeze()))
    }

    /// Validates the next length, even when the header straddles two frames.
    /// The returned size includes the header (`SPEC.md` §12.4.2).
    fn record_size(&mut self, chunk: &[u8]) -> Result<Option<usize>, RecordError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let header = match (&self.buf[..], chunk) {
            ([], [hi, lo, ..]) | ([hi], [lo, ..]) | ([hi, lo, ..], _) => [*hi, *lo],
            _ => return Ok(None),
        };
        let len = usize::from(u16::from_be_bytes(header));
        let error = match len {
            0 => Some(RecordError::Empty),
            n if n > MAX_RECORD => Some(RecordError::TooLong(n)),
            _ => None,
        };
        if let Some(e) = error {
            self.failed = Some(e);
            self.buf = BytesMut::new();
            return Err(e);
        }
        // `len` is at most MAX_RECORD here, so the sum cannot overflow.
        Ok(Some(RECORD_HEADER_LEN + len))
    }

    /// Appends `chunk` and hands every complete record to `deliver`, in
    /// order, until `deliver` returns `false`.
    ///
    /// Returns `Ok(true)` once all complete records were delivered and
    /// `Ok(false)` if `deliver` asked to stop.
    ///
    /// # Errors
    ///
    /// [`RecordError`] as from [`RecordDecoder::next_record`]; records
    /// before the bad one have been delivered.
    pub fn push_and_drain(
        &mut self,
        chunk: &[u8],
        mut deliver: impl FnMut(Bytes) -> bool,
    ) -> Result<bool, RecordError> {
        match self.drain_chunk(chunk, |record| deliver(Bytes::copy_from_slice(record)))? {
            None => Ok(true),
            Some(rest) => {
                // A public caller can resume with next_record() after a stop.
                self.push(rest);
                Ok(false)
            }
        }
    }

    /// Borrows whole records directly from DATA. Only a record split across
    /// frames needs scratch space. On stop, return the unread input to the
    /// caller: both tunnel readers close the stream and can discard it.
    pub(super) fn drain_chunk<'a>(
        &mut self,
        mut chunk: &'a [u8],
        mut deliver: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<&'a [u8]>, RecordError> {
        while let Some(size) = self.record_size(chunk)? {
            // A prior push() or stop may have buffered several whole records.
            let buffered = self.buf.len();
            let needed = size.saturating_sub(buffered);
            let Some((head, rest)) = chunk.split_at_checked(needed) else {
                // The length is validated. Once payload bytes arrive, size
                // scratch for this record even if it spans many tiny frames.
                if self.buf.capacity() < size && buffered + chunk.len() > RECORD_HEADER_LEN {
                    self.buf.reserve(needed);
                }
                break;
            };
            // The checked split supplies exactly the missing bytes. If only
            // the header was split, the whole payload is in this DATA frame.
            let payload = if buffered <= RECORD_HEADER_LEN {
                &head[RECORD_HEADER_LEN - buffered..]
            } else {
                self.buf.extend_from_slice(head);
                &self.buf[RECORD_HEADER_LEN..size]
            };
            let more = deliver(payload);
            if buffered > size {
                self.buf.advance(size);
            } else if buffered != 0 {
                self.buf.clear();
            }
            if !more {
                return Ok(Some(rest));
            }
            chunk = rest;
        }
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
        Ok(None)
    }

    /// Bytes buffered but not yet returned as a record.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// Body of one direction of the HTTP/2 tunnel stream: chunks of records
/// (see [`encode_batch`]) handed over through a channel.
///
/// hyper polls the body only while the stream has send capacity, so a full
/// channel means the peer stopped reading. The body ends (`END_STREAM`) once
/// every sender is dropped and the channel is drained.
pub(crate) struct ChannelBody<D = BodyChunk> {
    rx: mpsc::Receiver<D>,
}

impl<D> ChannelBody<D> {
    /// A body that yields the chunks sent into `rx`.
    pub(crate) fn new(rx: mpsc::Receiver<D>) -> Self {
        Self { rx }
    }
}

/// Waits for room in the body channel `tx`, then sends the batch held in
/// `pending` and clears it. Returns `false` if the body is gone (the stream
/// ended). Cancel-safe: `pending` is taken only together with the send.
pub(crate) async fn send_pending(
    tx: &mpsc::Sender<BodyChunk>,
    pending: &mut Option<BodyChunk>,
) -> bool {
    let Ok(permit) = tx.reserve().await else {
        return false;
    };
    if let Some(batch) = pending.take() {
        permit.send(batch);
    }
    true
}

impl<D: Buf> Body for ChannelBody<D> {
    type Data = D;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<D>, Infallible>>> {
        self.rx
            .poll_recv(cx)
            .map(|chunk| chunk.map(|data| Ok(Frame::data(data))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_all(msgs: &[&[u8]]) -> Vec<u8> {
        let mut out = BytesMut::new();
        for m in msgs {
            assert!(encode_record(m, &mut out));
        }
        out.to_vec()
    }

    fn drain(dec: &mut RecordDecoder) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        while let Some(r) = dec.next_record().unwrap() {
            got.push(r.to_vec());
        }
        got
    }

    #[test]
    fn encodes_big_endian_length_prefix() {
        let mut out = BytesMut::new();
        assert!(encode_record(&[0xaa; 0x0102], &mut out));
        assert_eq!(&out[..2], &[0x01, 0x02]);
        assert_eq!(out.len(), 2 + 0x0102);
    }

    #[test]
    fn round_trip_in_one_chunk() {
        let a = [1u8; 1];
        let b = [2u8; 1410];
        let c = [3u8; MAX_RECORD];
        let wire = encode_all(&[&a, &b, &c]);
        let mut dec = RecordDecoder::new();
        dec.push(&wire);
        assert_eq!(drain(&mut dec), vec![a.to_vec(), b.to_vec(), c.to_vec()]);
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn round_trip_byte_by_byte() {
        let msgs: Vec<Vec<u8>> = (1..40u8).map(|n| vec![n; usize::from(n) * 37]).collect();
        let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        let wire = encode_all(&refs);
        let mut dec = RecordDecoder::new();
        let mut got = Vec::new();
        for byte in &wire {
            dec.push(std::slice::from_ref(byte));
            got.extend(drain(&mut dec));
        }
        assert_eq!(got, msgs);
    }

    #[test]
    fn partial_record_waits_for_more() {
        let wire = encode_all(&[&[7u8; 100]]);
        let mut dec = RecordDecoder::new();
        dec.push(&wire[..1]);
        assert_eq!(dec.next_record(), Ok(None));
        dec.push(&wire[1..50]);
        assert_eq!(dec.next_record(), Ok(None));
        dec.push(&wire[50..]);
        assert_eq!(dec.next_record().unwrap().unwrap().len(), 100);
    }

    #[test]
    fn negative_encode_rejects_empty_and_oversized() {
        let mut out = BytesMut::new();
        assert!(!encode_record(&[], &mut out));
        assert!(!encode_record(&vec![0u8; MAX_RECORD + 1], &mut out));
        assert!(!encode_record(&vec![0u8; 70_000], &mut out));
        assert!(out.is_empty());
    }

    #[test]
    fn negative_zero_length_is_an_error_and_sticks() {
        let mut dec = RecordDecoder::new();
        dec.push(&[0, 0, 1, 2, 3]);
        assert_eq!(dec.next_record(), Err(RecordError::Empty));
        dec.push(&encode_all(&[&[1u8; 5]]));
        assert_eq!(dec.next_record(), Err(RecordError::Empty));
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn negative_oversized_length_is_an_error_before_the_body_arrives() {
        let mut dec = RecordDecoder::new();
        let len = u16::try_from(MAX_RECORD + 1).unwrap();
        dec.push(&len.to_be_bytes());
        assert_eq!(dec.next_record(), Err(RecordError::TooLong(MAX_RECORD + 1)));
        let mut dec = RecordDecoder::new();
        dec.push(&[0xff, 0xff]);
        assert_eq!(dec.next_record(), Err(RecordError::TooLong(0xffff)));
    }

    #[test]
    fn single_record_keeps_the_original_payload_after_the_header() {
        let first = Bytes::from(vec![9; MAX_RECORD]);
        let payload = first.as_ptr();
        let mut batch = BatchEncoder::default().encode(first, 0, || None);
        assert_eq!(batch.remaining(), RECORD_HEADER_LEN + MAX_RECORD);
        assert_eq!(batch.get_u16() as usize, MAX_RECORD);
        assert_eq!(batch.chunk().as_ptr(), payload);
    }

    #[test]
    fn queued_batches_reuse_released_space_but_leave_in_flight_data_alone() {
        let mut encoder = BatchEncoder::default();
        let mut send_pair = |byte| {
            let mut second = Some(Bytes::from_static(b"end"));
            encoder.encode(Bytes::from(vec![byte; MAX_RECORD]), 1, || second.take())
        };
        let in_flight = send_pair(1);
        let released = send_pair(2);
        let ptr = released.chunk().as_ptr();
        drop(released);
        let next = send_pair(3);
        assert_eq!(next.chunk().as_ptr(), ptr);
        assert_eq!(next.chunk(), encode_all(&[&[3; MAX_RECORD], b"end"]));
        assert_eq!(in_flight.chunk(), encode_all(&[&[1; MAX_RECORD], b"end"]));
    }

    fn check_mixed_batch_capacity(encoder: &mut BatchEncoder) {
        let mut next = (1..64).map(|i| Bytes::from(vec![i; 1410]));
        let mut batch = encoder.encode(Bytes::from_static(&[0; 96]), next.len(), || next.next());
        let capacity = batch.remaining() + encoder.buf.capacity();
        assert_eq!(batch.get_u16(), 96);
        assert_eq!(batch.copy_to_bytes(96), &[0; 96][..]);
        for i in 1..=11 {
            assert_eq!(batch.get_u16(), 1410);
            assert_eq!(batch.copy_to_bytes(1410), &[i; 1410][..]);
        }
        assert!(!batch.has_remaining());
        assert_eq!(next.len(), 52);
        drop(batch);
        assert!(capacity <= BATCH_LIMIT, "reserved {capacity} bytes");
        assert!(!encoder.buf.try_reclaim(BATCH_LIMIT + 1));
    }

    #[test]
    fn mixed_batch_stays_within_one_frame() {
        check_mixed_batch_capacity(&mut BatchEncoder::default());
    }

    #[test]
    fn mixed_batch_stays_bounded_after_a_previous_send() {
        let mut encoder = BatchEncoder::default();
        // The next hint fits in this tail, but the actual batch does not.
        let mut small = (0..8).map(|_| Bytes::from_static(&[2; 96]));
        drop(
            encoder.encode(Bytes::from_static(&[1; MAX_RECORD]), small.len(), || {
                small.next()
            }),
        );
        assert!((64 * (96 + RECORD_HEADER_LEN)..BATCH_LIMIT).contains(&encoder.buf.capacity()));
        check_mixed_batch_capacity(&mut encoder);
    }

    #[test]
    fn standalone_records_can_still_span_multiple_frames() {
        let mut out = BytesMut::with_capacity(BATCH_LIMIT);
        out.resize(BATCH_LIMIT, 0);
        assert!(encode_record(b"more", &mut out));
        assert_eq!(&out[BATCH_LIMIT..], b"\x00\x04more");
    }

    #[test]
    fn queued_batches_preserve_framing_despite_an_inexact_size_hint() {
        let mut encoder = BatchEncoder::default();
        for first in [Bytes::new(), Bytes::from(vec![1; MAX_RECORD + 1])] {
            assert!(!encoder.encode(first, 0, || None).has_remaining());
        }
        let mut queue: std::collections::VecDeque<_> = (0..=64)
            .map(|i| Bytes::from(vec![i; if i % 2 == 0 { MAX_RECORD } else { 1 }]))
            .collect();
        let mut reference = queue.clone();
        while let Some(first) = queue.pop_front() {
            let expected = encode_batch(&reference.pop_front().unwrap(), || reference.pop_front());
            let mut batch = encoder.encode(first, 1, || queue.pop_front());
            assert!(batch.remaining() <= BATCH_LIMIT);
            assert_eq!(batch.copy_to_bytes(batch.remaining()), expected);
            assert_eq!(queue.len(), reference.len());
        }
    }

    #[test]
    fn split_length_does_not_copy_the_complete_payload_into_scratch() {
        let wire = encode_all(&[&[5; MAX_RECORD]]);
        for split in 1..=RECORD_HEADER_LEN {
            let mut decoder = RecordDecoder::new();
            assert_eq!(decoder.drain_chunk(&wire[..split], |_| false), Ok(None));
            let mut received = false;
            let result = decoder.drain_chunk(&wire[split..], |record| {
                assert_eq!(record.as_ptr(), wire[RECORD_HEADER_LEN..].as_ptr());
                received = true;
                true
            });
            assert_eq!(result, Ok(None));
            assert!(received);
        }
    }

    #[test]
    fn split_payload_reuses_one_bounded_buffer_across_fragments() {
        let wire = encode_all(&[&[9; MAX_RECORD]]);
        let mut decoder = RecordDecoder::new();
        for _ in 0..2 {
            assert_eq!(decoder.drain_chunk(&wire[..3], |_| false), Ok(None));
            assert_eq!(decoder.buffered(), 3);
            assert!(decoder.buf.capacity() >= wire.len());
            let scratch = decoder.buf.as_ptr();
            let mut received = false;
            for fragment in wire[3..].chunks(7) {
                let result = decoder.drain_chunk(fragment, |record| {
                    assert_eq!(record, &wire[RECORD_HEADER_LEN..]);
                    received = true;
                    true
                });
                assert_eq!(result, Ok(None));
                assert_eq!(decoder.buf.as_ptr(), scratch);
            }
            assert!(received);
            assert_eq!(decoder.buffered(), 0);
        }
    }

    #[test]
    fn batch_packs_queued_messages_into_one_frame() {
        let mut queue: std::collections::VecDeque<Bytes> = (0..20)
            .map(|_| Bytes::from(vec![5u8; MAX_RECORD]))
            .collect();
        let first = vec![4u8; 1];
        let batch = encode_batch(&first, || queue.pop_front());
        assert!(batch.len() <= BATCH_LIMIT);
        // One small record plus as many full ones as still fit.
        let full = RECORD_HEADER_LEN + MAX_RECORD;
        let taken = (BATCH_LIMIT - (RECORD_HEADER_LEN + 1)) / full;
        assert_eq!(batch.len(), RECORD_HEADER_LEN + 1 + taken * full);
        assert_eq!(queue.len(), 20 - taken);

        let mut dec = RecordDecoder::new();
        dec.push(&batch);
        let got = drain(&mut dec);
        assert_eq!(got.len(), 1 + taken);
        assert_eq!(got[0], first);
        assert!(got[1..].iter().all(|r| r == &vec![5u8; MAX_RECORD]));
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn batch_of_small_messages_and_empty_queue() {
        let mut queue: std::collections::VecDeque<Bytes> =
            (1..=50u8).map(|n| Bytes::from(vec![n; 100])).collect();
        let batch = encode_batch(b"first", || queue.pop_front());
        assert!(queue.is_empty());
        let mut dec = RecordDecoder::new();
        dec.push(&batch);
        let got = drain(&mut dec);
        assert_eq!(got.len(), 51);
        assert_eq!(got[50], vec![50u8; 100]);

        let alone = encode_batch(b"x", || None);
        assert_eq!(&alone[..], &[0, 1, b'x']);
    }

    #[test]
    fn negative_batch_drops_messages_that_cannot_be_records() {
        let mut queue: std::collections::VecDeque<Bytes> = [
            Bytes::new(),
            Bytes::from(vec![1u8; MAX_RECORD + 1]),
            Bytes::from_static(b"ok"),
        ]
        .into_iter()
        .collect();
        let batch = encode_batch(&[], || queue.pop_front());
        assert_eq!(&batch[..], &[0, 2, b'o', b'k']);
        assert!(encode_batch(&[], || None).is_empty());
    }

    #[test]
    fn drain_chunk_borrows_whole_records_after_a_split_and_buffers_only_the_tail() {
        let full = [9; MAX_RECORD];
        let wire = encode_all(&[b"abc", &full, &full, b"tail"]);
        let mut dec = RecordDecoder::new();
        assert_eq!(dec.drain_chunk(&wire[..1], |_| false), Ok(None));
        let cut = wire.len() - 2;
        let mut at = 0;
        let result = dec.drain_chunk(&wire[1..cut], |record| {
            if at == 0 {
                assert_eq!(record, b"abc");
            } else {
                assert_eq!(record, &full);
                assert_eq!(record.as_ptr(), wire[at + RECORD_HEADER_LEN..].as_ptr());
            }
            at += RECORD_HEADER_LEN + record.len();
            true
        });
        assert_eq!(result, Ok(None));
        assert_eq!(dec.buffered(), cut - at);
        assert!(dec.buf.capacity() < MAX_RECORD);
        dec.push(&wire[cut..]);
        assert_eq!(drain(&mut dec), vec![b"tail".to_vec()]);
    }

    #[test]
    fn drain_chunk_stops_without_copying_or_parsing_the_rest() {
        let mut wire = encode_all(&[b"x"]);
        wire.resize(BATCH_LIMIT, 0);
        let mut dec = RecordDecoder::new();
        let rest = dec.drain_chunk(&wire, |_| false).unwrap().unwrap();
        assert_eq!(rest.as_ptr(), wire[3..].as_ptr());
        assert_eq!(rest.len(), wire.len() - 3);
        assert_eq!(dec.buf.capacity(), 0);

        // The public API allows mixing push and push_and_drain and keeps
        // the unconsumed part, including an invalid header after the stop.
        dec.push(&wire[..20]);
        assert_eq!(dec.push_and_drain(&wire[20..], |_| false), Ok(false));
        assert_eq!(dec.buffered(), wire.len() - 3);
        assert_eq!(dec.next_record(), Err(RecordError::Empty));
    }

    #[test]
    fn drain_matches_push_and_next_across_splits_and_stops() {
        let mut wire = encode_all(&[b"a", b"hello", b"world"]);
        for tail in [&[0, 0][..], &[0xff, 0xff], &[0, 6, 1], &[0], &[]] {
            wire.extend_from_slice(tail);
            for split in 0..=wire.len() {
                for stop_at in 0..=3 {
                    let mut decoder = RecordDecoder::new();
                    let mut reference = RecordDecoder::new();
                    let mut count = 0;
                    for chunk in [&wire[..split], &wire[split..], &[], &[0, 1, 42]] {
                        reference.push(chunk);
                        let mut stopped = false;
                        let result = decoder.push_and_drain(chunk, |record| {
                            assert!(!stopped);
                            assert_eq!(reference.next_record(), Ok(Some(record)));
                            count += 1;
                            stopped = count == stop_at;
                            !stopped
                        });
                        if stopped {
                            assert_eq!(result, Ok(false));
                        } else {
                            assert_eq!(result, reference.next_record().map(|next| next.is_none()));
                        }
                        assert_eq!(decoder.buffered(), reference.buffered());
                    }
                    assert_eq!(decoder.next_record(), reference.next_record());
                }
            }
            wire.truncate(wire.len() - tail.len());
        }
    }

    #[test]
    fn push_and_drain_delivers_until_told_to_stop() {
        let wire = encode_all(&[b"a", b"bb", b"ccc"]);
        let mut dec = RecordDecoder::new();
        let mut got = Vec::new();
        let all = dec.push_and_drain(&wire, |r| {
            got.push(r.to_vec());
            true
        });
        assert_eq!(all, Ok(true));
        assert_eq!(got, vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]);

        let mut dec = RecordDecoder::new();
        let mut count = 0;
        assert_eq!(
            dec.push_and_drain(&wire, |_| {
                count += 1;
                false
            }),
            Ok(false)
        );
        assert_eq!(count, 1);

        // Records before a bad one are delivered, then the error.
        let mut bad = encode_all(&[b"good"]);
        bad.extend_from_slice(&[0, 0, 1]);
        let mut dec = RecordDecoder::new();
        let mut got = Vec::new();
        let res = dec.push_and_drain(&bad, |r| {
            got.push(r.to_vec());
            true
        });
        assert_eq!(res, Err(RecordError::Empty));
        assert_eq!(got, vec![b"good".to_vec()]);
    }

    #[tokio::test]
    async fn channel_body_yields_chunks_then_ends() {
        use http_body_util::BodyExt as _;
        let (tx, rx) = mpsc::channel(4);
        let mut body = ChannelBody::new(rx);
        tx.send(Bytes::from_static(b"one")).await.unwrap();
        tx.send(Bytes::from_static(b"two")).await.unwrap();
        drop(tx);
        let mut got = Vec::new();
        while let Some(frame) = body.frame().await {
            got.push(frame.unwrap().into_data().unwrap());
        }
        assert_eq!(
            got,
            vec![Bytes::from_static(b"one"), Bytes::from_static(b"two")]
        );
    }

    #[test]
    fn negative_truncated_stream_yields_nothing() {
        let wire = encode_all(&[&[9u8; 300]]);
        let mut dec = RecordDecoder::new();
        dec.push(&wire[..wire.len() - 1]);
        assert_eq!(dec.next_record(), Ok(None));
        assert_eq!(dec.buffered(), wire.len() - 1);
    }
}
