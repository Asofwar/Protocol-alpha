//! Transports that carry opaque protocol messages (`SPEC.md` §12).
//!
//! The UDP transport lives in the data plane; this module holds the
//! HTTPS/WebSocket transport, which knows nothing about the protocol itself.

mod certificate;
#[cfg(target_os = "linux")]
mod delay;
pub mod https;
pub mod https_client;
pub mod records;
pub mod select;
mod slots;

use crate::AtomicU64;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alpha_core::endpoint::PeerId;
use bytes::Bytes;
use tokio::sync::mpsc::{error::TrySendError, Sender};

const BURST_WAIT: Duration = Duration::from_millis(10);
const QUEUE_POLL: Duration = Duration::from_micros(100);

/// A connection owns its queue and counters. A late send to an old queue
/// cannot affect stats for its replacement (SPEC §12.7).
struct SendQueue {
    tx: Sender<Bytes>,
    remote: SocketAddr,
    full: AtomicU64,
    closed: AtomicU64,
    #[cfg(target_os = "linux")]
    // One early drop for a full data burst. Only the HTTP/2 server sets it.
    pressure: std::sync::atomic::AtomicBool,
}

impl SendQueue {
    fn new(remote: SocketAddr, tx: Sender<Bytes>) -> Arc<Self> {
        Arc::new(Self {
            tx,
            remote,
            full: AtomicU64::new(0),
            closed: AtomicU64::new(0),
            #[cfg(target_os = "linux")]
            pressure: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn send(&self, packet: &[u8]) -> bool {
        match self.tx.try_reserve() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(packet));
                true
            }
            Err(err) => {
                self.record_drop(1, matches!(err, TrySendError::Closed(_)));
                false
            }
        }
    }

    fn send_batch<'a>(
        &self,
        writer: &mut TunWriter,
        packets: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> usize {
        let count = packets.len();
        // Give a sustained overload one early signal only when this
        // connection already lacks room for the whole data burst.
        #[cfg(target_os = "linux")]
        let packets = {
            let signal = count > 2
                && writer.wait == BURST_WAIT
                && self.pressure.load(Ordering::Relaxed)
                && self.tx.capacity() < count
                && self.pressure.swap(false, Ordering::Relaxed);
            packets.take(count - usize::from(signal))
        };
        let sent = writer.send(&self.tx, packets);
        if sent < count {
            self.record_drop(count - sent, self.tx.is_closed());
        }
        sent
    }

    fn record_drop(&self, count: usize, closed: bool) {
        let (counter, reason) = if closed {
            (&self.closed, "closed")
        } else {
            (&self.full, "full")
        };
        let previous = counter.fetch_add(count as u64, Ordering::Relaxed);
        let total = previous.saturating_add(count as u64);
        // Log the first drop and changes of order of magnitude, never payloads.
        if previous.leading_zeros() != total.leading_zeros() {
            tracing::debug!(remote = %self.remote, reason, total, "HTTPS outbound drops");
        }
    }
}

/// Backpressure for one TUN reader (SPEC §12.7). Even a single-destination
/// batch can share the reader with other peers in adjacent reads.
#[derive(Default)]
pub struct TunWriter {
    last: Option<(PeerId, Duration)>,
    shared_until: Duration,
    wait: Duration,
}

impl TunWriter {
    /// Include all destinations, even UDP. One budget covers all runs in
    /// this read so a series of full queues cannot multiply the delay.
    pub fn begin_read(&mut self, now: Duration, routed: &[(PeerId, usize)]) {
        let Some(&(first, _)) = routed.first() else {
            return;
        };
        let switched = self
            .last
            .is_some_and(|(peer, at)| peer != first && now.saturating_sub(at) < BURST_WAIT);
        if switched || routed.iter().any(|&(peer, _)| peer != first) {
            self.shared_until = now.saturating_add(BURST_WAIT);
        }
        self.last = Some((first, now));
        self.wait = if now < self.shared_until {
            QUEUE_POLL
        } else {
            BURST_WAIT
        };
    }

    fn dedicated() -> Self {
        Self {
            wait: BURST_WAIT,
            ..Self::default()
        }
    }

    fn send<'a>(
        &mut self,
        tx: &Sender<Bytes>,
        packets: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> usize {
        queue_burst(tx, packets, |count| {
            // No permits, endpoint locks or connection locks held here.
            let until = Instant::now() + std::mem::take(&mut self.wait);
            while tx.capacity() < count && !tx.is_closed() && Instant::now() < until {
                std::thread::sleep(QUEUE_POLL);
            }
        })
    }
}

fn queue_burst<'a>(
    tx: &Sender<Bytes>,
    packets: impl ExactSizeIterator<Item = &'a [u8]>,
    wait_for_space: impl FnOnce(usize),
) -> usize {
    let count = packets.len().min(tx.max_capacity());
    let permits = match tx.try_reserve_many(count) {
        Ok(permits) => permits,
        Err(TrySendError::Closed(())) => return 0,
        Err(TrySendError::Full(())) => {
            wait_for_space(count);
            let Ok(permits) = tx.try_reserve_many(count.min(tx.capacity())) else {
                return 0;
            };
            permits
        }
    };
    let sent = permits.len();
    for (permit, packet) in permits.zip(packets) {
        permit.send(Bytes::copy_from_slice(packet));
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tokio::sync::mpsc;

    #[cfg(target_os = "linux")]
    #[test]
    fn pressure_only_shortens_a_burst_that_already_lacks_space() {
        let (tx, mut rx) = mpsc::channel(4);
        let q = SendQueue::new("127.0.0.1:443".parse().unwrap(), tx);
        let burst = [b"a".as_slice(), b"b", b"c"];
        q.pressure.store(true, Ordering::Relaxed);
        assert!(q.send(b"control"));
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), burst.into_iter()),
            3
        );
        assert!(q.pressure.load(Ordering::Relaxed));
        assert_eq!(rx.try_recv().unwrap(), &b"control"[..]);
        assert_eq!(rx.try_recv().unwrap(), &b"a"[..]);
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), burst.into_iter()),
            2
        );
        assert!(!q.pressure.load(Ordering::Relaxed));
        assert_eq!(q.full.load(Ordering::Relaxed), 1);
        for msg in [b"b", b"c", b"a", b"b"] {
            assert_eq!(rx.try_recv().unwrap(), &msg[..]);
        }
        assert!(rx.try_recv().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_reads_and_short_bursts_do_not_consume_pressure() {
        let (tx, _rx) = mpsc::channel(1);
        let q = SendQueue::new("127.0.0.1:443".parse().unwrap(), tx);
        q.pressure.store(true, Ordering::Relaxed);
        let burst = [b"a".as_slice(), b"b", b"c"];
        let mut shared = TunWriter {
            wait: QUEUE_POLL,
            ..TunWriter::default()
        };
        assert_eq!(q.send_batch(&mut shared, burst.into_iter()), 1);
        assert!(q.pressure.load(Ordering::Relaxed));
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), [b"x".as_slice()].into_iter()),
            0
        );
        assert!(q.pressure.load(Ordering::Relaxed));
    }

    #[test]
    fn drops_are_separate_for_each_queue_and_reason() {
        let remote = "127.0.0.1:443".parse().unwrap();
        let (tx, rx) = mpsc::channel(1);
        let old = SendQueue::new(remote, tx);
        assert!(old.send(b"first"));
        let mut writer = TunWriter::default();
        let batch = [b"two".as_slice(), b"three".as_slice()];
        assert_eq!(old.send_batch(&mut writer, batch.into_iter()), 0);
        drop(rx);
        assert!(!old.send(b"gone"));
        let (tx, _rx) = mpsc::channel(1);
        let new = SendQueue::new(remote, tx);
        assert!(new.send(b"first"));
        assert!(!new.send(b"second"));
        assert_eq!(old.full.load(Ordering::Relaxed), 2);
        assert_eq!(old.closed.load(Ordering::Relaxed), 1);
        assert_eq!(new.full.load(Ordering::Relaxed), 1);
        assert_eq!(new.closed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn shared_reader_has_one_short_pause_for_the_whole_read() {
        let mut writer = TunWriter::default();
        let a = (PeerId(0), 0);
        let b = (PeerId(1), 1);
        let at = Duration::from_millis;
        writer.begin_read(at(1), &[b, b]);
        assert_eq!(writer.wait, BURST_WAIT);
        writer.begin_read(at(2), &[a]);
        assert_eq!(writer.wait, QUEUE_POLL);
        writer.begin_read(at(12), &[b, a]);
        let (tx, mut rx) = mpsc::channel(1);
        let msg = [b"data".as_slice()];
        assert_eq!(writer.send(&tx, msg.into_iter()), 1);
        assert_eq!(writer.wait, QUEUE_POLL);
        assert_eq!(writer.send(&tx, msg.into_iter()), 0);
        assert!(writer.wait.is_zero());
        rx.try_recv().unwrap();
        assert_eq!(writer.send(&tx, msg.into_iter()), 1);
        writer.begin_read(at(19), &[b]);
        assert_eq!(writer.wait, QUEUE_POLL);
        writer.begin_read(at(23), &[b]);
        assert_eq!(writer.wait, BURST_WAIT);
        writer.begin_read(at(50), &[a]);
        assert_eq!(writer.wait, BURST_WAIT);
    }

    #[test]
    fn tun_burst_waits_for_the_consumer_and_keeps_order() {
        let (tx, mut rx) = mpsc::channel(2);
        tx.try_send(Bytes::from_static(b"old")).unwrap();
        let packets = [b"a".as_slice(), b"b"];
        let sent = queue_burst(&tx, packets.into_iter(), |count| {
            assert_eq!(count, 2);
            assert_eq!(tx.capacity(), 1);
            assert_eq!(rx.try_recv().unwrap(), &b"old"[..]);
        });
        assert_eq!(sent, 2);
        assert_eq!(rx.try_recv().unwrap(), &b"a"[..]);
        assert_eq!(rx.try_recv().unwrap(), &b"b"[..]);
    }

    #[test]
    fn queue_does_not_wait_when_a_burst_fits_or_the_peer_disconnected() {
        let (tx, rx) = mpsc::channel(2);
        let packets = [b"a".as_slice(), b"b", b"overflow"];
        let send = || queue_burst(&tx, packets.into_iter(), |_| panic!("unexpected wait"));
        assert_eq!(send(), 2);
        assert_eq!(tx.capacity(), 0);
        drop(rx);
        assert_eq!(send(), 0);
    }

    #[test]
    fn stalled_tunnel_keeps_only_the_prefix_that_fits() {
        let (tx, mut rx) = mpsc::channel(2);
        tx.try_send(Bytes::from_static(b"old")).unwrap();
        assert_eq!(
            TunWriter::dedicated().send(&tx, [b"a".as_slice(), b"b"].into_iter()),
            1
        );
        assert_eq!(rx.try_recv().unwrap(), &b"old"[..]);
        assert_eq!(rx.try_recv().unwrap(), &b"a"[..]);
        drop(rx);
        assert_eq!(
            TunWriter::dedicated().send(&tx, [b"gone".as_slice()].into_iter()),
            0
        );
    }
}
