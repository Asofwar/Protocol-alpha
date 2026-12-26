//! Transports that carry opaque protocol messages (`SPEC.md` §12).
//!
//! The UDP transport lives in the data plane; this module holds the
//! HTTPS/WebSocket transport, which knows nothing about the protocol itself.

mod certificate;
#[cfg(target_os = "linux")]
mod counts;
#[cfg(target_os = "linux")]
mod delay;
pub mod https;
pub mod https_client;
pub mod records;
pub mod select;
mod slots;

#[cfg(target_os = "linux")]
pub use counts::HttpsCounters;
#[cfg(target_os = "linux")]
use counts::Stream;
#[cfg(not(target_os = "linux"))]
use tokio::net::TcpStream as Stream;

use crate::AtomicU64;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use alpha_core::endpoint::PeerId;
use bytes::Bytes;
use futures_util::{FutureExt, Sink, SinkExt as _};
use tokio::sync::mpsc::{self, error::TrySendError, Sender};
use tokio_tungstenite::tungstenite::Message;

const BURST_WAIT: Duration = Duration::from_millis(10);
const SHARED_WAIT: Duration = Duration::from_micros(100);

// SPEC §12.7: TUN readers must not hold permits while waiting for a burst.
// A pending reserve_many would take partial capacity away from control messages.
#[derive(Default)]
struct QueueSpace {
    armed: AtomicBool,
    lock: Mutex<()>,
    changed: Condvar,
}

impl QueueSpace {
    fn wait_while(&self, budget: Duration, mut blocked: impl FnMut() -> bool) {
        let until = Instant::now() + budget;
        let guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let remaining = until.saturating_duration_since(Instant::now());
        let _wait = self.changed.wait_timeout_while(guard, remaining, |_| {
            // Pair with notify before checking the channel to catch a racing drain.
            self.armed.swap(true, Ordering::AcqRel);
            blocked()
        });
    }

    fn notify(&self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            // A reader may still be between its capacity check and parking.
            drop(self.lock.lock());
            self.changed.notify_all();
        }
    }
}

// Keep only the notification alive so replacing a sender still closes its queue.
struct QueueReceiver {
    messages: mpsc::Receiver<Bytes>,
    space: Arc<QueueSpace>,
}

impl QueueReceiver {
    async fn recv(&mut self) -> Option<Bytes> {
        let message = self.messages.recv().await?;
        self.space.notify();
        Some(message)
    }

    // WebSocket keeps one binary message per protocol message (SPEC §12.4.1).
    async fn send_websocket<S: Sink<Message> + Unpin>(
        &mut self,
        ws: &mut S,
        first: Bytes,
    ) -> Result<(), S::Error> {
        // Bound each turn so reads, shutdown and timers get another poll.
        // Never wait for another packet or remove a whole burst before I/O.
        const MAX_MESSAGES: usize = 8;
        let extra = self.messages.len().min(MAX_MESSAGES - 1);
        ws.feed(Message::Binary(first)).await?;
        for _ in 0..extra {
            let Some(Some(next)) = self.recv().now_or_never() else {
                break;
            };
            ws.feed(Message::Binary(next)).await?;
        }
        ws.flush().await
    }

    // HTTP/2 drains several messages per frame. Wake the TUN readers once.
    async fn recv_batch(
        &mut self,
        encoder: &mut records::BatchEncoder,
    ) -> Option<records::BodyChunk> {
        let first = self.messages.recv().await?;
        let batch = encoder.encode(first, self.messages.len(), || self.messages.try_recv().ok());
        self.space.notify();
        Some(batch)
    }
}

impl Drop for QueueReceiver {
    fn drop(&mut self) {
        self.messages.close();
        self.space.notify();
    }
}

// One channel per listener or client manager, across connections (SPEC §12.4).
// Keep the two framings separate even when they share that channel.
struct InboundQueue {
    tx: std::sync::mpsc::SyncSender<(SocketAddr, Vec<u8>)>,
    role: &'static str,
    h2: InboundDrops,
    websocket: InboundDrops,
}

#[derive(Default)]
struct InboundDrops {
    full: AtomicU64,
    closed: AtomicU64,
}

impl InboundQueue {
    fn new(role: &'static str, tx: std::sync::mpsc::SyncSender<(SocketAddr, Vec<u8>)>) -> Self {
        Self {
            tx,
            role,
            h2: InboundDrops::default(),
            websocket: InboundDrops::default(),
        }
    }

    fn push_h2(&self, remote: SocketAddr, record: &[u8]) -> bool {
        self.deliver(remote, record, "h2", &self.h2)
    }

    fn push_websocket(&self, remote: SocketAddr, message: &[u8]) -> bool {
        self.deliver(remote, message, "websocket", &self.websocket)
    }

    // False stops the stream. A full channel drops just this message.
    fn deliver(
        &self,
        remote: SocketAddr,
        bytes: &[u8],
        framing: &'static str,
        drops: &InboundDrops,
    ) -> bool {
        use std::sync::mpsc::TrySendError::{Disconnected, Full};

        let (counter, reason, keep_reading) = match self.tx.try_send((remote, bytes.to_vec())) {
            Ok(()) => return true,
            Err(Full(_)) => (&drops.full, "full", true),
            Err(Disconnected(_)) => (&drops.closed, "closed", false),
        };
        let total = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if total.is_power_of_two() {
            tracing::debug!(role = %self.role, %framing, reason, total, "HTTPS inbound drops");
        }
        keep_reading
    }
}

/// A connection owns its queue and counters. A late send to an old queue
/// cannot affect stats for its replacement (SPEC §12.7).
struct SendQueue {
    tx: Sender<Bytes>,
    space: Arc<QueueSpace>,
    remote: SocketAddr,
    full: AtomicU64,
    closed: AtomicU64,
    // Subset of full. The delay monitor and process counter need both causes.
    #[cfg(target_os = "linux")]
    early: AtomicU64,
    #[cfg(target_os = "linux")]
    // One early drop for a full data burst. Only the HTTP/2 server sets it.
    pressure: AtomicBool,
}

impl SendQueue {
    fn channel(remote: SocketAddr, capacity: usize) -> (Arc<Self>, QueueReceiver) {
        let (tx, messages) = mpsc::channel(capacity);
        let queue = Self::new(remote, tx);
        let space = Arc::clone(&queue.space);
        (queue, QueueReceiver { messages, space })
    }

    fn new(remote: SocketAddr, tx: Sender<Bytes>) -> Arc<Self> {
        Arc::new(Self {
            tx,
            space: Arc::default(),
            remote,
            full: AtomicU64::new(0),
            closed: AtomicU64::new(0),
            #[cfg(target_os = "linux")]
            early: AtomicU64::new(0),
            #[cfg(target_os = "linux")]
            pressure: AtomicBool::new(false),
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
        let (packets, early) = {
            let signal = count > 2
                && writer.wait == BURST_WAIT
                && self.pressure.load(Ordering::Relaxed)
                && self.tx.capacity() < count
                && self.pressure.swap(false, Ordering::Relaxed);
            (packets.take(count - usize::from(signal)), signal)
        };
        let sent = writer.send(self, packets);
        if sent < count {
            let closed = self.tx.is_closed();
            #[cfg(target_os = "linux")]
            if early && !closed {
                self.early.fetch_add(1, Ordering::Relaxed);
            }
            self.record_drop(count - sent, closed);
        }
        sent
    }

    fn record_drop(&self, count: usize, closed: bool) {
        let (counter, reason) = if closed {
            (&self.closed, "closed")
        } else {
            #[cfg(target_os = "linux")]
            counts::overflow(count);
            (&self.full, "full")
        };
        let previous = counter.fetch_add(count as u64, Ordering::Relaxed);
        let total = previous.saturating_add(count as u64);
        // Log the first drop and changes of order of magnitude, never payloads.
        if previous.leading_zeros() != total.leading_zeros() {
            #[cfg(target_os = "linux")]
            if !closed {
                // Concurrent writers can advance the subset before this total.
                let early = self.early.load(Ordering::Relaxed).min(total);
                tracing::debug!(remote = %self.remote, reason, total, early,
                    capacity = total - early, "HTTPS outbound drops");
                return;
            }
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
            SHARED_WAIT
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
        queue: &SendQueue,
        packets: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> usize {
        queue_burst(&queue.tx, packets, |count| {
            let budget = std::mem::take(&mut self.wait);
            let blocked = || queue.tx.capacity() < count && !queue.tx.is_closed();
            if budget == SHARED_WAIT {
                // Exactly one short pause across all destinations (SPEC §12.7).
                if blocked() {
                    std::thread::sleep(budget);
                }
            } else if !budget.is_zero() {
                queue.space.wait_while(budget, blocked);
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
    use bytes::{Buf as _, Bytes};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::sync::mpsc;

    #[derive(Default)]
    struct WsSink {
        sent: Vec<Message>,
        flushed: Vec<usize>,
        reject_at: Option<usize>,
        fail_flush: bool,
    }

    impl Sink<Message> for WsSink {
        type Error = &'static str;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            if self.reject_at == Some(self.sent.len()) {
                return Err("send");
            }
            self.sent.push(item);
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            let count = self.sent.len();
            self.flushed.push(count);
            Poll::Ready(if self.fail_flush {
                Err("flush")
            } else {
                Ok(())
            })
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    #[test]
    fn websocket_flushes_a_bounded_burst_and_the_single_tail_immediately() {
        let (queue, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 9);
        let mut sink = WsSink::default();
        let mut expected = Vec::new();
        for n in 0..9 {
            assert!(queue.send(&[n]));
            expected.push(Message::Binary(Bytes::from(vec![n])));
        }
        while !rx.messages.is_empty() {
            let first = rx.recv().now_or_never().flatten().unwrap();
            assert_eq!(
                rx.send_websocket(&mut sink, first).now_or_never(),
                Some(Ok(()))
            );
        }
        assert_eq!(sink.sent, expected);
        assert_eq!(sink.flushed, [8, 9]);
    }

    #[test]
    fn websocket_stops_on_send_error_and_reports_flush_error() {
        let (queue, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 2);
        assert!(queue.send(b"second"));
        assert!(queue.send(b"third"));
        let mut sink = WsSink {
            reject_at: Some(1),
            ..WsSink::default()
        };
        let first = Bytes::from_static(b"first");
        assert_eq!(
            rx.send_websocket(&mut sink, first).now_or_never(),
            Some(Err("send"))
        );
        assert!(sink.flushed.is_empty());
        let tail = rx.recv().now_or_never().flatten().unwrap();
        assert_eq!(tail, &b"third"[..]);
        let mut sink = WsSink {
            fail_flush: true,
            ..WsSink::default()
        };
        assert_eq!(
            rx.send_websocket(&mut sink, tail).now_or_never(),
            Some(Err("flush"))
        );
    }

    #[test]
    fn space_and_close_wake_waiters_without_reserving_control_slots() {
        enum Drain {
            WebSocket,
            H2,
            Close,
        }
        for action in [Drain::WebSocket, Drain::H2, Drain::Close] {
            let (queue, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 2);
            assert!(queue.send(b"old"));
            let (armed, waiting) = std::sync::mpsc::channel();
            let (done, finished) = std::sync::mpsc::channel();
            let timeout = Duration::from_secs(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    queue.space.wait_while(timeout * 3, || {
                        let blocked = !queue.tx.is_closed() && queue.tx.capacity() < 2;
                        armed.send(()).unwrap();
                        blocked
                    });
                    done.send(queue.tx.is_closed()).unwrap();
                });
                waiting.recv_timeout(timeout).unwrap();
                assert!(queue.send(b"control"));
                match action {
                    Drain::WebSocket => {
                        assert_eq!(rx.recv().now_or_never().flatten().unwrap(), &b"old"[..]);
                        assert_eq!(rx.recv().now_or_never().flatten().unwrap(), &b"control"[..]);
                    }
                    Drain::H2 => {
                        let mut encoder = records::BatchEncoder::default();
                        let mut batch = rx
                            .recv_batch(&mut encoder)
                            .now_or_never()
                            .flatten()
                            .unwrap();
                        assert_eq!(
                            batch.copy_to_bytes(batch.remaining()),
                            &b"\x00\x03old\x00\x07control"[..]
                        );
                    }
                    Drain::Close => drop(rx),
                }
                assert_eq!(
                    finished.recv_timeout(timeout).unwrap(),
                    matches!(action, Drain::Close)
                );
            });
        }
    }

    #[test]
    fn h2_batch_distinguishes_a_dropped_packet_from_a_closed_queue() {
        let (queue, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 1);
        let mut encoder = records::BatchEncoder::default();
        assert!(rx.recv_batch(&mut encoder).now_or_never().is_none());
        let mut receive = || rx.recv_batch(&mut encoder).now_or_never().unwrap();
        assert!(queue.send(&[]));
        assert!(!receive().unwrap().has_remaining());
        let message = [7; records::MAX_RECORD];
        assert!(queue.send(&message));
        let mut valid = receive().unwrap();
        assert_eq!(usize::from(valid.get_u16()), message.len());
        assert_eq!(valid.chunk(), message);
        drop(queue);
        assert!(receive().is_none());
    }

    #[test]
    fn many_saturated_peers_share_one_read_budget() {
        let mut writer = TunWriter::default();
        let routed: Vec<_> = (0..64).map(|i| (PeerId(i), i)).collect();
        writer.begin_read(Duration::ZERO, &routed);
        assert_eq!(writer.wait, SHARED_WAIT);
        for _ in routed {
            let (queue, _rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 1);
            assert!(queue.send(b"old"));
            assert_eq!(
                queue.send_batch(&mut writer, [b"x".as_slice()].into_iter()),
                0
            );
            assert!(writer.wait.is_zero());
            assert_eq!(queue.full.load(Ordering::Relaxed), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_log_splits_pressure_and_capacity_without_changing_totals() {
        let log = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(Mutex::new(Vec::<u8>::new()))
                .finish(),
        );
        let _guard = tracing::dispatcher::set_default(&log);
        // Other transport tests may already have cached this callsite as disabled.
        let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::callsite::rebuild_interest_cache();

        let (q, rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 2);
        assert!(q.send(b"old"));
        q.pressure.store(true, Ordering::Relaxed);
        let burst = [b"payload".as_slice(); 4];
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), burst.into_iter()),
            1
        );
        // One early drop and two without space, then 61 ordinary overflows.
        for _ in 0..61 {
            assert!(!q.send(b"control"));
        }
        drop(rx);
        q.pressure.store(true, Ordering::Relaxed);
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), burst.into_iter()),
            0
        );
        assert_eq!(q.full.load(Ordering::Relaxed), 64);
        assert_eq!(q.closed.load(Ordering::Relaxed), 4);
        assert_eq!(q.early.load(Ordering::Relaxed), 1);

        let bytes = log
            .downcast_ref::<Mutex<Vec<u8>>>()
            .unwrap()
            .lock()
            .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let drops: Vec<_> = text
            .lines()
            .filter(|s| s.contains("HTTPS outbound drops"))
            .collect();
        assert_eq!(drops.len(), 7, "{text}");
        assert!(
            drops[0].contains("reason=\"full\" total=3 early=1 capacity=2"),
            "{text}"
        );
        assert!(
            drops[5].contains("reason=\"full\" total=64 early=1 capacity=63"),
            "{text}"
        );
        assert!(drops[6].contains("reason=\"closed\" total=4"), "{text}");
        assert!(!text.contains("payload"));
    }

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
        assert_eq!(q.early.load(Ordering::Relaxed), 1);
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
            wait: SHARED_WAIT,
            ..TunWriter::default()
        };
        assert_eq!(q.send_batch(&mut shared, burst.into_iter()), 1);
        assert!(q.pressure.load(Ordering::Relaxed));
        assert_eq!(
            q.send_batch(&mut TunWriter::dedicated(), [b"x".as_slice()].into_iter()),
            0
        );
        assert!(q.pressure.load(Ordering::Relaxed));
        assert_eq!(q.early.load(Ordering::Relaxed), 0);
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
        assert_eq!(writer.wait, SHARED_WAIT);
        writer.begin_read(at(12), &[b, a]);
        let (tx, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 1);
        let msg = [b"data".as_slice()];
        assert_eq!(writer.send(&tx, msg.into_iter()), 1);
        assert_eq!(writer.wait, SHARED_WAIT);
        assert_eq!(writer.send(&tx, msg.into_iter()), 0);
        assert!(writer.wait.is_zero());
        rx.messages.try_recv().unwrap();
        assert_eq!(writer.send(&tx, msg.into_iter()), 1);
        writer.begin_read(at(19), &[b]);
        assert_eq!(writer.wait, SHARED_WAIT);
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
        let (tx, mut rx) = SendQueue::channel("127.0.0.1:443".parse().unwrap(), 2);
        assert!(tx.send(b"old"));
        assert_eq!(
            TunWriter::dedicated().send(&tx, [b"a".as_slice(), b"b"].into_iter()),
            1
        );
        assert_eq!(rx.messages.try_recv().unwrap(), &b"old"[..]);
        assert_eq!(rx.messages.try_recv().unwrap(), &b"a"[..]);
        drop(rx);
        assert_eq!(
            TunWriter::dedicated().send(&tx, [b"gone".as_slice()].into_iter()),
            0
        );
    }
}
