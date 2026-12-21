//! Transports that carry opaque protocol messages (`SPEC.md` §12).
//!
//! The UDP transport lives in the data plane; this module holds the
//! HTTPS/WebSocket transport, which knows nothing about the protocol itself.

pub mod https;
pub mod https_client;
pub mod records;
pub mod select;

use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc::{error::TrySendError, Sender};

/// Only the dedicated TUN reader may wait. Control messages and shared
/// readers keep using the nonblocking single-message path (SPEC §12.7).
fn send_tun_batch<'a>(
    tx: &Sender<Bytes>,
    packets: impl ExactSizeIterator<Item = &'a [u8]>,
) -> usize {
    queue_burst(tx, packets, |count| {
        // One deadline for the whole burst. No permits or locks are held
        // here, so control messages can still use any free slots.
        let until = Instant::now() + Duration::from_millis(10);
        while tx.capacity() < count && !tx.is_closed() && Instant::now() < until {
            std::thread::sleep(Duration::from_micros(100));
        }
    })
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
        assert_eq!(send_tun_batch(&tx, [b"a".as_slice(), b"b"].into_iter()), 1);
        assert_eq!(rx.try_recv().unwrap(), &b"old"[..]);
        assert_eq!(rx.try_recv().unwrap(), &b"a"[..]);
        drop(rx);
        assert_eq!(send_tun_batch(&tx, [b"gone".as_slice()].into_iter()), 0);
    }
}
