//! Linux HTTP/2 server backpressure (SPEC §12.7). Sample only while the
//! connection driver is being polled. No idle timers or extra descriptors.
use std::future::Future;
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;
use std::sync::Weak;
use std::time::{Duration, Instant};

use super::SendQueue;

pub(super) async fn watch<T>(
    socket: RawFd,
    queue: Weak<SendQueue>,
    mut connection: impl Future<Output = T> + Unpin,
) -> T {
    let mut probe = Probe::default();
    let mut next = Instant::now();
    std::future::poll_fn(|cx| {
        let now = Instant::now();
        if now >= next {
            next = now + Duration::from_millis(4);
            if let Some(queue) = queue.upgrade() {
                probe.record(now, info(socket), &queue);
            }
        }
        std::pin::Pin::new(&mut connection).poll(cx)
    })
    .await
}

// Units match Linux TCP_INFO (microseconds and bytes).
const MIN_FLIGHT: u32 = 64 * 1024;
const MIN_DELAY_US: u32 = 10_000;
const MIN_INTERVAL_US: u32 = 14_000;
const MIN_COOLDOWN: Duration = Duration::from_millis(90);

#[derive(Default)]
struct Probe {
    minimum_us: u32,
    since: Option<Instant>,
    last: Option<Instant>,
    drops: u64,
    resume: Option<Instant>,
    armed: bool,
}

impl Probe {
    // Require both a busy TCP sender and excess RTT for a whole base RTT.
    // Loss already slows the inner flows, so leave a congested queue alone
    // for two measured round trips (at least 90 ms) after any drop.
    fn record(&mut self, now: Instant, sample: Option<(u32, u32)>, queue: &SendQueue) {
        let (rtt, flight) = sample.unwrap_or_default();
        let drops = queue.full.load(Ordering::Relaxed);
        if self.drops != drops || (self.armed && !queue.pressure.load(Ordering::Relaxed)) {
            self.drops = drops;
            self.resume = Some(now + MIN_COOLDOWN.max(Duration::from_micros(2 * u64::from(rtt))));
        }
        if rtt != 0 && (self.minimum_us == 0 || rtt < self.minimum_us) {
            self.minimum_us = rtt;
        }
        let gap = self
            .last
            .replace(now)
            .is_some_and(|last| now.duration_since(last) > MIN_COOLDOWN);
        if gap
            || self.resume.is_some_and(|deadline| now < deadline)
            || flight <= MIN_FLIGHT
            || rtt.saturating_sub(self.minimum_us) <= (self.minimum_us / 2).max(MIN_DELAY_US)
        {
            self.since = None;
            if self.armed {
                queue.pressure.store(false, Ordering::Relaxed);
                self.armed = false;
            }
            return;
        }
        let since = *self.since.get_or_insert(now);
        let interval = Duration::from_micros(u64::from(self.minimum_us.max(MIN_INTERVAL_US)));
        if !self.armed && now.duration_since(since) >= interval {
            self.armed = true;
            queue.pressure.store(true, Ordering::Relaxed);
        }
    }
}

fn info(socket: RawFd) -> Option<(u32, u32)> {
    let (info, _) = tcp_info(socket)?;
    Some((
        info.tcpi_rtt,
        info.tcpi_unacked.saturating_mul(info.tcpi_snd_mss),
    ))
}

pub(super) fn tcp_info(socket: RawFd) -> Option<(libc::tcp_info, usize)> {
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    // SAFETY: TCP_INFO writes at most len bytes to a correctly sized buffer.
    // All fields are integer types and a short kernel result leaves zeros.
    unsafe {
        if libc::getsockopt(
            socket,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        ) != 0
        {
            return None;
        }
        Some((info.assume_init(), len as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn queue() -> (Arc<SendQueue>, mpsc::Receiver<bytes::Bytes>) {
        let (tx, rx) = mpsc::channel(4);
        (SendQueue::new("127.0.0.1:443".parse().unwrap(), tx), rx)
    }

    #[test]
    fn pressure_needs_sustained_excess_delay_and_outstanding_data() {
        let (queue, _rx) = queue();
        let mut probe = Probe::default();
        let start = Instant::now();
        let mut sample = |ms, rtt, bytes| {
            probe.record(
                start + Duration::from_millis(ms),
                Some((rtt, bytes)),
                &queue,
            );
            queue.pressure.load(Ordering::Relaxed)
        };
        let busy = 128 * 1024;
        assert!(!sample(0, 22_000, busy));
        assert!(!sample(50, 33_000, busy)); // Exactly 50% above the minimum.
        assert!(!sample(100, 46_000, busy));
        assert!(!sample(121, 46_000, busy));
        assert!(!sample(125, 46_000, 4_000));
        assert!(!sample(155, 46_000, busy));
        assert!(sample(177, 46_000, busy));
        assert!(!sample(181, 23_000, busy));
        assert!(!sample(185, 46_000, busy));
        assert!(!sample(800, 46_000, busy)); // Idle time is not sustained load.
        assert!(!sample(804, 0, busy));
    }

    #[test]
    fn a_long_path_gets_two_measured_round_trips_to_recover() {
        let (queue, _rx) = queue();
        let mut probe = Probe::default();
        let start = Instant::now();
        let mut sample = |ms, rtt| {
            probe.record(
                start + Duration::from_millis(ms),
                Some((rtt, 100_000)),
                &queue,
            );
            queue.pressure.load(Ordering::Relaxed)
        };
        assert!(!sample(0, 72_000));
        assert!(!sample(50, 105_000));
        assert!(!sample(100, 120_000));
        assert!(!sample(171, 120_000));
        assert!(sample(172, 120_000));
        queue.record_drop(1, false);
        for ms in [180, 260, 340, 419, 420, 491] {
            assert!(!sample(ms, 120_000));
        }
        assert!(sample(492, 120_000));
    }

    #[test]
    fn a_drop_or_missing_sample_clears_pressure() {
        let (queue, _rx) = queue();
        let mut probe = Probe::default();
        let start = Instant::now();
        let mut sample = |ms, rtt: Option<u32>| {
            probe.record(
                start + Duration::from_millis(ms),
                rtt.map(|us| (us, 100_000)),
                &queue,
            );
            queue.pressure.load(Ordering::Relaxed)
        };
        assert!(!sample(0, Some(4_000)));
        assert!(!sample(4, Some(13_000)));
        assert!(!sample(18, Some(15_000)));
        assert!(sample(32, Some(15_000)));
        assert!(!sample(36, None));
        assert!(!sample(40, Some(15_000)));
        assert!(sample(54, Some(15_000)));
        queue.record_drop(1, false);
        assert!(!sample(58, Some(15_000)));
        assert!(!sample(80, Some(15_000)));
        assert!(!sample(147, Some(15_000)));
        assert!(!sample(148, Some(15_000)));
        assert!(sample(162, Some(15_000)));
        assert!(queue.pressure.swap(false, Ordering::Relaxed));
        assert!(!sample(166, Some(15_000)));
        assert!(!sample(186, Some(15_000)));
    }
}
