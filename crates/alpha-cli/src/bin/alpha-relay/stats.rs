//! Optional, process-local counters. Each direction has exactly one writer.

use std::io::{self, Write};
use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use alpha_cli::client::udp_batch;
use alpha_cli::transport::HttpsCounters;
#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
use serde_json::{json, Value};
use socket2::SockRef;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;

#[derive(Default)]
pub(super) struct Stats {
    udp_reads: AtomicU64,
    gro_reads: AtomicU64,
    https_queued: AtomicU64,
    https_rejected: AtomicU64,
    udp_filtered: AtomicU64,
    udp_read_invalid: AtomicU64,
    udp_read_transient: AtomicU64,
    down: Download,
    buffers: OnceLock<(Option<usize>, Option<usize>)>,
    transport: Option<&'static HttpsCounters>,
}

// The UDP writer must not share a cache line with the reader's counters.
#[repr(align(64))]
#[derive(Default)]
struct Download {
    filtered: AtomicU64,
    sent: AtomicU64,
    transient: AtomicU64,
    fatal: AtomicU64,
}

impl Stats {
    pub(super) fn start(secs: u64) -> io::Result<Arc<Self>> {
        let mut stderr = std::fs::File::from(io::stderr().as_fd().try_clone_to_owned()?);
        let stats = Arc::new(Self {
            // Only the opt-in path runs here, before the first TCP connection.
            transport: Some(HttpsCounters::enable()),
            ..Self::default()
        });
        let weak = Arc::downgrade(&stats);
        let start = Instant::now();
        // A full stderr pipe must never stall TLS, UDP, or runtime shutdown.
        thread::Builder::new()
            .name("relay-stats".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_secs(secs));
                let Some(stats) = weak.upgrade() else { break };
                if stats.buffers.get().is_none() {
                    continue;
                }
                let ms = start.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
                let line = format!("{}\n", stats.snapshot(ms));
                if stderr.write_all(line.as_bytes()).is_err() {
                    break;
                }
            })?;
        Ok(stats)
    }

    pub(super) fn capture_buffers(&self, udp: &UdpSocket) {
        self.buffers.get_or_init(|| {
            let socket = SockRef::from(udp);
            (
                socket.recv_buffer_size().ok(),
                socket.send_buffer_size().ok(),
            )
        });
    }

    pub(super) fn snapshot(&self, elapsed_ms: u64) -> Value {
        let (rcvbuf, sndbuf) = self.buffers.get().copied().unwrap_or_default();
        let queued = self.https_queued.load(Relaxed);
        let rejected = self.https_rejected.load(Relaxed);
        let filtered = self.udp_filtered.load(Relaxed);
        let transient = self.down.transient.load(Relaxed);
        // The process counters and individual relay counters are sampled independently.
        let (full, retransmits) = self.transport.map_or((None, None), |counters| {
            let (full, retransmits) = counters.snapshot();
            (Some(full), retransmits)
        });
        json!({
            "event": "alpha_relay_stats",
            "elapsed_ms": elapsed_ms,
            "udp_rcvbuf_bytes": rcvbuf,
            "udp_sndbuf_bytes": sndbuf,
            "udp_reads": self.udp_reads.load(Relaxed),
            "udp_datagrams": queued.saturating_add(rejected).saturating_add(filtered),
            "gro_reads": self.gro_reads.load(Relaxed),
            "https_queued": queued,
            "https_rejected": rejected,
            "https_queue_full": full,
            "outer_tcp_retransmits": retransmits,
            "udp_filtered": filtered,
            "udp_read_invalid": self.udp_read_invalid.load(Relaxed),
            "udp_read_transient": self.udp_read_transient.load(Relaxed),
            "https_filtered": self.down.filtered.load(Relaxed),
            "udp_sent": self.down.sent.load(Relaxed),
            "udp_send_failed": transient.saturating_add(self.down.fatal.load(Relaxed)),
            "udp_send_transient": transient,
        })
    }

    pub(super) fn read(&self, len: usize, segment: Option<usize>, peer: bool) {
        add(&self.udp_reads, 1);
        if segment.is_some_and(|n| n > 0 && n < len) {
            add(&self.gro_reads, 1);
        }
        // No range is emitted for an empty UDP datagram. A foreign read
        // bypasses the entire split loop, including a possible short tail.
        if !peer || len == 0 {
            let count = udp_batch::segments(len, segment).count().max(1);
            add(&self.udp_filtered, count as u64);
        }
    }

    pub(super) fn enqueued(&self, accepted: Option<bool>) {
        let counter = match accepted {
            Some(true) => &self.https_queued,
            Some(false) => &self.https_rejected,
            None => &self.udp_filtered,
        };
        add(counter, 1);
    }

    pub(super) fn read_error(&self, error: &io::Error) {
        if error.kind() == io::ErrorKind::InvalidData {
            add(&self.udp_read_invalid, 1);
        } else {
            add(&self.udp_read_transient, 1);
        }
    }

    pub(super) fn download(&self, result: Option<&io::Result<usize>>) {
        let counter = match result {
            None => &self.down.filtered,
            Some(Ok(_)) => &self.down.sent,
            Some(Err(e)) if super::relay::transient(e) => &self.down.transient,
            Some(Err(_)) => &self.down.fatal,
        };
        add(counter, 1);
    }
}

// Only the reporter reads concurrently. No atomic read-modify-write needed.
fn add(counter: &AtomicU64, n: u64) {
    counter.store(counter.load(Relaxed).saturating_add(n), Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_empty_foreign_and_short_tail_datagrams() {
        let stats = Stats::default();
        stats.read(0, None, true);
        stats.read(61, Some(30), false);
        stats.read(61, Some(30), true);
        stats.enqueued(Some(true));
        stats.enqueued(Some(false));
        stats.enqueued(None);
        stats.read_error(&io::ErrorKind::InvalidData.into());
        stats.read_error(&io::Error::from_raw_os_error(libc::ECONNREFUSED));
        stats.download(None);
        stats.download(Some(&Ok(30)));
        for errno in [libc::ENOBUFS, libc::EACCES] {
            stats.download(Some(&Err(io::Error::from_raw_os_error(errno))));
        }
        assert_eq!(
            stats.snapshot(1250),
            json!({
                "event": "alpha_relay_stats", "elapsed_ms": 1250,
                "udp_rcvbuf_bytes": null, "udp_sndbuf_bytes": null,
                "https_queue_full": null, "outer_tcp_retransmits": null,
                "udp_reads": 3, "udp_datagrams": 7, "gro_reads": 2,
                "https_queued": 1, "https_rejected": 1, "udp_filtered": 5,
                "udp_read_invalid": 1, "udp_read_transient": 1,
                "https_filtered": 1, "udp_sent": 1, "udp_send_failed": 2,
                "udp_send_transient": 1,
            })
        );
    }

    #[test]
    fn cumulative_totals_saturate() {
        let stats = Stats::default();
        stats.udp_filtered.store(u64::MAX - 1, Relaxed);
        stats.read(90, Some(30), false);
        stats.enqueued(Some(true));
        let sample = stats.snapshot(0);
        assert_eq!(sample["udp_filtered"], u64::MAX);
        assert_eq!(sample["udp_datagrams"], u64::MAX);
    }
}
