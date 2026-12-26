//! Process-wide Linux transport counters for one managed tunnel. Registration
//! follows the TCP socket through TLS, HTTP upgrades and task cancellation.
use super::slots::Slot;
use crate::AtomicU64;
use std::{
    collections::HashMap,
    io::{self, IoSlice},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex, MutexGuard, OnceLock, PoisonError},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

static ACTIVE: OnceLock<HttpsCounters> = OnceLock::new();

/// Counters for the lifetime of a dedicated Linux transport process.
pub struct HttpsCounters {
    drops: AtomicU64,
    totals: Mutex<Totals>,
}

impl HttpsCounters {
    /// Start observing future connections. Call before creating the transport.
    pub fn enable() -> &'static Self {
        ACTIVE.get_or_init(|| Self {
            drops: AtomicU64::new(0),
            totals: Mutex::default(),
        })
    }

    /// HTTPS outbound overflows (§12.7) and TCP segments retransmitted locally.
    /// The latter is absent until a TCP_INFO sample is available.
    pub fn snapshot(&self) -> (u64, Option<u64>) {
        (
            self.drops.load(Ordering::Relaxed),
            self.lock().read(retrans),
        )
    }

    fn lock(&self) -> MutexGuard<'_, Totals> {
        self.totals.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(super) fn overflow(count: usize) {
    if let Some(active) = ACTIVE.get() {
        active.drops.fetch_add(count as u64, Ordering::Relaxed);
    }
}

fn retrans(fd: RawFd) -> Option<u32> {
    let (info, len) = super::delay::tcp_info(fd)?;
    retrans_field(info.tcpi_total_retrans, len)
}

fn retrans_field(value: u32, len: usize) -> Option<u32> {
    let end = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + size_of::<u32>();
    (len >= end).then_some(value)
}

#[derive(Default)]
struct Totals {
    sockets: HashMap<RawFd, Connection>,
    segments: Option<u64>,
    incomplete: bool,
}

struct Connection {
    // Servers exclude ordinary site visitors. Clients only dial their peer.
    slot: Option<Arc<Slot>>,
    last: u32,
}

impl Connection {
    fn update(
        &mut self,
        fd: RawFd,
        segments: &mut Option<u64>,
        sample: impl Fn(RawFd) -> Option<u32>,
    ) -> Option<()> {
        if self.slot.as_ref().is_some_and(|slot| !slot.admitted()) {
            return Some(());
        }
        let value = sample(fd)?;
        let delta = value.wrapping_sub(self.last);
        self.last = value;
        *segments = Some(
            segments
                .unwrap_or_default()
                .saturating_add(u64::from(delta)),
        );
        Some(())
    }
}

impl Totals {
    fn register(&mut self, fd: RawFd, slot: Option<&Arc<Slot>>) {
        self.sockets.insert(
            fd,
            Connection {
                slot: slot.cloned(),
                last: 0,
            },
        );
    }

    fn read(&mut self, sample: impl Fn(RawFd) -> Option<u32>) -> Option<u64> {
        for (&fd, socket) in &mut self.sockets {
            socket.update(fd, &mut self.segments, &sample)?;
        }
        if self.incomplete {
            None
        } else {
            self.segments
        }
    }

    fn close(&mut self, fd: RawFd, sample: impl Fn(RawFd) -> Option<u32>) {
        if let Some(mut socket) = self.sockets.remove(&fd) {
            // A transient read failure is recoverable while the fd is live.
            // After close, never present a partial sum as a complete counter.
            self.incomplete |= socket.update(fd, &mut self.segments, sample).is_none();
        }
    }
}

// No duplicated descriptors and no per-packet accounting. The registry lock
// covers TCP_INFO and unregister. Drop runs before the OS can reuse this fd.
pub(super) struct Stream(TcpStream);

impl Stream {
    pub(super) fn new(tcp: TcpStream, slot: Option<&Arc<Slot>>) -> Self {
        if let Some(active) = ACTIVE.get() {
            active.lock().register(tcp.as_raw_fd(), slot);
        }
        Self(tcp)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(active) = ACTIVE.get() {
            active.lock().close(self.as_raw_fd(), retrans);
        }
    }
}

impl AsRawFd for Stream {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::slots::Slots;
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn short_tcp_info_is_not_a_zero_measurement() {
        let end = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + size_of::<u32>();
        assert_eq!(retrans_field(0, 0), None);
        assert_eq!(retrans_field(0, end - 1), None);
        assert_eq!(retrans_field(0, end), Some(0));
        assert_eq!(retrans_field(7, size_of::<libc::tcp_info>()), Some(7));
    }

    #[test]
    fn missing_final_sample_invalidates_only_that_process() {
        let mut stopped = Totals::default();
        stopped.register(1, None);
        assert_eq!(stopped.read(|_| Some(8)), Some(8));
        stopped.close(1, |_| None);
        assert_eq!(stopped.read(|_| panic!()), None);
        let mut fresh = Totals::default();
        fresh.register(1, None);
        assert_eq!(fresh.read(|_| Some(0)), Some(0));
    }

    #[test]
    fn totals_include_closed_connections_and_wraparound() {
        let mut stats = Totals::default();
        assert_eq!(stats.read(|_| Some(5)), None);
        stats.register(1, None);
        stats.register(2, None);
        assert_eq!(stats.read(|fd| Some(fd as u32)), Some(3));
        assert_eq!(stats.read(|_| None), None);
        stats.close(1, |_| Some(7));
        assert_eq!(stats.read(|_| Some(4)), Some(11));
        assert_eq!(stats.read(|_| Some(4)), Some(11));
        stats.close(2, |_| Some(u32::MAX));
        stats.register(2, None);
        assert_eq!(
            stats.read(|_| Some(u32::MAX)),
            Some(7 + 2 * u64::from(u32::MAX))
        );
        assert_eq!(stats.read(|_| Some(1)), Some(9 + 2 * u64::from(u32::MAX)));
    }

    #[test]
    fn guest_traffic_does_not_affect_the_tunnel() {
        let slot = Arc::new(
            Slots::new(1, 1)
                .enter("127.0.0.1".parse().unwrap())
                .unwrap(),
        );
        let mut stats = Totals::default();
        stats.register(1, Some(&slot));
        assert_eq!(stats.read(|_| panic!()), None);
        slot.admit();
        assert_eq!(stats.read(|_| Some(3)), Some(3));
        stats.close(1, |_| Some(4));
        assert_eq!(stats.read(|_| panic!()), Some(4));
    }

    #[tokio::test]
    async fn reads_tcp_info_on_a_loopback_connection() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(server.local_addr().unwrap())
            .await
            .unwrap();
        let (_socket, _) = server.accept().await.unwrap();
        assert!(retrans(tcp.as_raw_fd()).is_some());
        assert!(retrans(-1).is_none());
    }
}
