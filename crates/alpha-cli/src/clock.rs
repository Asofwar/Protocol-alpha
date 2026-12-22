//! The clock of the protocol timers.
//!
//! `alpha-core` reads no clock: the tunnel loops feed it monotonic time, and
//! it expires sessions by that time (`SPEC.md` §5). [`std::time::Instant`]
//! stands still while a Linux, Android or Apple device sleeps, so after a
//! long sleep a client would keep sending into a session the server dropped
//! long ago. [`TunnelClock`] counts the time asleep as well.

use std::time::{Duration, Instant};

/// Monotonic time since the clock was made, sleep of the device included.
pub struct TunnelClock {
    read: Box<dyn Fn() -> Duration + Send + Sync>,
}

impl TunnelClock {
    /// Starts the clock at zero.
    #[must_use]
    pub fn new() -> Self {
        let start = Instant::now();
        let boot = since_boot();
        Self::from_fn(move || match (since_boot(), boot) {
            (Some(now), Some(boot)) => now.saturating_sub(boot),
            _ => start.elapsed(),
        })
    }

    /// A clock that shows what `read` returns; it must never go back.
    fn from_fn(read: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self {
            read: Box::new(read),
        }
    }

    /// Time since the clock was made.
    #[must_use]
    pub fn now(&self) -> Duration {
        (self.read)()
    }
}

impl Default for TunnelClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Time since the system started, with the time it slept.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn since_boot() -> Option<Duration> {
    use nix::time::ClockId;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CLOCK: ClockId = ClockId::CLOCK_BOOTTIME;
    // Apple has no CLOCK_BOOTTIME; this one is `mach_continuous_time`.
    #[cfg(target_vendor = "apple")]
    const CLOCK: ClockId = ClockId::from_raw(nix::libc::CLOCK_MONOTONIC_RAW);

    CLOCK.now().ok().map(Duration::from)
}

/// `Instant` on Windows is `QueryPerformanceCounter`, which counts sleep.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn since_boot() -> Option<Duration> {
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use super::*;
    use crate::AtomicU64;

    /// Puts the device of a [`TunnelClock`] to sleep.
    #[derive(Clone, Default)]
    pub(crate) struct Sleeper(Arc<AtomicU64>);

    impl Sleeper {
        /// A running clock that also counts the time this sleeper slept.
        pub(crate) fn clock(&self) -> TunnelClock {
            let asleep = Arc::clone(&self.0);
            let clock = TunnelClock::new();
            TunnelClock::from_fn(move || {
                clock.now() + Duration::from_secs(asleep.load(Ordering::SeqCst))
            })
        }

        pub(crate) fn sleep_secs(&self, secs: u64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
    }

    #[test]
    fn clock_starts_at_zero_and_runs() {
        let clock = TunnelClock::new();
        let first = clock.now();
        assert!(first < Duration::from_secs(5), "started at {first:?}");
        std::thread::sleep(Duration::from_millis(20));
        assert!(clock.now() >= first + Duration::from_millis(20));
    }

    /// Where `Instant` stops in sleep, the clock must not read `Instant`.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn clock_follows_the_time_since_boot() {
        let boot = since_boot().expect("no clock that counts sleep");
        let clock = TunnelClock::new();
        std::thread::sleep(Duration::from_millis(20));
        let shown = clock.now();
        let passed = since_boot().unwrap() - boot;
        assert!(shown <= passed, "{shown:?} shown, {passed:?} passed");
        #[cfg(target_os = "linux")]
        {
            // The first field of /proc/uptime is CLOCK_BOOTTIME.
            let uptime = std::fs::read_to_string("/proc/uptime").unwrap();
            let uptime: f64 = uptime.split(' ').next().unwrap().parse().unwrap();
            let drift = since_boot().unwrap().as_secs_f64() - uptime;
            assert!((-0.1..5.0).contains(&drift), "off by {drift} s");
        }
    }
}
