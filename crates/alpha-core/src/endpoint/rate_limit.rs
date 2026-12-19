//! Per-IP token bucket rate limiter for handshake attempts (`SPEC.md` §8, §8.1).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

/// Maximum number of distinct source IPs retained before pruning stale buckets.
const MAX_TRACKED_IPS: usize = 65_536;

/// Token-bucket rate limiter keyed by source IP address.
///
/// Checked **after** handshake wrapper verification and **before** any X25519
/// or ML-KEM operations (`SPEC.md` §6.5, §8).
pub struct HandshakeRateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: HashMap<IpAddr, Bucket>,
}

struct Bucket {
    tokens: f64,
    last_refill: Duration,
}

impl HandshakeRateLimiter {
    /// Creates a rate limiter allowing `rate_per_sec` handshakes/sec with burst
    /// capacity equal to `rate_per_sec` (`SPEC.md` §8: 5/sec, burst 5).
    #[must_use]
    pub fn new(rate_per_sec: u32) -> Self {
        let rate = f64::from(rate_per_sec.max(1));
        Self {
            rate_per_sec: rate,
            burst: rate,
            buckets: HashMap::new(),
        }
    }

    /// Consumes one token for `ip` at virtual time `now`.
    ///
    /// Returns `true` if the handshake attempt is allowed, `false` if it must
    /// be silently dropped.
    pub fn allow(&mut self, ip: IpAddr, now: Duration) -> bool {
        if self.buckets.len() >= MAX_TRACKED_IPS && !self.buckets.contains_key(&ip) {
            self.prune(now);
            if self.buckets.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }

        let bucket = self.buckets.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            last_refill: now,
        });

        let elapsed = now.saturating_sub(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Removes buckets that have refilled back to full capacity.
    pub fn prune(&mut self, now: Duration) {
        let burst = self.burst;
        let rate = self.rate_per_sec;
        self.buckets.retain(|_, b| {
            let elapsed = now.saturating_sub(b.last_refill).as_secs_f64();
            b.tokens + elapsed * rate < burst
        });
    }
}
