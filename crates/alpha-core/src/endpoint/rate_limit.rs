//! Per-IP token bucket rate limiter for handshake attempts (`SPEC.md` §8, §8.1).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

/// Maximum number of distinct source keys retained before pruning stale buckets.
const MAX_TRACKED_IPS: usize = 65_536;

/// Token-bucket rate limiter keyed by source IP address (IPv6 aggregated by `/64`).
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
    /// IPv6 addresses are grouped by `/64` prefix so a single subscriber subnet
    /// cannot trivially bypass the per-IP limit.
    ///
    /// Returns `true` if the handshake attempt is allowed, `false` if it must
    /// be silently dropped.
    pub fn allow(&mut self, ip: IpAddr, now: Duration) -> bool {
        let key = bucket_key(ip);
        if self.buckets.len() >= MAX_TRACKED_IPS && !self.buckets.contains_key(&key) {
            self.prune(now);
            if self.buckets.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }

        let bucket = self.buckets.entry(key).or_insert(Bucket {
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

fn bucket_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let prefix = Ipv6Addr::from([
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7], 0, 0, 0, 0, 0, 0, 0, 0,
            ]);
            IpAddr::V6(prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_and_refill_work_for_ipv4() {
        let mut rl = HandshakeRateLimiter::new(5);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let t0 = Duration::from_secs(0);

        for _ in 0..5 {
            assert!(rl.allow(ip, t0));
        }
        assert!(!rl.allow(ip, t0));

        // After 200 ms at 5/sec, exactly 1 token is refilled.
        let t1 = Duration::from_millis(200);
        assert!(rl.allow(ip, t1));
        assert!(!rl.allow(ip, t1));
    }

    #[test]
    fn ipv6_addresses_share_slash64_bucket() {
        let mut rl = HandshakeRateLimiter::new(2);
        let ip1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:1:2::9999".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let t0 = Duration::from_secs(0);

        assert!(rl.allow(ip1, t0));
        assert!(rl.allow(ip2, t0));
        assert!(!rl.allow(ip2, t0));
        assert!(rl.allow(other, t0));
    }

    #[test]
    fn prune_removes_refilled_buckets() {
        let mut rl = HandshakeRateLimiter::new(5);
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        assert!(rl.allow(ip, Duration::from_secs(0)));
        assert_eq!(rl.buckets.len(), 1);
        rl.prune(Duration::from_secs(10));
        assert!(rl.buckets.is_empty());
    }
}
