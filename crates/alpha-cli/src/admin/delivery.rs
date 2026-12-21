//! Delivery code kept only in memory. Only the process that issued it can
//! redeem it. The underlying invitation is consumed separately by the agent.
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(super) const LIFETIME: Duration = Duration::from_secs(600);

struct Ticket {
    token: Zeroizing<String>,
    until: Instant,
}

#[derive(Default)]
pub(super) struct Delivery(Option<Ticket>);

impl Delivery {
    pub(super) fn issue(&mut self, now: Instant) -> Zeroizing<String> {
        let token = super::random_token();
        self.0 = Some(Ticket {
            token: token.clone(),
            until: now + LIFETIME,
        });
        token
    }

    pub(super) fn cancel(&mut self) {
        self.0 = None;
    }

    pub(super) fn claim(&mut self, code: &[u8], now: Instant) -> bool {
        use subtle::ConstantTimeEq;
        if self.0.as_ref().is_some_and(|ticket| {
            ticket.until > now && bool::from(ticket.token.as_bytes().ct_eq(code))
        }) {
            self.cancel();
            return true;
        }
        if self.0.as_ref().is_some_and(|t| t.until <= now) {
            self.cancel();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_expiry_replay_and_cancel() {
        let t = Instant::now();
        let mut v = Delivery::default();
        let old = v.issue(t);
        let first = v.issue(t);
        assert!(!v.claim(old.as_bytes(), t));
        assert!(!v.claim(b"invalid", t));
        assert!(v.claim(first.as_bytes(), t));
        assert!(!v.claim(first.as_bytes(), t));
        let expired = v.issue(t);
        assert!(!v.claim(expired.as_bytes(), t + LIFETIME));
        let cancelled = v.issue(t);
        v.cancel();
        assert!(!v.claim(cancelled.as_bytes(), t));
    }
}
