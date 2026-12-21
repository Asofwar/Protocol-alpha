//! Delivery code kept only in memory. Only the process that issued it can
//! redeem it. The underlying invitation is consumed separately by the agent.
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(super) const LIFETIME: Duration = Duration::from_secs(600);

struct Ticket {
    hop: u8,
    token: Zeroizing<String>,
    until: Instant,
}

#[derive(Default)]
pub(super) struct Delivery(Option<Ticket>);

impl Delivery {
    pub(super) fn issue(&mut self, now: Instant, hop: u8) -> Zeroizing<String> {
        let token = super::random_token();
        self.0 = Some(Ticket {
            hop,
            token: token.clone(),
            until: now + LIFETIME,
        });
        token
    }

    pub(super) fn cancel(&mut self) {
        self.0 = None;
    }

    pub(super) fn claim(&mut self, code: &[u8], now: Instant) -> Option<u8> {
        use subtle::ConstantTimeEq;
        if self.0.as_ref().is_some_and(|ticket| {
            ticket.until > now && bool::from(ticket.token.as_bytes().ct_eq(code))
        }) {
            return self.0.take().map(|ticket| ticket.hop);
        }
        if self.0.as_ref().is_some_and(|t| t.until <= now) {
            self.cancel();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_expiry_replay_and_cancel() {
        let t = Instant::now();
        let mut v = Delivery::default();
        let old = v.issue(t, 2);
        let first = v.issue(t, 2);
        assert_eq!(v.claim(old.as_bytes(), t), None);
        assert_eq!(v.claim(b"invalid", t), None);
        assert_eq!(v.claim(first.as_bytes(), t), Some(2));
        assert_eq!(v.claim(first.as_bytes(), t), None);
        let expired = v.issue(t, 2);
        assert_eq!(v.claim(expired.as_bytes(), t + LIFETIME), None);
        let cancelled = v.issue(t, 2);
        v.cancel();
        assert_eq!(v.claim(cancelled.as_bytes(), t), None);
    }
}
