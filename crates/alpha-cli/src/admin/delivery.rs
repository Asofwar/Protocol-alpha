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

// Only an authorization is cached. The replacement profile is generated on
// redemption by the single registry writer, never at link creation.
struct Code {
    id: u64,
    grant: u64,
    token: Zeroizing<String>,
    until: Instant,
}

#[derive(Default)]
pub(super) struct Codes(Vec<Code>);

impl Codes {
    pub(super) fn invalidate(&mut self, id: u64, revision: u64) {
        self.0.retain(|c| c.id != id || c.grant > revision);
    }
    pub(super) fn issue(&mut self, id: u64, grant: u64, now: Instant) -> Option<Zeroizing<String>> {
        self.0.retain(|c| c.until > now);
        if self.0.iter().any(|c| c.id == id && c.grant >= grant) {
            return None;
        }
        self.invalidate(id, grant);
        if self.0.len() >= 253 {
            return None;
        }
        let token = super::random_token();
        self.0.push(Code {
            id,
            grant,
            token: token.clone(),
            until: now + LIFETIME,
        });
        Some(token)
    }
    pub(super) fn claim(&mut self, token: &[u8], now: Instant) -> Option<(u64, u64)> {
        use subtle::ConstantTimeEq;
        if token.len() != 43 {
            return None;
        }
        let mut found = None;
        self.0.retain(|c| {
            let valid = bool::from(c.token.as_bytes().ct_eq(token)) && c.until > now;
            if valid {
                found = Some((c.id, c.grant));
            }
            !valid && c.until > now
        });
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_tokens_are_independent_single_use_and_expire_on_time() {
        let t = Instant::now();
        let mut codes = Codes::default();
        let a = codes.issue(3, 4, t).unwrap();
        let b = codes.issue(5, 6, t).unwrap();
        let c = codes.issue(3, 7, t).unwrap();
        assert!(codes.issue(3, 4, t).is_none());
        assert!(codes.claim(a.as_bytes(), t).is_none());
        assert_eq!(codes.claim(c.as_bytes(), t), Some((3, 7)));
        assert!(codes.claim(c.as_bytes(), t).is_none());
        assert!(codes.claim(b.as_bytes(), t + LIFETIME).is_none());
    }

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
