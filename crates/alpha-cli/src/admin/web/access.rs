//! Panel sessions. A public revocation handle is never a login credential.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use hyper::{HeaderMap, StatusCode};
use serde::Serialize;
use zeroize::Zeroizing;

use super::super::now;
use super::{eq, fail, random_token, respond, value, Event, Reply, State, JSON, SESSION};

const CAP: usize = 16;

struct Session {
    secret: Zeroizing<String>,
    handle: Zeroizing<String>,
    device: &'static str,
    created: u64,
    last: Instant,
    until: Instant,
}

#[derive(Serialize)]
struct Public<'a> {
    id: &'a str,
    device: &'static str,
    created: u64,
    idle: u64,
    remaining: u64,
    current: bool,
}

#[path = "factors.rs"]
mod factors;
use factors::Way;

#[cfg(feature = "panel-passkeys")]
#[path = "keys.rs"]
mod keys;

pub(super) struct Access {
    sessions: VecDeque<Session>,
    totp: super::super::totp::Totp,
    #[cfg(feature = "panel-passkeys")]
    keys: Option<super::super::passkeys::Passkeys>,
    attempts: factors::Attempts,
}

// Only a coarse label. Do not store or return arbitrary header contents.
fn device(agent: &str) -> &'static str {
    ["iPhone", "iPad", "Android", "Windows", "Macintosh", "Linux"]
        .into_iter()
        .find(|kind| agent.contains(kind))
        .unwrap_or("Web")
}

impl Access {
    fn purge(&mut self, at: Instant) {
        self.sessions.retain(|s| s.until > at);
    }

    fn touch(&mut self, key: &str) -> bool {
        let at = Instant::now();
        self.purge(at);
        if let Some(entry) = self.sessions.iter_mut().find(|s| eq(&s.secret, key)) {
            entry.last = at;
            return true;
        }
        false
    }

    fn create(&mut self, agent: &str) -> Zeroizing<String> {
        let at = Instant::now();
        self.purge(at);
        if self.sessions.len() >= CAP {
            self.sessions.pop_front();
        }
        let secret = random_token();
        self.sessions.push_back(Session {
            secret: secret.clone(),
            handle: random_token(),
            device: device(agent),
            created: now(),
            last: at,
            until: at + Duration::from_secs(SESSION),
        });
        secret
    }

    fn list<'a>(&'a self, key: &str) -> Vec<Public<'a>> {
        let at = Instant::now();
        let mut entries: Vec<_> = self
            .sessions
            .iter()
            .rev()
            .map(|s| Public {
                id: s.handle.as_str(),
                device: s.device,
                created: s.created,
                idle: at.saturating_duration_since(s.last).as_secs(),
                remaining: s.until.saturating_duration_since(at).as_secs(),
                current: eq(&s.secret, key),
            })
            .collect();
        entries.sort_by_key(|s| !s.current);
        entries
    }

    fn revoke(&mut self, key: &str, target: &str) -> bool {
        let before = self.sessions.len();
        self.sessions
            .retain(|s| eq(&s.secret, key) || (target != "others" && s.handle.as_str() != target));
        target == "others" || self.sessions.len() < before
    }
}

impl State {
    fn session_key<'a>(&self, headers: &'a HeaderMap) -> &'a str {
        value(headers, "cookie")
            .split(';')
            .filter_map(|item| item.trim().split_once('='))
            .find(|(name, _)| *name == self.cookie())
            .map_or("", |(_, v)| v)
    }

    pub(super) fn authorize(&self, headers: &HeaderMap, logout: bool) -> bool {
        let key = self.session_key(headers);
        let Ok(mut access) = self.access.lock() else {
            return false;
        };
        if !access.touch(key) {
            return false;
        }
        if logout {
            access.sessions.retain(|s| !eq(&s.secret, key));
        }
        true
    }

    pub(super) fn sign_in(&self, headers: &HeaderMap, text: &str) -> Reply {
        let (key, code) = super::request::login(text);
        if !eq(&self.admin, key) {
            return Event::LoginToken.mark(fail(StatusCode::UNAUTHORIZED, "login"));
        }
        let Ok(mut access) = self.access.lock() else {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "session");
        };
        let event = if access.totp.enabled() {
            Event::LoginTotp
        } else {
            Event::LoginToken
        };
        if let Some(reply) = access.verify(Way::Admin, code) {
            // Asking the browser for its second factor is not a failed login.
            return if code.is_empty() {
                reply
            } else {
                event.mark(reply)
            };
        }
        event.mark(self.admit(&mut access, headers))
    }

    /// Start a session. The answer tells how many wrong codes came since the
    /// last login: after the right key they mean that someone else has it.
    fn admit(&self, access: &mut Access, headers: &HeaderMap) -> Reply {
        let secret = access.create(value(headers, "user-agent"));
        let body = serde_json::json!({"wrong_codes":access.attempts.report()});
        self.set_cookie(&secret, SESSION, body.to_string())
    }

    // The check and mutation share a lock, including after a slow POST.
    pub(super) fn sessions(&self, headers: &HeaderMap, target: Option<&str>) -> Reply {
        let Ok(mut access) = self.access.lock() else {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "session");
        };
        let key = self.session_key(headers);
        if !access.touch(key) {
            return fail(StatusCode::UNAUTHORIZED, "login");
        }
        if target.is_some_and(|id| !access.revoke(key, id)) {
            return fail(StatusCode::CONFLICT, "session_gone");
        }
        match serde_json::to_vec(&access.list(key)) {
            Ok(data) => respond(StatusCode::OK, JSON, data),
            Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "session"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_handles_never_sign_in_or_target_the_current_session() {
        let dir = crate::system::tests::Temp::new();
        let mut a = Access::open(&dir.0, "").unwrap();
        let first = a.create("iPhone private-ua");
        let second = a.create("Linux Android");
        let list = a.list(&second);
        let encoded = serde_json::to_string(&list).unwrap();
        assert!(
            !encoded.contains(first.as_str())
                && !encoded.contains(second.as_str())
                && !encoded.contains("private-ua")
        );
        assert!(list[0].current && !list[1].current);
        assert_eq!(list[0].device, "Android");
        let (own, other) = (list[0].id.to_owned(), list[1].id.to_owned());
        assert!(!a.touch(&own) && !a.touch(&other));
        assert!(!a.revoke(&second, &own));
        assert!(!a.revoke(&second, &first));
        assert!(a.revoke(&second, &other));
        assert!(!a.touch(&first) && a.touch(&second));
        assert!(!a.revoke(&second, &other));
    }

    #[test]
    fn activity_does_not_extend_expiry_and_sign_out_others_preserves_only_self() {
        let dir = crate::system::tests::Temp::new();
        let mut a = Access::open(&dir.0, "").unwrap();
        let old = a.create("");
        for _ in 0..CAP {
            let _ = a.create("");
        }
        assert!(!a.touch(&old));
        let key = a.create("Macintosh");
        let newer = a.create("");
        assert!(a.touch(&key));
        assert!(a.revoke(&key, "others"));
        assert!(!a.touch(&newer) && a.touch(&key));
        assert_eq!(a.sessions.len(), 1);
        a.sessions[0].until = Instant::now();
        assert!(!a.touch(&key));
    }
}
