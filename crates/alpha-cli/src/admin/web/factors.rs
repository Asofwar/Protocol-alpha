//! Local, session-bound enrollment. Authentication, issuance of a new
//! session and revocation share one lock, including after a slow POST.
use std::{collections::VecDeque, path::Path};

use hyper::{HeaderMap, StatusCode};
use serde::Serialize;
use zeroize::Zeroizing;

use super::super::{
    super::totp::Totp, eq, fail, qr, request::Security, respond, Bytes, Reply, Result, State, JSON,
};
use super::Access;
pub(super) use attempts::{Attempts, Way};

#[path = "factors/attempts.rs"]
mod attempts;

fn unavailable() -> Reply {
    fail(StatusCode::SERVICE_UNAVAILABLE, "security")
}

fn denied() -> Reply {
    fail(StatusCode::FORBIDDEN, "verify")
}

impl Access {
    pub(in crate::system::web) fn open(dir: &Path, domain: &str) -> Result<Self> {
        if domain.is_empty() || !cfg!(feature = "panel-passkeys") {
            super::super::require_absent(&dir.join("passkeys.json"))?;
        }
        Ok(Self {
            #[cfg(feature = "panel-passkeys")]
            keys: if domain.is_empty() {
                None
            } else {
                Some(crate::system::passkeys::Passkeys::open(dir, domain)?)
            },
            sessions: VecDeque::new(),
            totp: Totp::open(dir)?,
            attempts: Attempts::default(),
        })
    }

    /// Only attempts after the correct administrator key, passkey or session
    /// count. Anonymous traffic cannot lock out the operator.
    fn verify_code(
        &mut self,
        way: Way,
        check: impl FnOnce(&mut Totp) -> Result<bool>,
    ) -> Option<Reply> {
        if let Some(wait) = self.attempts.wait(way) {
            let body = serde_json::json!({"error":"attempts","wait":wait});
            return Some(respond(
                StatusCode::TOO_MANY_REQUESTS,
                JSON,
                body.to_string(),
            ));
        }
        match check(&mut self.totp) {
            Ok(true) => {
                self.attempts.right(way);
                None
            }
            Ok(false) => {
                self.attempts.wrong(way);
                Some(fail(StatusCode::FORBIDDEN, "code"))
            }
            Err(_) => Some(unavailable()),
        }
    }

    pub(super) fn verify(&mut self, way: Way, code: &str) -> Option<Reply> {
        if !self.totp.enabled() {
            return None;
        }
        if code.is_empty() {
            return Some(fail(StatusCode::FORBIDDEN, "code_required"));
        }
        self.verify_code(way, |factor| factor.verify(code))
    }

    fn security_info(&self) -> Reply {
        respond(
            StatusCode::OK,
            JSON,
            serde_json::json!({"totp":self.totp.enabled()}).to_string(),
        )
    }
}

#[derive(Serialize)]
struct Enrollment<'a> {
    uri: &'a str,
    qr: Option<&'a str>,
}

fn enroll(uri: &str) -> Reply {
    let image = qr(uri);
    let reply = Enrollment {
        uri,
        qr: image.as_ref().map(|s| s.as_str()),
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        uri.len() + reply.qr.map_or(0, str::len) + 128,
    ));
    match serde_json::to_writer(&mut *bytes, &reply) {
        Ok(()) => respond(StatusCode::OK, JSON, Bytes::from_owner(bytes)),
        Err(_) => unavailable(),
    }
}

impl State {
    pub(in crate::system::web) fn security(
        &self,
        h: &HeaderMap,
        change: Option<Security<'_>>,
    ) -> Reply {
        let session = self.session_key(h);
        let Ok(mut access) = self.access.lock() else {
            return unavailable();
        };
        if !access.touch(session) {
            return fail(StatusCode::UNAUTHORIZED, "login");
        }
        let failure = match change {
            None => return access.security_info(),
            Some(Security::Begin { key }) => {
                if !eq(key, &self.admin) {
                    return denied();
                }
                let pending = access.totp.begin(session);
                drop(access);
                return match pending {
                    Ok(Some(uri)) => enroll(&uri),
                    Ok(None) => fail(StatusCode::CONFLICT, "already_enabled"),
                    Err(_) => unavailable(),
                };
            }
            Some(Security::Confirm { code }) => {
                if !access.totp.can_confirm(session) {
                    return fail(StatusCode::CONFLICT, "enrollment");
                }
                access.verify_code(Way::Session, |factor| factor.confirm(session, code))
            }
            Some(Security::Disable { key, code }) => {
                if !eq(key, &self.admin) {
                    return denied();
                }
                access.verify_code(Way::Session, |factor| factor.disable(code))
            }
        };
        if let Some(reply) = failure {
            return reply;
        }
        access.revoke(session, "others");
        access.security_info()
    }
}

#[cfg(test)]
#[path = "factors/tests.rs"]
mod tests;
