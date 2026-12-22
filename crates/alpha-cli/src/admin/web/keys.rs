//! The WebAuthn flow is same-origin and HTTPS only. All operations including
//! the final authorization and session creation are serialized with TOTP.
use hyper::{HeaderMap, StatusCode};
use serde::Serialize;
use serde_json::json;

use super::super::{
    key_request::{change, proof, Change},
    visitors::visitor,
};
use super::{eq, fail, respond, value, Access, Event, Reply, State, JSON, SESSION};

fn unavailable() -> Reply {
    fail(StatusCode::SERVICE_UNAVAILABLE, "security")
}

fn rejected() -> Reply {
    fail(StatusCode::FORBIDDEN, "passkey")
}

fn send(body: impl Serialize) -> Reply {
    match serde_json::to_vec(&body) {
        Ok(bytes) => respond(StatusCode::OK, JSON, bytes),
        Err(_) => unavailable(),
    }
}

impl Access {
    fn key_list(&self, public: bool) -> Reply {
        let Some(keys) = self.keys.as_ref() else {
            return fail(StatusCode::NOT_FOUND, "unknown");
        };
        let Ok(entries) = keys.list() else {
            return unavailable();
        };
        if public {
            let active = !entries.is_empty();
            send(json!({"registered":active, "code":active && self.totp.enabled()}))
        } else {
            send(json!({"entries":entries,"totp":self.totp.enabled()}))
        }
    }
}

impl State {
    pub(in crate::system::web) fn keys(
        &self,
        headers: &HeaderMap,
        path: &str,
        body: Option<&[u8]>,
    ) -> Reply {
        let session = self.session_key(headers);
        let Ok(mut access) = self.access.lock() else {
            return unavailable();
        };
        if access.keys.is_none() {
            return fail(StatusCode::NOT_FOUND, "unknown");
        }
        let invalid = || fail(StatusCode::BAD_REQUEST, "invalid");
        let login = || fail(StatusCode::UNAUTHORIZED, "login");
        let Some(body) = body else {
            if path == "/methods" {
                return access.key_list(true);
            }
            if !access.touch(session) {
                return login();
            }
            return access.key_list(false);
        };

        let event = if path == "/passkeys" {
            let Some(command) = change(body) else {
                return invalid();
            };
            let (key, code, event) = match command {
                Change::Login {} => {
                    let Some(keys) = access.keys.as_mut() else {
                        return unavailable();
                    };
                    return keys
                        .start_login(visitor(headers))
                        .map_or_else(|_| rejected(), send);
                }
                Change::Add { key, code, .. } => (key, code, Event::BeginPasskey),
                Change::Remove { key, code, .. } => (key, code, Event::RemovePasskey),
            };
            if !access.touch(session) {
                return login();
            }
            if !eq(key, &self.admin) {
                return event.mark(fail(StatusCode::FORBIDDEN, "verify"));
            }
            if let Some(reply) = access.verify(code) {
                return event.mark(reply);
            }
            let Some(keys) = access.keys.as_mut() else {
                return unavailable();
            };
            match command {
                Change::Add { name, .. } => {
                    return event.mark(
                        keys.start_registration(session, &name)
                            .map_or_else(|_| fail(StatusCode::CONFLICT, "key_name"), send),
                    );
                }
                Change::Remove { id, .. } => {
                    if keys.remove(id).is_err() {
                        return event.mark(rejected());
                    }
                }
                Change::Login {} => return invalid(),
            }
            event
        } else {
            let Some(answer) = proof(body) else {
                return invalid();
            };
            let raw = answer.credential.get().as_bytes();
            if path == "/passkeys/signin" {
                let Some(keys) = access.keys.as_mut() else {
                    return unavailable();
                };
                if keys.finish_login(answer.ticket, raw).is_err() {
                    return Event::LoginPasskey.mark(rejected());
                }
                let event = if access.totp.enabled() {
                    Event::LoginPasskeyTotp
                } else {
                    Event::LoginPasskey
                };
                // A user-verified passkey replaces the token, never a configured TOTP.
                if let Some(reply) = access.verify(answer.code) {
                    return event.mark(reply);
                }
                let cookie = access.create(value(headers, "user-agent"));
                return event.mark(self.set_cookie(&cookie, SESSION));
            }
            if !access.touch(session) {
                return login();
            }
            let Some(keys) = access.keys.as_mut() else {
                return unavailable();
            };
            if keys
                .finish_registration(session, answer.ticket, raw)
                .is_err()
            {
                return Event::AddPasskey.mark(rejected());
            }
            Event::AddPasskey
        };
        access.revoke(session, "others");
        event.mark(access.key_list(false))
    }
}

#[cfg(test)]
#[path = "keys/tests.rs"]
mod tests;
