//! Bounded requests to the unprivileged web service. Treat the browser
//! response as an opaque JSON value until the WebAuthn verifier consumes it.
use serde::Deserialize;
use serde_json::value::RawValue;

pub(super) const PROOF_LIMIT: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change<'a> {
    Login {},
    Add {
        key: &'a str,
        #[serde(default)]
        code: &'a str,
        name: String,
    },
    Remove {
        key: &'a str,
        #[serde(default)]
        code: &'a str,
        id: &'a str,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof<'a> {
    pub(super) ticket: &'a str,
    #[serde(borrow)]
    pub(super) credential: &'a RawValue,
    #[serde(default)]
    pub(super) code: &'a str,
}

fn handle(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

pub(super) fn change(body: &[u8]) -> Option<Change<'_>> {
    if body.len() > 1024 || !body.starts_with(b"{") {
        return None;
    }
    let request: Change = serde_json::from_slice(body).ok()?;
    match request {
        Change::Remove { id, .. } if !handle(id) => None,
        _ => Some(request),
    }
}

pub(super) fn proof(body: &[u8]) -> Option<Proof<'_>> {
    if body.len() > PROOF_LIMIT || !body.starts_with(b"{") {
        return None;
    }
    let answer: Proof = serde_json::from_slice(body).ok()?;
    (handle(answer.ticket)
        && answer.credential.get().starts_with('{')
        && (answer.code.is_empty()
            || (answer.code.len() == 6 && answer.code.bytes().all(|c| c.is_ascii_digit()))))
    .then_some(answer)
}
