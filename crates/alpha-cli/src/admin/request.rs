//! The entire command vocabulary accepted by both the HTTP service and
//! the privileged Unix socket. No paths, commands or caller-chosen keys.
use serde::{Deserialize, Serialize};

/// Limit each command before attempting JSON decoding.
pub const LIMIT: usize = 1024;

/// Mutations carry the generation the operator saw to prevent stale edits.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum Request {
    /// List clients and current counters.
    Snapshot {},
    /// Read only the numeric monitoring series.
    Metrics {},
    /// Internal RPC after a delivery code is checked by the web service.
    TakeInvite {},
    /// Allocate an address and issue new keys.
    Create { revision: u64, name: String },
    /// Change the descriptive label only.
    Rename {
        revision: u64,
        id: u64,
        name: String,
    },
    /// Allow or suspend a peer without rotating keys.
    Access {
        revision: u64,
        id: u64,
        enabled: bool,
    },
    /// Revoke a credential and issue its replacement.
    Reissue { revision: u64, id: u64 },
    /// Remove the peer and free the address.
    Delete { revision: u64, id: u64 },
}

/// Parse before privilege crossing, and again on the receiving end.
pub fn parse(input: &[u8]) -> Option<Request> {
    if input.len() > LIMIT {
        return None;
    }
    let mut cmd = serde_json::from_slice(input).ok()?;
    if let Request::Create { name, .. } | Request::Rename { name, .. } = &mut cmd {
        if name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }) {
            return None;
        }
        *name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 48 {
            return None;
        }
    }
    Some(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_typed_actions() {
        for input in [
            r#"{"action":"exec"}"#,
            r#"{"action":"delete","id":1}"#,
            r#"{"action":"create","revision":1,"name":"  "}"#,
            r#"{"action":"rename","revision":1,"id":1,"name":"a\nb"}"#,
            r#"{"action":"snapshot","file":"x"}"#,
            r#"{"action":"access","revision":0,"id":1,"enabled":"0"}"#,
            r#"{"action":"create","revision":0,"name":"test","id":1}"#,
        ] {
            assert!(parse(input.as_bytes()).is_none());
        }
        assert!(parse(&[b'x'; LIMIT + 1]).is_none());
        assert!(
            matches!(parse(r#"{"action":"create","revision":0,"name":"  Телефон Ани "}"#.as_bytes()),
            Some(Request::Create { ref name, .. }) if name == "Телефон Ани")
        );
    }
}
