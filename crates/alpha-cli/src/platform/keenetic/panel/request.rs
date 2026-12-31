//! The same strict JSON grammar is exercised by the fuzz target. No command
//! strings, directory names or paths accepted from a browser.

use std::net::{Ipv4Addr, SocketAddr};

use serde::Deserialize;
use zeroize::Zeroizing;

pub const LIMIT: usize = 144 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub slot: u8,
    pub id: Option<String>,
    pub action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Import {
        name: String,
        profile: Zeroizing<String>,
    },
    Server {
        name: String,
        address: String,
        endpoint: SocketAddr,
        port: Option<u16>,
        dns: Option<Ipv4Addr>,
    },
    Set {
        enabled: bool,
    },
    Rename {
        name: String,
    },
    Remove {},
    Issue {
        name: String,
        transport: Option<String>,
    },
    Https {
        endpoint: Option<String>,
        private_ca: bool,
    },
    Revoke {
        peer: String,
    },
    Plan {
        policy: bool,
    },
    Register {},
    Persistent {
        registered: bool,
    },
}

pub fn parse(input: &[u8]) -> Option<Change> {
    if input.len() > LIMIT {
        return None;
    }
    let change: Change = serde_json::from_slice(input).ok()?;
    let creating = matches!(change.action, Action::Server { .. } | Action::Import { .. });
    if change.slot > 15
        || creating != change.id.is_none()
        || change
            .id
            .as_deref()
            .is_some_and(|s| s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(change)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn mutations_need_an_id_and_never_accept_shell_or_file_fields() {
        for s in [
            r#"{"slot":0,"action":{"kind":"remove"}}"#,
            r#"{"slot":0,"id":"0123456789abcdef","action":{"kind":"register","command":"save"}}"#,
            r#"{"slot":0,"action":{"kind":"import","name":"X","profile":"p","file":"a"}}"#,
            r#"{"slot":16,"action":{"kind":"import","name":"X","profile":"p"}}"#,
            r#"{"slot":0,"slot":1,"id":"0123456789abcdef","action":{"kind":"remove"}}"#,
        ] {
            assert!(parse(s.as_bytes()).is_none());
        }
        assert!(parse(
            br#"{"slot":15,"id":"0123456789abcdef","action":{"kind":"set","enabled":false}}"#
        )
        .is_some());
    }
}
