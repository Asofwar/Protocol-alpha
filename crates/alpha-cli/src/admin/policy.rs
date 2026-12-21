//! Atomically replace address sets on the local client gateway. Matches only
//! the authenticated tunnel's addresses, never a name supplied by the panel.
use std::{
    fmt::Write as _,
    io::Write as _,
    process::{Command, Stdio},
};

use super::{agent::Client, node::Node, request::Route, Result};

pub(super) fn rules(node: &Node, clients: &[Client], now: u64) -> String {
    let mut text = String::new();
    for group in ["allow", "main", "spare", "local"] {
        for ip in [4, 6] {
            writeln!(text, "flush set inet pa_console {group}{ip}").unwrap();
        }
    }
    for client in clients.iter().filter(|c| c.active()) {
        let lifetime = match client.expires_at {
            Some(end) if end <= now => continue,
            // Refresh once per hour. The kernel denies access at expiry even
            // if the agent dies, or after 24 hours without a refresh.
            Some(end) => format!(" timeout {}s", (end - now).min(86400)),
            None => String::new(),
        };
        for (ip, addr) in [
            (4, node.ipv4(client.slot).to_string()),
            (6, node.ipv6(client.slot).to_string()),
        ] {
            writeln!(
                text,
                "add element inet pa_console allow{ip} {{ {addr}{lifetime} }}"
            )
            .unwrap();
            let name = match client.route {
                Route::Default => continue,
                Route::Primary => "main",
                Route::Reserve => "spare",
                Route::Local => "local",
            };
            writeln!(text, "add element inet pa_console {name}{ip} {{ {addr} }}").unwrap();
        }
    }
    text
}

pub(super) fn sync(dir: &std::path::Path, node: &Node, clients: &[Client]) -> Result<()> {
    let mut text = rules(node, clients, super::now());
    let live = super::metrics::read()?;
    text += &super::budget::speeds(node, clients, &live.rates);
    let saved = super::metrics::grants(dir)?;
    text += &super::budget::rules(node, clients, &live.grants, &saved)?;
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or("missing nft pipe")?
        .write_all(text.as_bytes());
    let status = child.wait()?;
    written?;
    if !status.success() {
        return Err("client network policy failed".into());
    }
    Ok(())
}
