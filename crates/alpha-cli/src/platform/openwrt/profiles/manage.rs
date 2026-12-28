//! Register exactly one peer or revoke one that was previously issued here.

use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use serde::Serialize;
use zeroize::Zeroizing;

use super::super::settings::{flag, text};
use super::stage::{Change, Edit, Stage};
use super::{access, enroll, inventory, json, linux, next_id, reload, ubus, Server, Value, Vault};

#[derive(Serialize)]
pub(in crate::platform::openwrt) struct Delivery {
    id: String,
    name: String,
    address: Ipv4Addr,
    pub(in crate::platform::openwrt) profile: Zeroizing<String>,
}

fn label<'a>(input: &'a str, peers: &[Value]) -> Change<&'a str> {
    let name = input.trim();
    if name.chars().count() > 48
        || !name.chars().any(char::is_alphanumeric)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " _.-".contains(c))
    {
        return Err("INVALID_NAME");
    }
    let folded = name.to_lowercase();
    if peers
        .iter()
        .filter_map(|p| text(p, "description"))
        .any(|n| n.trim().to_lowercase() == folded)
    {
        return Err("NAME_TAKEN");
    }
    Ok(name)
}

fn start(interface: &str) -> Change<(Stage, Server, usize)> {
    if linux::validate_ifname(interface).is_err()
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err("BAD_REQUEST");
    }
    let stage = Stage::begin()?;
    let server = Server::load(interface).map_err(|_| "NOT_CONFIGURED")?;
    let mut count = 0;
    for p in &server.peers {
        if !flag(p, "disabled", false).map_err(|_| "NOT_CONFIGURED")? {
            count += 1;
        }
    }
    reload::active(interface, count)?;
    Ok((stage, server, count))
}

struct Target<'a> {
    interface: &'a str,
    id: &'a str,
    address: Ipv4Addr,
    home: bool,
}

impl Target<'_> {
    fn policy(&self, server: &Server, revoke: bool) -> Change<Vec<Edit>> {
        let rules =
            ubus("uci", "get", &json!({"config":"firewall"})).map_err(|_| "NOT_CONFIGURED")?;
        access::plan(
            &server.settings,
            &rules["values"],
            self.interface,
            self.id,
            self.address,
            self.home,
            revoke,
        )
        .map_err(|_| "ACCESS_DENIED")
    }
}

pub(in crate::platform::openwrt) fn issue(
    vault: &Vault<'_>,
    interface: &str,
    name: &str,
    transport: &str,
    access: &str,
) -> Change<Delivery> {
    if !matches!(transport, "https" | "auto" | "udp") {
        return Err("BAD_REQUEST");
    }
    let home = match access {
        "home" => true,
        "internet" | "" => false,
        _ => return Err("BAD_REQUEST"),
    };
    let (stage, server, count) = start(interface)?;
    let name = label(name, &server.peers)?;
    let address = server
        .available()
        .map_err(|_| "NOT_CONFIGURED")?
        .ok_or("NO_ADDRESS")?;
    let id = next_id();
    let section = format!("network.{id}");
    // A section of another type is not in the server's peer list.
    let status = Command::new("/sbin/uci")
        .args(["-q", "get", &section])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "APPLY_FAILED")?;
    if status.code() != Some(1) {
        return Err("BUSY");
    }
    let target = Target {
        interface,
        id: &id,
        address,
        home,
    };
    let mut edits = target.policy(&server, false)?;
    let issued = enroll::issue(
        vault,
        &server.interface,
        &server.settings,
        address,
        transport,
    )
    .map_err(|_| "PROFILE_FAILED")?;
    let access = if home { "home" } else { "internet" };
    edits.push(("set", format!("{section}=alpha_{interface}")));
    for (key, value) in [
        ("managed_by", inventory::OWNER),
        ("description", name),
        ("profile_access", access),
        ("profile_transport", transport),
        ("public_key", &issued.public_key),
        ("keepalive", "25"),
    ] {
        edits.push(("set", format!("{section}.{key}={value}")));
    }
    if let Some(pq) = issued.pq_public_key {
        edits.push(("set", format!("{section}.pq_public_key={pq}")));
    }
    edits.push(("add_list", format!("{section}.allowed_ips={address}/32")));
    stage.prepare(&edits)?;
    stage.publish(|old| reload::activate(vault, interface, if old { count } else { count + 1 }))?;
    Ok(Delivery {
        id,
        name: name.to_owned(),
        address,
        profile: issued.profile,
    })
}

pub(in crate::platform::openwrt) fn revoke(
    vault: &Vault<'_>,
    interface: &str,
    id: &str,
) -> Change<()> {
    let (stage, server, count) = start(interface)?;
    let peer = server
        .peers
        .iter()
        .find(|p| p[".name"] == id)
        .ok_or("NOT_FOUND")?;
    let record = inventory::managed(peer)
        .map_err(|_| "ACCESS_DENIED")?
        .ok_or("NOT_FOUND")?;
    let address = record.address;
    let home = record.access == "home";
    let disabled = flag(peer, "disabled", false).map_err(|_| "NOT_CONFIGURED")?;
    let after = count.saturating_sub(usize::from(!disabled));
    if after == 0 {
        return Err("ACCESS_DENIED");
    }
    let mut edits = Target {
        interface,
        id,
        address,
        home,
    }
    .policy(&server, true)?;
    edits.push(("delete", format!("network.{id}")));
    if home {
        // Never assign a guest an address previously trusted by LAN devices,
        // custom routes or established conntrack entries.
        edits.push((
            "add_list",
            format!("network.{interface}.profile_retired={address}"),
        ));
    }
    stage.prepare(&edits)?;
    stage.publish(|old| reload::activate(vault, interface, if old { count } else { after }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_have_one_line_and_are_unique_including_manual_peers() {
        assert_eq!(
            label("  Дом 4.1-Мой_телефон  ", &[]),
            Ok("Дом 4.1-Мой_телефон")
        );
        assert_eq!(
            label("дом", &[json!({"description":"ДОМ "})]),
            Err("NAME_TAKEN")
        );
        for invalid in ["", " .-", "two\nlines", "a=b", "../secret", &"Я".repeat(49)] {
            assert_eq!(label(invalid, &[]), Err("INVALID_NAME"));
        }
    }
}
