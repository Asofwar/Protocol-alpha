//! Allocate an IPv4 address from an explicitly configured server pool.
//! A preview does not modify the router or reserve the address.

use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};

use super::{enroll, json, linux, settings::prefixes, ubus, Result, Value, Vault};

mod access;
mod inventory;
mod manage;
use crate::platform::qr;
mod reload;
mod stage;
pub(super) use inventory::list;
pub(super) use manage::{issue, revoke};

// Stream both representations directly to rpcd. The caller receives
// exactly one response even when qrencode is unavailable or the TOML
// exceeds the QR capacity.
pub(super) fn reply(delivery: manage::Delivery) -> Result<()> {
    #[derive(serde::Serialize)]
    struct Response {
        #[serde(flatten)]
        delivery: manage::Delivery,
        qr: Option<zeroize::Zeroizing<String>>,
        size: usize,
    }

    let (qr, size) = match qr::encode("/usr/bin/qrencode", &delivery.profile) {
        Some((data, size)) => (Some(data), size),
        None => (None, 0),
    };
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &Response { delivery, qr, size })?;
    writeln!(out)?;
    Ok(())
}

struct Server {
    settings: Value,
    interface: Value,
    peers: Vec<Value>,
}

fn section(config: &str, name: &str) -> Result<Value> {
    let mut response = ubus("uci", "get", &json!({"config":config, "section":name}))?;
    Ok(response["values"].take())
}

impl Server {
    fn load(name: &str) -> Result<Self> {
        linux::validate_ifname(name)?;
        let settings = section("alpha_profiles", name)?;
        let interface = section("network", name)?;
        if settings[".type"] != "server"
            || interface["proto"] != "alpha"
            || interface["role"] != "server"
        {
            return Err("profile issuance is not configured for this server".into());
        }
        let kind = format!("alpha_{name}");
        let all = ubus("uci", "get", &json!({"config":"network", "type":kind}))?;
        let peers = all["values"]
            .as_object()
            .ok_or("cannot enumerate server peers")?
            .values()
            .filter(|peer| peer[".type"] == kind)
            .cloned()
            .collect();
        Ok(Self {
            settings,
            interface,
            peers,
        })
    }

    fn next_ip(&self) -> Result<Ipv4Addr> {
        self.available()?
            .ok_or_else(|| "no free client address".into())
    }

    fn available(&self) -> Result<Option<Ipv4Addr>> {
        let pool = self.settings["pool"]
            .as_str()
            .ok_or("missing pool")?
            .parse::<Ipv4Net>()?;
        let local = prefixes(&self.interface, "addresses")?;
        if !(16..=30).contains(&pool.prefix_len())
            || pool.addr() != pool.network()
            || !local.iter().any(|net| net.contains(&IpNet::V4(pool)))
        {
            return Err("expected an IPv4 pool inside the server network (/16 to /30)".into());
        }
        // Never use a disabled client's address or install a more specific
        // route inside a peer's subnet. An invalid entry stops issuance.
        let mut busy = Vec::new();
        if self.settings.get("reserve").is_some() {
            busy.extend(prefixes(&self.settings, "reserve")?);
        }
        if self.interface.get("profile_retired").is_some() {
            busy.extend(prefixes(&self.interface, "profile_retired")?);
        }
        for peer in &self.peers {
            busy.extend(prefixes(peer, "allowed_ips")?);
        }
        Ok(pool.hosts().find(|a| {
            let ip = IpAddr::V4(*a);
            !local.iter().any(|net| net.addr() == ip) && !busy.iter().any(|net| net.contains(&ip))
        }))
    }
}

fn next_id() -> String {
    use rand_core::{OsRng, RngCore};
    format!("ap{:016x}", OsRng.next_u64())
}

pub(super) fn check_access(name: &str, home: bool) -> Result<()> {
    linux::validate_ifname(name)?;
    let stage = stage::Stage::begin()?;
    let server = Server::load(name)?;
    let address = server.next_ip()?;
    let rules = ubus("uci", "get", &json!({"config":"firewall"}))?;
    let changes = access::plan(
        &server.settings,
        &rules["values"],
        name,
        &next_id(),
        address,
        home,
        false,
    )?;
    stage.prepare(&changes)?;
    println!("firewall OK ({address}, {} planned changes)", changes.len());
    Ok(())
}

pub(super) fn prepare(vault: &Vault<'_>, name: &str, transport: &str) -> Result<()> {
    let server = Server::load(name)?;
    if io::stdout().is_terminal() {
        return Err("redirect the private profile to a protected file".into());
    }
    let address = server.next_ip()?;
    let issued = enroll::issue(
        vault,
        &server.interface,
        &server.settings,
        address,
        transport,
    )
    .map_err(|_| "invalid server or client settings")?;
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &issued)?;
    writeln!(out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Server {
        Server {
            settings: json!({"pool":"10.7.0.0/28","reserve":["10.7.0.7"]}),
            interface: json!({"addresses":["10.7.0.1/24","10.7.0.5/32","fd07::1/64"]}),
            peers: vec![
                json!({"allowed_ips":["10.7.0.2/31","fd07::2/128"]}),
                json!({"disabled":"1","allowed_ips":"10.7.0.4"}),
            ],
        }
    }

    #[test]
    fn allocation_reserves_disabled_peers_subnets_and_router_addresses() {
        let mut server = home();
        assert_eq!(server.next_ip().unwrap().to_string(), "10.7.0.6");
        server.peers.push(json!({"allowed_ips":["10.7.0.6/32"]}));
        assert_eq!(server.next_ip().unwrap().to_string(), "10.7.0.8");
        server.interface["profile_retired"] = json!(["10.7.0.8"]);
        assert_eq!(server.next_ip().unwrap().to_string(), "10.7.0.9");
        server.settings["pool"] = json!("10.7.0.0/29");
        assert!(server.next_ip().is_err());
    }

    #[test]
    fn malformed_ranges_and_unknown_reservations_do_not_free_an_address() {
        let mut server = home();
        for bad in [
            "10.8.0.0/24",
            "10.7.0.0/23",
            "10.7.0.0/31",
            "0.0.0.0/0",
            "bad",
        ] {
            server.settings["pool"] = json!(bad);
            assert!(server.next_ip().is_err());
        }
        let mut server = home();
        server
            .peers
            .push(json!({"disabled":"1","allowed_ips":"typo"}));
        assert!(server.next_ip().is_err());
    }
}
