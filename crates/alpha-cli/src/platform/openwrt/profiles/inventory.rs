//! Export only display fields for peers issued by this server. Never expose UCI
//! sections, file names, transport secrets, or a way to retrieve a profile.

use super::{json, prefixes, ubus, IpNet, Ipv4Net, Result, Server, Value};
use crate::platform::openwrt::settings::{flag, text};

pub(super) const OWNER: &str = "alpha_profiles_v1";

#[derive(serde::Serialize)]
pub(super) struct Client<'a> {
    id: &'a str,
    name: &'a str,
    transport: &'a str,
    pub(super) address: std::net::Ipv4Addr,
    pub(super) access: &'a str,
}

pub(super) fn managed(peer: &Value) -> Result<Option<Client<'_>>> {
    if peer["managed_by"] != OWNER {
        return Ok(None);
    }
    let id = text(peer, ".name")
        .filter(|id| {
            id.strip_prefix("ap").is_some_and(|hex| {
                hex.len() == 16
                    && hex
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            })
        })
        .ok_or("invalid managed section")?;
    let transport = text(peer, "profile_transport")
        .filter(|v| matches!(*v, "https" | "auto" | "udp"))
        .ok_or("unknown transport")?;
    let access = text(peer, "profile_access")
        .filter(|v| matches!(*v, "home" | "internet"))
        .ok_or("unknown access")?;
    let name = text(peer, "description").ok_or("missing client name")?;
    let addresses = prefixes(peer, "allowed_ips")?;
    let [IpNet::V4(net)] = addresses.as_slice() else {
        return Err("expected one managed IPv4 address".into());
    };
    if net.prefix_len() != 32 || peer[".anonymous"] != false {
        return Err("expected a named client with a single host route".into());
    }
    Ok(Some(Client {
        id,
        name,
        transport,
        address: net.addr(),
        access,
    }))
}

impl Server {
    fn summary(&self, interface: &str) -> Result<Value> {
        let udp = text(&self.settings, "endpoint").is_some();
        let https = flag(&self.interface, "tls", false)?
            && text(&self.settings, "https_endpoint").is_some();
        let mut transports = Vec::new();
        if https {
            transports.push("https");
            if udp {
                transports.push("auto");
            }
        }
        if udp {
            transports.push("udp");
        }
        let lan = text(&self.settings, "lan_subnet")
            .and_then(|s| s.parse::<Ipv4Net>().ok())
            .filter(|net| {
                net.addr() == net.network()
                    && net.network().is_private()
                    && net.broadcast().is_private()
            })
            .filter(|_| text(&self.settings, "lan_zone").is_some())
            .map(|net| net.to_string())
            .unwrap_or_default();
        let clients = self
            .peers
            .iter()
            .filter_map(|p| managed(p).transpose())
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({
            "interface":interface, "transports":transports, "clients":clients, "lan":lan
        }))
    }
}

pub(in crate::platform::openwrt) fn list() -> Result<Value> {
    let mut servers = Vec::new();
    if std::path::Path::new("/etc/config/alpha_profiles").try_exists()? {
        let data = ubus("uci", "get", &json!({"config":"alpha_profiles"}))?;
        for (name, row) in data["values"].as_object().ok_or("missing settings")? {
            if row[".type"] == "server" && row[".anonymous"] == false {
                servers.push(Server::load(name)?.summary(name)?);
            }
        }
    }
    Ok(json!({"servers":servers}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> Value {
        json!({
            ".name":"ap0123456789abcdef", ".anonymous":false,
            "managed_by":OWNER, "description":"Гость 1", "allowed_ips":["10.7.0.2/32"],
            "profile_access":"internet", "profile_transport":"https",
            "public_key":"not-for-display", "psk_id":"not-for-display"
        })
    }

    #[test]
    fn inventory_has_no_manual_peers_or_key_material() {
        let mut manual = peer();
        manual["managed_by"] = Value::Null;
        let mut server = Server {
            settings: json!({"endpoint":"192.0.2.1:42","https_endpoint":"router.test:443",
                "lan_zone":"lan","lan_subnet":"192.168.1.0/24","ca_file":"not-for-display"}),
            interface: json!({"tls":"1","key_id":"not-for-display"}),
            peers: vec![peer(), manual],
        };
        assert_eq!(
            server.summary("test").unwrap(),
            json!({
                "interface":"test", "transports":["https","auto","udp"], "lan":"192.168.1.0/24",
                "clients":[{"id":"ap0123456789abcdef","name":"Гость 1","address":"10.7.0.2",
                    "transport":"https","access":"internet"}]
            })
        );
        server.interface["tls"] = json!("0");
        server.settings["lan_subnet"] = json!("0.0.0.0/0");
        let view = server.summary("test").unwrap();
        assert_eq!(view["transports"], json!(["udp"]));
        assert_eq!(view["lan"], "");
    }

    #[test]
    fn malformed_ownership_and_non_host_routes_are_rejected() {
        for (key, invalid) in [
            (".name", json!("ap../lan")),
            (".anonymous", json!(true)),
            ("allowed_ips", json!(["10.7.0.2/31"])),
            ("allowed_ips", json!(["10.7.0.2", "10.7.0.3"])),
            ("profile_access", json!("admin")),
            ("profile_transport", json!("other")),
        ] {
            let mut row = peer();
            row[key] = invalid;
            assert!(managed(&row).is_err());
        }
    }
}
