//! Local reload for the installed client listener only. No listener, file
//! watcher or peer reload on a normal "alpha up" or netifd tunnel.
use std::{
    fs::{self, Permissions},
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    sync::Arc,
    thread,
};

use super::{
    dataplane::Shared,
    linux::{run_up, Network},
};
use crate::{
    config::{load_and_check_config, Config, HttpsFileConfig},
    keys::{parse_pq_public_key_b64, parse_public_key_b64},
};
use alpha_core::endpoint::ResponderPeer;
use ipnet::IpNet;

const CONFIG: &str = "/etc/alpha-console/pa-users.toml";
const SOCKET: &str = "/run/alpha-network/clients.sock";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(crate) fn run() -> Result<()> {
    let config = load_and_check_config(Path::new(CONFIG))?;
    let pool = Pool::new(&config)?;
    run_up(config, "pa-users", Network::Managed(pool))
}

// The routing table is immutable. Packet workers may hold a PeerId across
// a reload, so a slot must always map to the same /32 and /128.
#[derive(Clone)]
pub(super) struct Pool {
    addresses: Vec<IpNet>,
    port: u16,
    https: Option<HttpsFileConfig>,
    routes: Vec<Vec<IpNet>>,
}

impl Pool {
    fn new(cfg: &Config) -> Result<Self> {
        let port = cfg.interface.listen_port.ok_or("missing listener")?;
        let [IpNet::V4(v4), IpNet::V6(v6)] = cfg.interface.address.as_slice() else {
            return Err("expected the managed IPv4 and IPv6 networks".into());
        };
        if v4.prefix_len() != 24
            || v6.prefix_len() != 80
            || !v4.addr().is_private()
            || !v6.addr().is_unique_local()
            || u32::from(v4.addr()) != u32::from(v4.network()) + 1
            || u128::from(v6.addr()) != u128::from(v6.network()) + 1
        {
            return Err("invalid client networks".into());
        }
        let routes = (2_u8..=254)
            .map(|slot| {
                let a = Ipv4Addr::from(u32::from(v4.network()) + u32::from(slot));
                let b = Ipv6Addr::from(u128::from(v6.network()) + u128::from(slot));
                vec![IpAddr::V4(a).into(), IpAddr::V6(b).into()]
            })
            .collect();
        Ok(Self {
            addresses: cfg.interface.address.clone(),
            port,
            https: cfg.https.clone(),
            routes,
        })
    }

    pub(super) fn routes(&self) -> Vec<Vec<IpNet>> {
        self.routes.clone()
    }

    pub(super) fn slots(&self, cfg: &Config) -> Result<Vec<Option<ResponderPeer>>> {
        if cfg.interface.address != self.addresses
            || cfg.interface.listen_port != Some(self.port)
            || cfg.interface.pq_private_key_file.is_none()
            || cfg.https != self.https
        {
            return Err("only the peer list may change".into());
        }
        let mut slots: Vec<_> = std::iter::repeat_with(|| None)
            .take(self.routes.len())
            .collect();
        for peer in &cfg.peers {
            if peer.endpoint.is_some()
                || peer.https_endpoint.is_some()
                || peer.keepalive.is_some()
                || peer.psk_file.is_some()
            {
                return Err("expected managed public credentials".into());
            }
            let index = self
                .routes
                .iter()
                .position(|r| *r == peer.allowed_ips)
                .ok_or("unknown address pair")?;
            let slot = slots.get_mut(index).ok_or("invalid slot")?;
            if slot.is_some() {
                return Err("duplicate client address".into());
            }
            *slot = Some(ResponderPeer {
                public_key: parse_public_key_b64(&peer.public_key)?,
                pq_public_key: parse_pq_public_key_b64(
                    peer.pq_public_key.as_deref().ok_or("missing ML-KEM key")?,
                )?,
            });
        }
        Ok(slots)
    }

    fn reload(&self, shared: &Shared) -> Result<()> {
        let config = load_and_check_config(Path::new(CONFIG))?;
        let slots = self.slots(&config)?;
        if !shared.replace_clients(slots) {
            return Err("rejected client registry".into());
        }
        Ok(())
    }

    // The agent only connects and reads an acknowledgement. The root-only
    // socket takes no path, arguments, keys or data from the connection.
    pub(super) fn listen(self, shared: Arc<Shared>) -> Result<()> {
        let path = Path::new(SOCKET);
        if path.try_exists()? {
            if !path.symlink_metadata()?.file_type().is_socket() {
                return Err("reserved reload path in use".into());
            }
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        thread::Builder::new()
            .name("alpha-clients".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { break };
                    let accepted = self.reload(&shared).is_ok();
                    if !accepted {
                        tracing::warn!("client registry reload rejected");
                    }
                    let _ = conn.write_all(&[u8::from(accepted)]);
                }
            })?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{
        derive_pq_public_key_b64, derive_public_key_b64, generate_pq_private_key_b64,
        generate_private_key_b64,
    };

    fn config() -> Config {
        let key = derive_public_key_b64(&generate_private_key_b64()).unwrap();
        let pq = derive_pq_public_key_b64(&generate_pq_private_key_b64()).unwrap();
        crate::config::parse_and_validate_config(&format!(
            r#"
            [interface]
            private_key_file="unused"
            pq_private_key_file="unused-pq"
            address=["10.84.0.1/24","fd61:6c70:6861:a54::1/80"]
            listen_port=51900
            [[peer]]
            public_key="{key}"
            pq_public_key="{pq}"
            allowed_ips=["10.84.0.4/32","fd61:6c70:6861:a54::4/128"]
        "#
        ))
        .unwrap()
    }

    #[test]
    fn sparse_addresses_are_stable_and_cannot_overlap() {
        let mut cfg = config();
        let pool = Pool::new(&cfg).unwrap();
        let slots = pool.slots(&cfg).unwrap();
        assert_eq!(slots.len(), 253);
        assert!(slots[2].is_some() && slots[0].is_none());
        cfg.peers.push(cfg.peers[0].clone());
        assert!(pool.slots(&cfg).is_err());
        cfg.peers.pop();
        cfg.peers[0].allowed_ips[0] = "10.84.0.3/32".parse().unwrap();
        assert!(pool.slots(&cfg).is_err());
        cfg.peers.clear();
        cfg.interface.listen_port = Some(51901);
        assert!(pool.slots(&cfg).is_err());
    }

    #[test]
    fn no_classic_fallback_or_subnet_override_on_reload() {
        let mut cfg = config();
        let pool = Pool::new(&cfg).unwrap();
        cfg.peers[0].pq_public_key = None;
        assert!(pool.slots(&cfg).is_err());
        cfg.interface.address[0] = "10.84.0.1/16".parse().unwrap();
        assert!(Pool::new(&cfg).is_err());
    }

    #[test]
    fn the_https_listener_stays_as_it_started() {
        let with = |section: &str| {
            let mut cfg = config();
            cfg.https = (!section.is_empty()).then(|| toml::from_str(section).unwrap());
            cfg
        };
        let one = "cert_file = \"/a.pem\"\nkey_file = \"/a.pem\"\n";
        let other = "cert_file = \"/b.pem\"\nkey_file = \"/b.pem\"\n";
        let pool = Pool::new(&with(one)).unwrap();
        assert!(pool.slots(&with(one)).is_ok());
        assert!(pool.slots(&with(other)).is_err());
        assert!(pool.slots(&with("")).is_err());
        let pool = Pool::new(&with("")).unwrap();
        assert!(pool.slots(&with("")).is_ok());
        assert!(pool.slots(&with(one)).is_err());
    }
}
