//! Address-stable access lists. The installed Linux listener and router
//! integrations own separate local control channels. No reload on "alpha up".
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
    config::{load_and_check_config, Config, HttpsFileConfig, InterfaceConfig},
    keys::{parse_pq_public_key_b64, parse_public_key_b64},
};
use alpha_core::endpoint::ResponderPeer;
use ipnet::IpNet;

const CONFIG: &str = "/etc/alpha-console/pa-users.toml";
const SOCKET: &str = "/run/alpha-network/clients.sock";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Registry = (Vec<Option<ResponderPeer>>, Vec<usize>);

pub(crate) fn run() -> Result<()> {
    let config = load_and_check_config(Path::new(CONFIG))?;
    let pool = Pool::new(&config)?;
    run_up(config, "pa-users", Network::Managed(pool))
}

// The routing table is immutable. Packet workers may hold a PeerId across
// a reload, so a slot must always map to the same /32 and /128.
#[derive(Clone)]
pub(super) struct Pool {
    interface: Box<InterfaceConfig>,
    https: Option<HttpsFileConfig>,
    routes: Vec<Vec<IpNet>>,
}

impl Pool {
    fn new(cfg: &Config) -> Result<Self> {
        cfg.interface.listen_port.ok_or("missing listener")?;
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
            interface: Box::new(cfg.interface.clone()),
            https: cfg.https.clone(),
            routes,
        })
    }

    pub(super) fn routes(&self) -> Vec<Vec<IpNet>> {
        self.routes.clone()
    }

    pub(super) fn slots(&self, cfg: &Config) -> Result<Vec<Option<ResponderPeer>>> {
        self.registry(cfg, None).map(|(slots, _)| slots)
    }

    fn registry(&self, cfg: &Config, keepalive: Option<u64>) -> Result<Registry> {
        if cfg.interface != *self.interface
            || cfg.interface.pq_private_key_file.is_none()
            || cfg.https != self.https
        {
            return Err("only the peer list may change".into());
        }
        let mut slots: Vec<_> = std::iter::repeat_with(|| None)
            .take(self.routes.len())
            .collect();
        let mut order = Vec::with_capacity(cfg.peers.len());
        for peer in &cfg.peers {
            if peer.endpoint.is_some()
                || peer.https_endpoint.is_some()
                || (peer.keepalive.is_some() && peer.keepalive != keepalive)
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
            order.push(index);
            *slot = Some(ResponderPeer {
                public_key: parse_public_key_b64(&peer.public_key)?,
                pq_public_key: parse_pq_public_key_b64(
                    peer.pq_public_key.as_deref().ok_or("missing ML-KEM key")?,
                )?,
            });
        }
        Ok((slots, order))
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
#[cfg(any(feature = "keenetic", feature = "openwrt"))]
impl Pool {
    // Preserve every initial PeerId. Reserve only host routes, never shadow a
    // manual subnet. Bound the number of future addresses even on a /8.
    pub(super) fn router(cfg: &Config, range: ipnet::Ipv4Net) -> Option<Self> {
        cfg.interface.listen_port?;
        if !cfg
            .interface
            .address
            .iter()
            .any(|a| a.contains(&IpNet::V4(range)))
        {
            return None;
        }
        let mut used = std::collections::HashSet::new();
        for addr in &cfg.interface.address {
            used.insert(addr.addr());
        }
        let mut routes = Vec::new();
        for peer in &cfg.peers {
            if peer.allowed_ips.is_empty()
                || peer
                    .allowed_ips
                    .iter()
                    .any(|net| *net != IpNet::from(net.addr()) || !used.insert(net.addr()))
            {
                return None;
            }
            routes.push(peer.allowed_ips.clone());
        }
        routes.extend(
            range
                .hosts()
                .map(IpAddr::V4)
                .filter(|addr| !used.contains(addr))
                .take(256)
                .map(|addr| vec![IpNet::from(addr)]),
        );
        let pool = Self {
            interface: Box::new(cfg.interface.clone()),
            https: cfg.https.clone(),
            routes,
        };
        pool.router_slots(cfg).ok()?;
        Some(pool)
    }

    // Do not allocate timers, queues or peer state for unused tail addresses.
    pub(super) fn router_slots(&self, cfg: &Config) -> Result<Registry> {
        let (mut slots, order) = self.registry(cfg, Some(alpha_core::constants::KEEPALIVE_SECS))?;
        slots.truncate(order.iter().max().map_or(0, |i| i + 1));
        Ok((slots, order))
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

    #[cfg(any(feature = "keenetic", feature = "openwrt"))]
    #[test]
    fn router_reuses_routes_not_list_positions() {
        let mut cfg = config();
        cfg.interface.address.truncate(1);
        cfg.peers[0].allowed_ips.truncate(1);
        let mut extra = config().peers.remove(0);
        extra.allowed_ips = vec!["10.84.0.2/32".parse().unwrap()];
        cfg.peers.push(extra);
        let pool = Pool::router(&cfg, "10.84.0.0/24".parse().unwrap()).unwrap();
        assert_eq!(pool.routes().len(), 253);
        let first = cfg.peers.remove(0);
        let (slots, order) = pool.router_slots(&cfg).unwrap();
        assert!(slots[0].is_none() && slots[1].is_some());
        assert_eq!(order, [1]);
        cfg.peers.push(first);
        let (_, order) = pool.router_slots(&cfg).unwrap();
        assert_eq!(order, [1, 0]);
        cfg.peers[0].allowed_ips = vec!["10.84.0.3/32".parse().unwrap()];
        let (slots, order) = pool.router_slots(&cfg).unwrap();
        assert_eq!(order, [2, 0]);
        assert_eq!(slots.len(), 3);
        cfg.peers[0].keepalive = Some(9);
        assert!(pool.router_slots(&cfg).is_err());
        cfg.peers.clear();
        assert!(pool.router_slots(&cfg).unwrap().0.is_empty());
        cfg.interface.mtu = Some(1200);
        assert!(pool.router_slots(&cfg).is_err());
    }

    #[cfg(any(feature = "keenetic", feature = "openwrt"))]
    #[test]
    fn router_does_not_override_subnets_or_allocate_a_large_network() {
        let mut cfg = config();
        cfg.interface.address = vec!["10.84.0.1/8".parse().unwrap()];
        let range = "10.0.0.0/8".parse().unwrap();
        let pool = Pool::router(&cfg, range).unwrap();
        assert!(pool.routes().len() <= 257);
        cfg.peers[0].allowed_ips = vec!["10.0.0.0/24".parse().unwrap()];
        assert!(Pool::router(&cfg, range).is_none());
        cfg.peers[0].allowed_ips = vec!["10.84.0.2/32".parse().unwrap()];
        cfg.peers[0].pq_public_key = None;
        assert!(Pool::router(&cfg, range).is_none());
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
