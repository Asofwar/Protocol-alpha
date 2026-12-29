//! Linux link profiles. Each lane has its own identity and ordinary handshake
//! (SPEC §§4, 12.4.2). Only the routes and the TUN are shared.

use std::path::PathBuf;

use alpha_cli::transport::{https_client::HttpsFraming, select::TransportMode};
use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerConfig};
use alpha_core::{PqPublicKey, PqStaticKeyPair, StaticKeyPair};
use subtle::ConstantTimeEq;

use crate::config::{load_and_check_config, peer_pq_public_keys, Config, PeerFileConfig};
use crate::keys::{
    parse_pq_public_key_b64, parse_public_key_b64, read_pq_private_key_file, read_private_key_file,
    read_psk_file,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, Copy, clap::ValueEnum, PartialEq, Eq)]
pub(super) enum Mode {
    Standard,
    Balanced,
    Performance,
    Adaptive,
}

#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Parallel HTTP/2 link (experimental): one, two, four or adaptive lanes.
    #[arg(long, value_enum, default_value = "standard")]
    channels: Mode,
    /// Additional client profile on this link. Repeat once per extra lane.
    #[arg(long, value_name = "FILE")]
    channel: Vec<PathBuf>,
}

pub(crate) struct Group {
    pub(super) primary: Identity,
    pub(super) extra: Vec<Endpoint>,
    pub(super) mode: Mode,
}

pub(super) struct Identity {
    pub(super) key: StaticKeyPair,
    pub(super) pq: Option<PqStaticKeyPair>,
}

impl Identity {
    pub(super) fn read(config: &Config) -> Result<Self> {
        Ok(Self {
            key: read_private_key_file(&config.interface.private_key_file)?,
            pq: config
                .interface
                .pq_private_key_file
                .as_deref()
                .map(read_pq_private_key_file)
                .transpose()?,
        })
    }

    fn public(&self) -> Public {
        Public(
            self.key.public_bytes(),
            self.pq.as_ref().map(|k| k.public_key().clone()),
        )
    }

    fn client(self, config: &Config) -> Result<Endpoint> {
        let peer = target(config)?;
        let mut settings = EndpointConfig::new(EndpointRole::Initiator, self.key);
        settings.local_pq = self.pq;
        settings.padding_mode = config.interface.effective_padding();
        settings.tun_mtu = config.interface.effective_mtu();
        let peer = PeerConfig {
            public_key: parse_public_key_b64(&peer.public_key)?,
            psk: peer.psk_file.as_deref().map(read_psk_file).transpose()?,
            endpoint: None,
            keepalive_secs: peer.keepalive,
        };
        let mut endpoint = Endpoint::new(settings, vec![peer]);
        alpha_cli::client::apply_peer_pq_keys(&mut endpoint, peer_pq_public_keys(config)?);
        Ok(endpoint)
    }
}

struct Public([u8; 32], Option<PqPublicKey>);

impl Public {
    fn peer(peer: &PeerFileConfig) -> Result<Self> {
        Ok(Self(
            parse_public_key_b64(&peer.public_key)?,
            peer.pq_public_key
                .as_deref()
                .map(parse_pq_public_key_b64)
                .transpose()?,
        ))
    }

    fn same_pq(&self, other: &Self) -> bool {
        matches!((&self.1, &other.1), (Some(a), Some(b)) if bool::from(a.as_bytes().ct_eq(b.as_bytes())))
    }

    // Check the public identities themselves, including aliases of a key file.
    fn register(self, seen: &mut Vec<Self>) -> Result<()> {
        for other in seen.iter() {
            if self.1.is_some() != other.1.is_some() {
                return Err("all channels must use the same handshake version".into());
            }
            if bool::from(self.0.ct_eq(&other.0)) || self.same_pq(other) {
                return Err("channels need distinct identities".into());
            }
        }
        seen.push(self);
        Ok(())
    }
}

fn same_routes(a: &PeerFileConfig, b: &PeerFileConfig) -> bool {
    a.allowed_ips == b.allowed_ips
        && a.psk_file.is_some() == b.psk_file.is_some()
        && a.effective_keepalive() == b.effective_keepalive()
}

fn same_value(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => bool::from(a.as_bytes().ct_eq(b.as_bytes())),
        (None, None) => true,
        _ => false,
    }
}

fn target(config: &Config) -> Result<&PeerFileConfig> {
    if let [peer] = config.peers.as_slice() {
        if config.interface.listen_port.is_none()
            && peer.effective_transport() == TransportMode::Https
            && peer.effective_https_framing() == HttpsFraming::H2
        {
            return Ok(peer);
        }
    }
    Err("each channel requires one HTTPS peer with https_framing = \"h2\"".into())
}

impl Mode {
    // sync_channel(0) is a rendezvous. Keep each lane buffered even if
    // the shared receive budget is smaller than the number of lanes.
    pub(super) fn receive_depth(self, budget: usize) -> usize {
        (budget / self.count()).max(1)
    }

    pub(super) fn count(self) -> usize {
        match self {
            Mode::Standard => 1,
            Mode::Balanced => 2,
            Mode::Performance | Mode::Adaptive => 4,
        }
    }
}

impl Options {
    pub(crate) fn count(&self) -> usize {
        self.channels.count()
    }

    pub(crate) fn validate(&self, config: &Config) -> Result<Option<Group>> {
        let count = self.count();
        if count == 1 {
            if self.channel.is_empty() {
                return Ok(None);
            }
            return Err("--channel requires a parallel --channels mode".into());
        }
        // Keep the identities we checked, never reopen those key files at startup.
        let mut group = Group {
            primary: Identity::read(config)?,
            extra: Vec::new(),
            mode: self.channels,
        };
        let mut seen = vec![group.primary.public()];
        if config.interface.listen_port.is_some() {
            if !self.channel.is_empty()
                || config.peers.len() != count
                || !config.https.as_ref().is_some_and(|h| h.effective_http2())
            {
                return Err(
                    format!("this mode requires one HTTP/2 listener and {count} peers").into(),
                );
            }
            let first = config.peers.first().ok_or("no channel peers")?;
            for peer in &config.peers {
                if !same_routes(first, peer) || peer.endpoint.is_some() || peer.transport.is_some()
                {
                    return Err("channel peers must share the same link settings".into());
                }
                Public::peer(peer)?.register(&mut seen)?;
            }
            return Ok(Some(group));
        }

        if self.channel.len() != count - 1 {
            return Err(format!("this mode requires {count} client profiles").into());
        }
        let first = target(config)?;
        Public::peer(first)?.register(&mut seen)?;
        for path in &self.channel {
            let extra = load_and_check_config(path)?;
            let peer = target(&extra)?;
            let a = &config.interface;
            let b = &extra.interface;
            if a.address != b.address
                || a.effective_mtu() != b.effective_mtu()
                || a.effective_padding() != b.effective_padding()
                || !same_routes(first, peer)
                || first.https_endpoint != peer.https_endpoint
                || first.https_ca_file != peer.https_ca_file
                || !same_value(first.https_ca_der.as_deref(), peer.https_ca_der.as_deref())
                || !same_value(first.https_path.as_deref(), peer.https_path.as_deref())
                || !same_value(Some(&first.public_key), Some(&peer.public_key))
                || !same_value(
                    first.pq_public_key.as_deref(),
                    peer.pq_public_key.as_deref(),
                )
            {
                return Err("channel profiles must use the same server and link settings".into());
            }
            let identity = Identity::read(&extra)?;
            identity.public().register(&mut seen)?;
            group.extra.push(identity.client(&extra)?);
        }
        Ok(Some(group))
    }
}

#[cfg(test)]
mod tests {
    use super::Mode;

    #[test]
    fn receive_depth_keeps_each_lane_buffered() {
        for (mode, lanes) in [
            (Mode::Standard, 1),
            (Mode::Balanced, 2),
            (Mode::Performance, 4),
            (Mode::Adaptive, 4),
        ] {
            assert_eq!(mode.receive_depth(1), 1);
            assert_eq!(mode.receive_depth(lanes), 1);
            assert_eq!(mode.receive_depth(256), 256 / lanes);
            assert_eq!(mode.receive_depth(4096), 4096 / lanes);
        }
    }
}
