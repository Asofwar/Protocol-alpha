//! Both sides are responders. Only the two configured initiators may establish
//! sessions, and neither side learns an address from the other one.

use alpha_cli::{
    config::Config,
    keys::{
        parse_pq_public_key_b64, parse_public_key_b64, read_pq_private_key_file,
        read_private_key_file, read_psk_file,
    },
    transport::https::{server_tls_config, ws_path, HttpsServerSettings},
};
use alpha_core::{Endpoint, EndpointConfig, EndpointRole, PeerConfig, PeerId, PqPublicKey};
use subtle::ConstantTimeEq;

use super::Error;

struct Leg {
    endpoint: EndpointConfig,
    peer: PeerConfig,
    peer_pq: Option<PqPublicKey>,
}

impl Leg {
    fn load(config: &Config) -> Result<Self, Error> {
        let [peer] = config.peers.as_slice() else {
            return Err("each bridge leg requires one peer".into());
        };
        let local = &config.interface;
        let mut endpoint = EndpointConfig::new(
            EndpointRole::Responder,
            read_private_key_file(&local.private_key_file)?,
        );
        endpoint.local_pq = local
            .pq_private_key_file
            .as_deref()
            .map(read_pq_private_key_file)
            .transpose()?;
        endpoint.tun_mtu = local.effective_mtu();
        endpoint.padding_mode = local.effective_padding();
        Ok(Self {
            endpoint,
            peer: PeerConfig {
                public_key: parse_public_key_b64(&peer.public_key)?,
                psk: peer.psk_file.as_deref().map(read_psk_file).transpose()?,
                endpoint: None,
                keepalive_secs: peer.keepalive,
            },
            peer_pq: peer
                .pq_public_key
                .as_deref()
                .map(parse_pq_public_key_b64)
                .transpose()?,
        })
    }

    fn into_endpoint(self) -> Endpoint {
        let mut endpoint = Endpoint::new(self.endpoint, vec![self.peer]);
        // SPEC §4.7.4: configured ML-KEM peers must never fall back to v0.1.
        endpoint.set_peer_pq_public_key(PeerId(0), self.peer_pq);
        endpoint
    }
}

// Comparing paths alone misses hard links and copies of a private key.
fn separate(a: &Leg, b: &Leg) -> bool {
    let server_a = a.endpoint.local_static.public_bytes();
    let server_b = b.endpoint.local_static.public_bytes();
    let mut keys: Vec<&[u8]> = vec![&server_a, &server_b, &a.peer.public_key, &b.peer.public_key];
    for leg in [a, b] {
        if let Some(local) = &leg.endpoint.local_pq {
            keys.push(local.public_key().as_bytes());
        }
        if let Some(remote) = &leg.peer_pq {
            keys.push(remote.as_bytes());
        }
    }
    while let Some(key) = keys.pop() {
        if keys.iter().any(|other| bool::from(key.ct_eq(other))) {
            return false;
        }
    }
    true
}

pub(super) fn responders(
    udp: &Config,
    https: &Config,
) -> Result<(Endpoint, Endpoint, HttpsServerSettings), Error> {
    let a = Leg::load(udp)?;
    let b = Leg::load(https)?;
    if !separate(&a, &b) {
        return Err("each bridge participant needs distinct static keys".into());
    }
    let listener = https.https.as_ref().ok_or("missing HTTPS listener")?;
    let settings = HttpsServerSettings {
        listen: listener.effective_listen(),
        tls: server_tls_config(&listener.cert_file, &listener.key_file)?,
        ws_path: listener
            .path
            .clone()
            .unwrap_or_else(|| ws_path(&b.endpoint.local_static.public_bytes())),
        site_dir: listener.site_dir.clone(),
        http2: listener.effective_http2(),
        tcp_bbr: listener.tcp_bbr,
    };
    Ok((a.into_endpoint(), b.into_endpoint(), settings))
}

#[cfg(test)]
mod tests;
