#![no_main]
//! Feeds correctly wrapped but otherwise arbitrary `Init2` and `Resp2`
//! parts to post-quantum endpoints, so the fuzzer reaches part assembly
//! and the v0.2 handshake parsers behind the obfuscation wrapper
//! (`SPEC.md` §4.7, §6.2.1, §6.5).

use std::time::Duration;

use alpha_core::constants::{INIT2_LEN, RESP2_LEN, X25519_KEY_LEN};
use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId};
use alpha_core::obfs::{derive_obfs_key, wrap_init2, wrap_resp2};
use alpha_core::{PqSeed, PqStaticKeyPair, StaticKeyPair, Tai64n};
use libfuzzer_sys::fuzz_target;
use rand_core::{CryptoRng, RngCore};

struct ZeroRng;

impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroRng {}

fn config(role: EndpointRole, x25519: u8, pq: u8) -> EndpointConfig {
    let mut config = EndpointConfig::new(
        role,
        StaticKeyPair::from_secret_bytes([x25519; X25519_KEY_LEN]),
    );
    config.local_pq = Some(PqStaticKeyPair::from_seed(&PqSeed::from_bytes([pq; 64])));
    config
}

fn peer(x25519: u8, endpoint: Option<PeerAddr>) -> PeerConfig {
    PeerConfig {
        public_key: StaticKeyPair::from_secret_bytes([x25519; X25519_KEY_LEN]).public_bytes(),
        psk: None,
        endpoint,
        keepalive_secs: None,
    }
}

/// Copies `data` into a fixed-size message, zero-padded or truncated.
fn message<const N: usize>(data: &[u8]) -> [u8; N] {
    let mut msg = [0u8; N];
    let n = data.len().min(N);
    msg[..n].copy_from_slice(&data[..n]);
    msg
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let c_addr = PeerAddr::Udp("192.0.2.1:12345".parse().expect("valid address"));
    let s_addr = PeerAddr::Udp("203.0.113.1:51820".parse().expect("valid address"));
    let server_pub = StaticKeyPair::from_secret_bytes([0x22; X25519_KEY_LEN]).public_bytes();
    let obfs = derive_obfs_key(&server_pub);
    let server_pq = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x44; 64]));
    let client_pq = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x33; 64]));
    let now = Duration::from_secs(0);
    let unix_now = Tai64n::from_unix(1_700_000_000, 0).expect("valid timestamp");
    let mut rng = ZeroRng;

    let mut parts: Vec<Vec<u8>>;
    let mut endpoint = if mode & 1 == 0 {
        // Responder: arbitrary Init2 content, assembled from its parts.
        let mut server = Endpoint::new(
            config(EndpointRole::Responder, 0x22, 0x44),
            vec![peer(0x11, None)],
        );
        server.set_peer_pq_public_key(PeerId(0), Some(client_pq.public_key().clone()));
        let Ok(wrapped) = wrap_init2(&obfs, &message::<INIT2_LEN>(body), &mut rng) else {
            return;
        };
        parts = Vec::from(wrapped);
        server
    } else {
        // Initiator with a pending v0.2 handshake (local index 0 from the
        // zero RNG): arbitrary Resp2 content addressed to it.
        let mut client = Endpoint::new(
            config(EndpointRole::Initiator, 0x11, 0x33),
            vec![peer(0x22, Some(s_addr))],
        );
        client.set_peer_pq_public_key(PeerId(0), Some(server_pq.public_key().clone()));
        let _ = client.send_ip_packet(now, unix_now, PeerId(0), b"x", &mut rng);
        let mut msg = message::<RESP2_LEN>(body);
        if mode & 2 == 0 {
            msg[4..8].copy_from_slice(&0u32.to_le_bytes());
        }
        let Ok(wrapped) = wrap_resp2(&obfs, &msg, &mut rng) else {
            return;
        };
        parts = Vec::from(wrapped);
        client
    };

    // Delivery order: in order, reversed, or with a duplicate.
    if mode & 4 != 0 {
        parts.reverse();
    }
    if mode & 8 != 0 {
        let first = parts[0].clone();
        parts.insert(1, first);
    }
    let from = if mode & 1 == 0 { c_addr } else { s_addr };
    for part in &parts {
        let _ = endpoint.handle_datagram(now, unix_now, from, part, &mut rng);
    }
});
