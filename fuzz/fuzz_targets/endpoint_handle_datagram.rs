#![no_main]

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::X25519_KEY_LEN;
use alpha_core::endpoint::{Endpoint, EndpointConfig, EndpointRole, PeerConfig};
use alpha_core::{StaticKeyPair, Tai64n};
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

fuzz_target!(|data: &[u8]| {
    let server_static = StaticKeyPair::from_secret_bytes([0x22u8; X25519_KEY_LEN]);
    let client_static = StaticKeyPair::from_secret_bytes([0x11u8; X25519_KEY_LEN]);
    let mut endpoint = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: client_static.public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );
    let src: SocketAddr = "192.0.2.1:12345".parse().expect("valid address");
    let unix_now = Tai64n::from_unix(1_700_000_000, 0).expect("valid timestamp");
    let mut rng = ZeroRng;
    let _ = endpoint.handle_datagram(Duration::from_secs(0), unix_now, src, data, &mut rng);
});
