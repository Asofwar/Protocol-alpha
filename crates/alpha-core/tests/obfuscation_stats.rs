//! Statistical obfuscation and active-probing resistance tests (`ROADMAP.md` T-09).
//!
//! Runs in `cargo test` without root or networking:
//! - Chi-square uniformity test across every byte position of 10,000 encrypted
//!   and header-masked data packets.
//! - Handshake wrapper length distribution check across `Init` and `Resp`.
//! - Active probing test: 10,000 random UDP datagrams of varying lengths elicit
//!   zero `SendDatagram` responses from an `Endpoint` server.

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::{
    DATA_PACKET_OVERHEAD, INIT_LEN, KEY_LEN, MAX_HANDSHAKE_PAYLOAD, RESP_LEN,
};
use alpha_core::endpoint::{Action, Endpoint, EndpointConfig, EndpointRole, PeerConfig};
use alpha_core::obfs::{
    derive_obfs_key, wrap_handshake, MIN_WRAPPED_INIT_LEN, MIN_WRAPPED_RESP_LEN, MSG_TYPE_INIT,
    MSG_TYPE_RESP,
};
use alpha_core::{Session, SessionKey, StaticKeyPair, Tai64n};
use rand_core::{CryptoRng, RngCore};

/// Deterministic test-only PRNG (SplitMix64). Never used in production.
struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

/// Computes Pearson's chi-square statistic for 256 byte bins.
fn chi_square_256(counts: &[u64; 256], total: u64) -> f64 {
    let expected = total as f64 / 256.0;
    counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            (diff * diff) / expected
        })
        .sum()
}

#[test]
fn data_packet_bytes_pass_chi_square_uniformity() {
    const N: usize = 10_000;
    const CHECK_LEN: usize = DATA_PACKET_OVERHEAD; // 30 bytes (header + inner len + tag)

    let mut session = Session::new(
        0x0102_0304,
        0xA1A2_A3A4,
        SessionKey::from_bytes([0x11; KEY_LEN]),
        SessionKey::from_bytes([0x22; KEY_LEN]),
        SessionKey::from_bytes([0x33; KEY_LEN]),
        SessionKey::from_bytes([0x44; KEY_LEN]),
    );

    let mut histograms = vec![[0u64; 256]; CHECK_LEN];
    let mut wire = Vec::new();
    // Constant plaintext (worst case for fixed-position leakage).
    let payload = [0u8; 64];

    for _ in 0..N {
        session.encrypt_packet(&payload, 0, &mut wire).unwrap();
        for (pos, hist) in histograms.iter_mut().enumerate() {
            hist[usize::from(wire[pos])] += 1;
        }
    }

    // For df = 255, E[chi2] = 255, std ≈ 22.6.
    // A conservative threshold of 400 corresponds to p < 1e-8 (no false positives,
    // immediately catches any fixed or biased byte position).
    for (pos, hist) in histograms.iter().enumerate() {
        let distinct = hist.iter().filter(|&&c| c > 0).count();
        assert_eq!(
            distinct, 256,
            "byte position {pos} did not observe all 256 values"
        );
        let chi2 = chi_square_256(hist, N as u64);
        assert!(
            chi2 < 400.0,
            "byte position {pos} failed chi-square uniformity: chi2={chi2:.2}"
        );
    }
}

#[test]
fn handshake_wrapper_lengths_uniform_across_ranges() {
    let obfs = derive_obfs_key(&[0x77; KEY_LEN]);
    let mut rng = TestRng::new(0xCAFE_BABE_1234_5678);
    let init = [0u8; INIT_LEN];
    let resp = [0u8; RESP_LEN];

    let init_bins = MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_INIT_LEN + 1;
    let resp_bins = MAX_HANDSHAKE_PAYLOAD - MIN_WRAPPED_RESP_LEN + 1;
    let mut init_hist = vec![0usize; init_bins];
    let mut resp_hist = vec![0usize; resp_bins];

    for _ in 0..2_000 {
        let wi = wrap_handshake(&obfs, MSG_TYPE_INIT, &init, &mut rng).unwrap();
        init_hist[wi.len() - MIN_WRAPPED_INIT_LEN] += 1;

        let wr = wrap_handshake(&obfs, MSG_TYPE_RESP, &resp, &mut rng).unwrap();
        resp_hist[wr.len() - MIN_WRAPPED_RESP_LEN] += 1;
    }

    assert!(
        init_hist.iter().all(|&c| c > 0),
        "Init lengths must cover every value in [1339..=1400]"
    );
    assert!(
        resp_hist.iter().all(|&c| c > 0),
        "Resp lengths must cover every value in [1187..=1400]"
    );
}

#[test]
fn active_probing_10000_random_packets_elicit_zero_responses() {
    let mut rng = TestRng::new(0x9876_5432_10AB_CDEF);
    let server_static = StaticKeyPair::generate(&mut rng);
    let client_static = StaticKeyPair::generate(&mut rng);
    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        vec![PeerConfig {
            public_key: client_static.public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        }],
    );

    let probe_addr: SocketAddr = "198.51.100.42:40000".parse().unwrap();
    let now = Duration::from_secs(0);
    let unix_now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

    for i in 0..10_000u32 {
        let len = (rng.next_u32() as usize) % 1501;
        let mut probe = vec![0u8; len];
        rng.fill_bytes(&mut probe);
        let actions = server.handle_datagram(now, unix_now, probe_addr, &probe, &mut rng);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::SendDatagram { .. })),
            "probe #{i} (len={len}) elicited a response"
        );
    }
}
