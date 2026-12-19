//! Deterministic test vector for the post-quantum handshake v0.2
//! (`SPEC.md` v0.2.0 §4.7, `ROADMAP.md` T-18.2).
//!
//! Uses fixed X25519 keys, fixed ML-KEM seeds, a fixed PSK, a fixed timestamp
//! and a deterministic test-only SplitMix64 RNG to assert exact wire bytes for
//! Init2 and Resp2 and the derived session and header-protection keys stored
//! in `tests/vectors/handshake_v0_2.json`. Regenerate with
//! `ALPHA_WRITE_VECTOR=1 cargo test -p alpha-core --test handshake_v2_vector`
//! only when the SPEC changes the handshake.

use alpha_core::constants::{
    HANDSHAKE_CLOCK_SKEW_SECS, INIT2_LEN, KEY_LEN, ML_KEM_SEED_LEN, PSK_LEN, RESP2_LEN,
    X25519_KEY_LEN,
};
use alpha_core::{
    respond2, Initiator2, PeerHandshakeState, PqSeed, PqStaticKeyPair, PresharedKey, StaticKeyPair,
    Tai64n,
};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

/// Test-only deterministic PRNG (SplitMix64). Never used in production.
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

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have even length");
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for &[hi, lo] in pairs {
        out.push((hex_nibble(hi) << 4) | hex_nibble(lo));
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

fn extract_json_string<'a>(json: &'a str, key: &str) -> &'a str {
    let pattern = format!("\"{key}\": \"");
    let start = json
        .find(&pattern)
        .unwrap_or_else(|| panic!("missing JSON key {key}"))
        + pattern.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("unterminated JSON string");
    &rest[..end]
}

#[test]
fn handshake_matches_v0_2_vector() {
    let s_i = StaticKeyPair::from_secret_bytes([0x10u8; X25519_KEY_LEN]);
    let s_r = StaticKeyPair::from_secret_bytes([0x20u8; X25519_KEY_LEN]);
    let p_i = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x50u8; ML_KEM_SEED_LEN]));
    let p_r = PqStaticKeyPair::from_seed(&PqSeed::from_bytes([0x60u8; ML_KEM_SEED_LEN]));
    let psk = [0x30u8; PSK_LEN];
    let i_index = 0x0102_0304u32;
    let r_index = 0x0506_0708u32;
    let now = Tai64n::from_unix(1_700_000_000, 123_456_789).expect("valid timestamp");

    let mut i_rng = TestRng::new(0x1111_2222_3333_4444);
    let mut r_rng = TestRng::new(0x5555_6666_7777_8888);

    let (init_state, init_msg) = Initiator2::initiate(
        &s_i,
        s_r.public_bytes(),
        p_r.public_key(),
        Some(PresharedKey::from_bytes(psk)),
        i_index,
        now,
        &mut i_rng,
    )
    .expect("initiate succeeds");

    let s_i_pub = s_i.public_bytes();
    let p_i_pub = p_i.public_key().clone();
    let (resp_msg, r_res, accepted_ts) = respond2(
        &s_r,
        &p_r,
        &*init_msg,
        r_index,
        now,
        HANDSHAKE_CLOCK_SKEW_SECS,
        &mut r_rng,
        |pub_key| {
            (pub_key == &s_i_pub).then(|| PeerHandshakeState {
                psk: Some(PresharedKey::from_bytes(psk)),
                last_timestamp: None,
                pq_public_key: Some(p_i_pub.clone()),
            })
        },
    )
    .expect("respond2 succeeds");
    assert_eq!(accepted_ts, now);

    let i_res = init_state
        .try_complete(&s_i, &p_i, &*resp_msg)
        .expect("try_complete succeeds");
    assert!(bool::from(i_res.key_i2r.ct_eq(&r_res.key_i2r)));
    assert!(bool::from(i_res.key_r2i.ct_eq(&r_res.key_r2i)));
    assert!(bool::from(i_res.hp_i2r.ct_eq(&r_res.hp_i2r)));
    assert!(bool::from(i_res.hp_r2i.ct_eq(&r_res.hp_r2i)));

    let vector_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/handshake_v0_2.json"
    );

    if std::env::var_os("ALPHA_WRITE_VECTOR").is_some() {
        let json = format!(
            "{{\n  \"protocol\": \"ProtocolAlpha v0.2\",\n  \"rng\": \"SplitMix64 (test-only)\",\n  \"initiator_static_secret\": \"{}\",\n  \"responder_static_secret\": \"{}\",\n  \"initiator_pq_seed\": \"{}\",\n  \"responder_pq_seed\": \"{}\",\n  \"initiator_pq_public\": \"{}\",\n  \"responder_pq_public\": \"{}\",\n  \"psk\": \"{}\",\n  \"initiator_rng_seed\": \"1111222233334444\",\n  \"responder_rng_seed\": \"5555666677778888\",\n  \"initiator_index\": \"01020304\",\n  \"responder_index\": \"05060708\",\n  \"timestamp_tai64n\": \"{}\",\n  \"init2\": \"{}\",\n  \"resp2\": \"{}\",\n  \"key_i2r\": \"{}\",\n  \"key_r2i\": \"{}\",\n  \"hp_i2r\": \"{}\",\n  \"hp_r2i\": \"{}\"\n}}\n",
            to_hex(&[0x10u8; X25519_KEY_LEN]),
            to_hex(&[0x20u8; X25519_KEY_LEN]),
            to_hex(&[0x50u8; ML_KEM_SEED_LEN]),
            to_hex(&[0x60u8; ML_KEM_SEED_LEN]),
            to_hex(p_i.public_key().as_bytes()),
            to_hex(p_r.public_key().as_bytes()),
            to_hex(&psk),
            to_hex(&now.to_bytes()),
            to_hex(&*init_msg),
            to_hex(&*resp_msg),
            to_hex(i_res.key_i2r.as_bytes()),
            to_hex(i_res.key_r2i.as_bytes()),
            to_hex(i_res.hp_i2r.as_bytes()),
            to_hex(i_res.hp_r2i.as_bytes()),
        );
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors"))
            .expect("create vectors dir");
        std::fs::write(vector_path, json).expect("write vector json");
    }

    let json = std::fs::read_to_string(vector_path).expect("read handshake_v0_2.json");
    let exp = |key: &str| from_hex(extract_json_string(&json, key));
    assert_eq!(
        exp("initiator_pq_public").as_slice(),
        p_i.public_key().as_bytes()
    );
    assert_eq!(
        exp("responder_pq_public").as_slice(),
        p_r.public_key().as_bytes()
    );
    assert_eq!(exp("init2").len(), INIT2_LEN);
    assert_eq!(exp("resp2").len(), RESP2_LEN);
    assert_eq!(init_msg.as_slice(), exp("init2").as_slice());
    assert_eq!(resp_msg.as_slice(), exp("resp2").as_slice());
    assert_eq!(
        i_res.key_i2r.as_bytes().as_slice(),
        exp("key_i2r").as_slice()
    );
    assert_eq!(
        i_res.key_r2i.as_bytes().as_slice(),
        exp("key_r2i").as_slice()
    );
    assert_eq!(i_res.hp_i2r.as_bytes().as_slice(), exp("hp_i2r").as_slice());
    assert_eq!(i_res.hp_r2i.as_bytes().as_slice(), exp("hp_r2i").as_slice());
    for key in ["key_i2r", "key_r2i", "hp_i2r", "hp_r2i"] {
        assert_eq!(exp(key).len(), KEY_LEN);
    }
}
