//! Protocol constants matching `SPEC.md` v0.1.

/// Protocol initialization label used in the handshake key schedule (`SPEC.md` §4.2).
pub const PROTOCOL_INFO: &[u8] = b"ProtocolAlpha v0.1";

/// Label used to derive the obfuscation key from the server static public key (`SPEC.md` §6.1).
pub const OBFS_INFO: &[u8] = b"ProtocolAlpha obfs";

/// Size of an X25519 public or secret key in bytes (`SPEC.md` §4.1–4.3).
pub const X25519_KEY_LEN: usize = 32;

/// Size of an ML-KEM-768 encapsulation (public) key in bytes (`SPEC.md` §4.2).
pub const ML_KEM_768_PUB_KEY_LEN: usize = 1184;

/// Size of an ML-KEM-768 ciphertext in bytes (`SPEC.md` §4.3).
pub const ML_KEM_768_CT_LEN: usize = 1088;

/// Size of an optional preshared key in bytes (`SPEC.md` §4.1).
pub const PSK_LEN: usize = 32;

/// Size of a symmetric AEAD or obfuscation key in bytes (`SPEC.md` §3).
pub const KEY_LEN: usize = 32;

/// Size of a Poly1305 authentication tag in bytes (`SPEC.md` §4.2, §4.3, §5).
pub const AEAD_TAG_LEN: usize = 16;

/// Size of an XChaCha20-Poly1305 nonce in bytes (`SPEC.md` §6.2).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Size of a TAI64N timestamp in bytes (`SPEC.md` §4.2).
pub const TIMESTAMP_LEN: usize = 12;

/// Size of a session index (`sender_index` / `receiver_index`) in bytes (`SPEC.md` §4.2, §4.3, §5).
pub const SESSION_INDEX_LEN: usize = 4;

/// Size of a data packet counter (also the AEAD nonce input) in bytes (`SPEC.md` §5).
pub const COUNTER_LEN: usize = 8;

/// Size of the inner frame length prefix in bytes (`SPEC.md` §5).
pub const INNER_LEN_PREFIX_LEN: usize = 2;

/// Fixed overhead of a data packet excluding padding (`SPEC.md` §5):
/// `receiver_index (4) + counter (8) + AEAD tag (16) + inner len (2)`.
pub const DATA_PACKET_OVERHEAD: usize =
    SESSION_INDEX_LEN + COUNTER_LEN + AEAD_TAG_LEN + INNER_LEN_PREFIX_LEN;

/// Size of the ciphertext sample used to compute header protection masks (`SPEC.md` §6.3).
pub const HEADER_SAMPLE_LEN: usize = 16;

/// Sliding replay protection window size in packets (`SPEC.md` §5).
pub const REPLAY_WINDOW_SIZE: u64 = 2048;

/// Trigger a new handshake after this many seconds (`SPEC.md` §5).
pub const REKEY_AFTER_SECS: u64 = 120;

/// Grace period in seconds to keep an old session alive for in-flight packets (`SPEC.md` §5).
pub const OLD_SESSION_GRACE_SECS: u64 = 60;

/// Maximum lifetime in seconds before a session's keys must be zeroized (`SPEC.md` §5).
pub const REJECT_AFTER_SECS: u64 = REKEY_AFTER_SECS + OLD_SESSION_GRACE_SECS;

/// Trigger a new handshake after sending this many packets (`SPEC.md` §5).
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;

/// Default keepalive interval in seconds (`SPEC.md` §5).
pub const DEFAULT_KEEPALIVE_SECS: u64 = 25;

/// Maximum allowed UDP payload size including handshake padding (`SPEC.md` §7).
pub const MAX_UDP_PAYLOAD_LEN: usize = 1400;

/// Default tunnel interface MTU (`SPEC.md` §7).
pub const DEFAULT_TUN_MTU: u16 = 1380;

/// Default maximum handshake attempts per second per source IP (`SPEC.md` §9 #3).
pub const DEFAULT_HANDSHAKE_RATE_LIMIT_PER_IP: u32 = 5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_packet_overhead_matches_spec() {
        assert_eq!(DATA_PACKET_OVERHEAD, 30);
    }

    #[test]
    fn session_lifetime_matches_spec() {
        assert_eq!(REKEY_AFTER_SECS, 120);
        assert_eq!(OLD_SESSION_GRACE_SECS, 60);
        assert_eq!(REJECT_AFTER_SECS, 180);
    }

    #[test]
    fn replay_window_matches_spec() {
        assert_eq!(REPLAY_WINDOW_SIZE, 2048);
    }

    #[test]
    fn mtu_and_udp_limit_match_spec() {
        assert_eq!(MAX_UDP_PAYLOAD_LEN, 1400);
        assert_eq!(DEFAULT_TUN_MTU, 1380);
    }
}
