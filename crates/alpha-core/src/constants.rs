//! Protocol constants matching `SPEC.md` v0.1.4 (§8.1).

/// Protocol initialization label used in the handshake key schedule (`SPEC.md` §4.2, §8.1).
pub const PROTOCOL_INFO: &[u8] = b"ProtocolAlpha v0.1";

/// Label used to derive the obfuscation key from the server static public key (`SPEC.md` §6.1, §8.1).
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

/// Size of a TAI64N timestamp in bytes (`SPEC.md` §4.2, §4.4).
pub const TIMESTAMP_LEN: usize = 12;

/// Size of a session index (`sender_index` / `receiver_index`) in bytes (`SPEC.md` §4.2, §4.3, §5).
pub const SESSION_INDEX_LEN: usize = 4;

/// Size of a data packet counter (also the AEAD nonce input) in bytes (`SPEC.md` §5).
pub const COUNTER_LEN: usize = 8;

/// Size of the inner frame length prefix in bytes (`SPEC.md` §5).
pub const INNER_LEN_PREFIX_LEN: usize = 2;

/// Size of an unwrapped Init message in bytes (`SPEC.md` §4.2, §8.1).
pub const INIT_LEN: usize = 1296;

/// Size of an unwrapped Resp message in bytes (`SPEC.md` §4.3, §8.1).
pub const RESP_LEN: usize = 1144;

/// Fixed overhead of a data packet excluding padding (`SPEC.md` §5):
/// `receiver_index (4) + counter (8) + AEAD tag (16) + inner len (2)`.
pub const DATA_PACKET_OVERHEAD: usize =
    SESSION_INDEX_LEN + COUNTER_LEN + AEAD_TAG_LEN + INNER_LEN_PREFIX_LEN;

/// Size of the ciphertext sample used to compute header protection masks (`SPEC.md` §6.3).
pub const HEADER_SAMPLE_LEN: usize = 16;

/// Sliding replay protection window size in packets (`SPEC.md` §5, §8.1).
pub const REPLAY_WINDOW_SIZE: u64 = 2048;

/// Trigger a new handshake after this many seconds (`SPEC.md` §5, §8.1).
pub const REKEY_AFTER_SECS: u64 = 120;

/// Grace period in seconds during which an old session continues accepting packets (`SPEC.md` §5).
pub const OLD_SESSION_GRACE_SECS: u64 = 60;

/// Maximum session lifetime in seconds; older sessions are not used for sending
/// or receiving (`SPEC.md` §5, §8.1).
pub const REJECT_AFTER_SECS: u64 = REKEY_AFTER_SECS + OLD_SESSION_GRACE_SECS;

/// Trigger a new handshake after sending this many packets (`SPEC.md` §5, §8.1).
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;

/// Base timeout in seconds before retrying a handshake Init (`SPEC.md` §4.5, §8.1).
pub const REKEY_TIMEOUT_SECS: u64 = 5;

/// Maximum random jitter in milliseconds added to `REKEY_TIMEOUT_SECS` (`SPEC.md` §4.5, §8.1).
pub const REKEY_TIMEOUT_JITTER_MS: u64 = 333;

/// Maximum duration in seconds to keep retrying handshakes without new data (`SPEC.md` §4.5, §8.1).
pub const REKEY_ATTEMPT_TIME_SECS: u64 = 90;

/// Default keepalive interval in seconds (`SPEC.md` §5, §8.1).
pub const KEEPALIVE_SECS: u64 = 25;

/// Seconds after the first data packet received without any packet sent
/// since, after which a side sends a passive keepalive (`SPEC.md` §5, §8.1).
pub const PASSIVE_KEEPALIVE_SECS: u64 = 10;

/// Seconds after the first data packet sent without any valid packet
/// received since, after which the initiator starts a new handshake
/// (`SPEC.md` §5, §8.1).
pub const DEAD_PEER_SECS: u64 = PASSIVE_KEEPALIVE_SECS + REKEY_TIMEOUT_SECS;

/// Default maximum allowed clock skew for handshake timestamps in seconds (`SPEC.md` §4.4, §8.1).
pub const HANDSHAKE_CLOCK_SKEW_SECS: u64 = 180;

/// Maximum allowed UDP payload size for wrapped handshake messages (`SPEC.md` §6.2, §7, §8.1).
pub const MAX_HANDSHAKE_PAYLOAD: usize = 1400;

/// Default tunnel interface MTU (`SPEC.md` §7, §8.1).
pub const DEFAULT_TUN_MTU: u16 = 1380;

/// Default maximum handshake attempts per second per source IP (`SPEC.md` §8, §8.1, §9 #3).
pub const HANDSHAKE_RATE_LIMIT_PER_IP: u32 = 5;

/// Default bucket size in bytes for `bucket` data padding mode (`SPEC.md` §6.4, §8.1).
pub const PAD_BUCKET: usize = 128;

/// Default maximum random padding in bytes for `random` data padding mode (`SPEC.md` §6.4, §8.1).
pub const PAD_RANDOM_MAX: usize = 128;

/// Label used to derive the secret WebSocket path from the server static
/// public key (`SPEC.md` §12.3, §8.1).
pub const WS_PATH_INFO: &[u8] = b"ProtocolAlpha ws path";

/// Length of the derived WebSocket path secret in bytes, before base64url
/// encoding (`SPEC.md` §12.3).
pub const WS_PATH_SECRET_LEN: usize = 16;

/// Longest WebSocket message accepted on the HTTPS transport; a longer one
/// closes the connection (`SPEC.md` §12.4, §8.1).
pub const MAX_WS_MESSAGE: usize = 2048;

/// Per-connection send queue limit on the HTTPS transport; messages beyond
/// it are dropped like lost UDP packets (`SPEC.md` §12.7, §8.1).
pub const WS_SEND_QUEUE: usize = 256;

/// Seconds after the WebSocket upgrade within which a valid Init must
/// arrive (`SPEC.md` §12.6, §8.1).
pub const WS_HANDSHAKE_TIMEOUT_SECS: u64 = 60;

/// Unanswered UDP Init attempts after which an `auto` client switches to
/// HTTPS (`SPEC.md` §12.8, §8.1).
pub const HTTPS_FALLBACK_INIT_ATTEMPTS: u32 = 2;

/// Interval at which a client on HTTPS retries a UDP handshake
/// (`SPEC.md` §12.8, §8.1).
pub const UDP_RETRY_SECS: u64 = 300;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_sizes_match_spec() {
        assert_eq!(INIT_LEN, 1296);
        assert_eq!(RESP_LEN, 1144);
        assert_eq!(MAX_HANDSHAKE_PAYLOAD, 1400);
    }

    #[test]
    fn data_packet_overhead_matches_spec() {
        assert_eq!(DATA_PACKET_OVERHEAD, 30);
    }

    #[test]
    fn session_lifetime_and_timers_match_spec() {
        assert_eq!(REKEY_AFTER_SECS, 120);
        assert_eq!(OLD_SESSION_GRACE_SECS, 60);
        assert_eq!(REJECT_AFTER_SECS, 180);
        assert_eq!(REKEY_TIMEOUT_SECS, 5);
        assert_eq!(REKEY_TIMEOUT_JITTER_MS, 333);
        assert_eq!(REKEY_ATTEMPT_TIME_SECS, 90);
        assert_eq!(KEEPALIVE_SECS, 25);
        assert_eq!(PASSIVE_KEEPALIVE_SECS, 10);
        assert_eq!(DEAD_PEER_SECS, 15);
        assert_eq!(HANDSHAKE_CLOCK_SKEW_SECS, 180);
    }

    #[test]
    fn replay_and_padding_constants_match_spec() {
        assert_eq!(REPLAY_WINDOW_SIZE, 2048);
        assert_eq!(PAD_BUCKET, 128);
        assert_eq!(PAD_RANDOM_MAX, 128);
        assert_eq!(DEFAULT_TUN_MTU, 1380);
        assert_eq!(HANDSHAKE_RATE_LIMIT_PER_IP, 5);
    }
}
