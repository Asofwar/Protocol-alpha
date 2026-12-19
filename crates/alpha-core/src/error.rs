//! Error types for `alpha-core`.
//!
//! Error messages never include cryptographic keys, PSKs, or packet plaintext
//! (`CLAUDE.md` §6.6).

use core::fmt;

/// Errors returned by protocol parsing, verification, and state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlphaError {
    /// Input packet is shorter than the minimum valid length.
    PacketTooShort,
    /// Input packet exceeds the maximum allowed length.
    PacketTooLong,
    /// AEAD authentication or obfuscation wrapper verification failed.
    AuthenticationFailed,
    /// Handshake timestamp was rejected (invalid or replayed).
    InvalidTimestamp,
    /// Data packet counter was replayed or fell outside the replay window.
    ReplayedPacket,
    /// Referenced session does not exist or has expired.
    UnknownSession,
    /// Packet header or inner frame length is malformed.
    InvalidFrame,
    /// Handshake message type is unknown or unexpected in the current state.
    InvalidMessageType,
    /// Session reached the message counter limit and must be rekeyed.
    RekeyRequired,
}

impl fmt::Display for AlphaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::PacketTooShort => "packet too short",
            Self::PacketTooLong => "packet too long",
            Self::AuthenticationFailed => "authentication failed",
            Self::InvalidTimestamp => "invalid or replayed timestamp",
            Self::ReplayedPacket => "replayed or out-of-window packet",
            Self::UnknownSession => "unknown or expired session",
            Self::InvalidFrame => "invalid packet frame",
            Self::InvalidMessageType => "invalid message type",
            Self::RekeyRequired => "rekey required",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for AlphaError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_is_non_empty() {
        let errors = [
            AlphaError::PacketTooShort,
            AlphaError::PacketTooLong,
            AlphaError::AuthenticationFailed,
            AlphaError::InvalidTimestamp,
            AlphaError::ReplayedPacket,
            AlphaError::UnknownSession,
            AlphaError::InvalidFrame,
            AlphaError::InvalidMessageType,
            AlphaError::RekeyRequired,
        ];
        for err in errors {
            assert!(!err.to_string().is_empty());
        }
    }
}
