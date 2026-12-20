//! Core protocol implementation for Protocol Alpha (`SPEC.md` v0.2.0).
//!
//! This crate contains no networking and no TUN code (see `SPEC.md`, section 9 #6).
//! All cryptographic primitives and constants follow `SPEC.md` v0.2.0.

#![forbid(unsafe_code)]

pub mod addr;
pub mod assembly;
pub mod constants;
pub mod data;
pub mod endpoint;
pub mod error;
pub mod handshake;
pub mod handshake_v2;
pub mod header;
pub mod kdf;
pub mod kem;
pub mod keys;
pub mod obfs;
pub mod padding;
pub mod replay;

pub use addr::PeerAddr;
pub use assembly::{InitAssembler, Resp2Collector};
pub use data::{
    parse_header, RecvCipher, ReservedCounter, SendCipher, SendReservation, Session,
    DATA_HEADER_LEN, SEAL_HEADROOM,
};
pub use endpoint::{
    Action, DataTarget, Endpoint, EndpointConfig, EndpointRole, HandshakeStatus, PeerConfig,
    PeerId, PreparedSend,
};
pub use error::AlphaError;
pub use handshake::{
    respond, HandshakeResult, Initiator, PeerHandshakeState, StaticKeyPair, Tai64n,
};
pub use handshake_v2::{respond2, Initiator2};
pub use header::{compute_header_mask, mask_header, peek_receiver_index, unmask_header};
pub use kdf::derive_ws_path_secret;
pub use kem::{PqPublicKey, PqSeed, PqStaticKeyPair};
pub use keys::{ObfsKey, PresharedKey, SessionKey};
pub use obfs::{
    derive_obfs_key, unwrap_handshake, wrap_handshake, wrap_init2, wrap_resp2, UnwrappedHandshake,
    MIN_WRAPPED_HANDSHAKE_LEN, MIN_WRAPPED_INIT2_PART_LEN, MIN_WRAPPED_INIT_LEN,
    MIN_WRAPPED_RESP2_PART_LEN, MIN_WRAPPED_RESP_LEN, MSG_TYPE_INIT, MSG_TYPE_INIT2_PART1,
    MSG_TYPE_INIT2_PART2, MSG_TYPE_RESP, MSG_TYPE_RESP2_PART1, MSG_TYPE_RESP2_PART2,
};
pub use padding::{compute_padding_len, PaddingMode};
pub use replay::ReplayWindow;
