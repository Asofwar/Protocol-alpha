//! Transports that carry opaque protocol messages (`SPEC.md` §12).
//!
//! The UDP transport lives in the data plane; this module holds the
//! HTTPS/WebSocket transport, which knows nothing about the protocol itself.

pub mod https;
pub mod https_client;
pub mod records;
pub mod select;
