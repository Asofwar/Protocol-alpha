//! Core protocol implementation for Protocol Alpha (v0.1).
//!
//! This crate contains no networking and no TUN code (see `SPEC.md`, section 9 #6).
//! All cryptographic primitives and constants follow `SPEC.md` v0.1.

#![forbid(unsafe_code)]

pub mod constants;
pub mod error;
pub mod keys;
pub mod replay;

pub use error::AlphaError;
pub use keys::{ObfsKey, PresharedKey, SessionKey};
pub use replay::ReplayWindow;
