//! Library part of `alpha-cli`: configuration, keys, app profiles, cryptokey
//! routing, the transports and `alpha diagnose`. Shared by the `alpha`
//! binary, the fuzz targets in `fuzz/` (`CLAUDE.md` §7) and the other
//! clients (`ROADMAP.md` T-15, T-16, T-20).

pub mod client;
pub mod clock;
pub mod config;
pub mod diagnose;
pub mod flow;
pub mod journal;
pub mod keys;
pub mod profile;
pub mod routing;
pub mod service;
pub mod trace;
pub mod transport;
pub mod udp_family;
pub mod update;

#[cfg(not(target_has_atomic = "64"))]
pub(crate) use portable_atomic::AtomicU64;
#[cfg(target_has_atomic = "64")]
pub(crate) use std::sync::atomic::AtomicU64;
