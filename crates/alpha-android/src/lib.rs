//! Android bridge of Protocol Alpha (`ROADMAP.md` T-16, `docs/android.md`).
//!
//! Built as `libalpha_android.so` and loaded by the `:tunnel` module of the
//! apps (`apps/tunnel`), whose `NativeBridge` object declares the functions
//! in [`jni_api`]. Everything below the JNI layer is plain Rust and tested on
//! the host: profiles and keys in [`profile`], running tunnels in
//! [`tunnel`].
//!
//! The crate holds no protocol logic: the tunnel itself is the `alpha-cli`
//! client running on `alpha-core`.

#[cfg(unix)]
pub mod egress;
pub mod jni_api;
// Profiles are shared with the desktop service (`ROADMAP.md` T-20).
pub use alpha_cli::profile;
pub mod tunnel;
