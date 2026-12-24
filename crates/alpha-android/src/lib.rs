//! Mobile bridge of Protocol Alpha (`docs/android.md`, `apps/ios/Bridge`).
//!
//! Built as `libalpha_android.so` and loaded by the `:tunnel` module of the
//! apps (`apps/tunnel`), whose `NativeBridge` object declares the functions
//! in `jni_api`. Everything below the JNI layer is plain Rust and tested on
//! the host: profiles and keys in [`profile`], running tunnels in
//! [`tunnel`], new versions of the app in `update`.
//!
//! On iOS, `alpha_ios_open` connects the app or packet tunnel provider to
//! the same profile and tunnel code over a private pair of local sockets.
//!
//! The crate holds no protocol logic: the tunnel itself is the `alpha-cli`
//! client running on `alpha-core`.

#[cfg(unix)]
pub mod egress;
#[cfg(all(unix, any(target_os = "ios", feature = "ios-bridge", test)))]
mod ios;
#[cfg(not(target_os = "ios"))]
pub mod jni_api;
pub mod journal;
// Profiles are shared with the desktop service (`ROADMAP.md` T-20).
pub use alpha_cli::profile;
pub mod tunnel;
#[cfg(not(target_os = "ios"))]
pub mod update;
