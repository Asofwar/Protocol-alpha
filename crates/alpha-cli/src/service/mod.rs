//! Control service for the desktop GUI (`ROADMAP.md` T-20.4).
//!
//! A tunnel needs administrator rights, the GUI does not have them. The
//! service (`alpha service`) runs as root or SYSTEM, keeps the tunnel
//! profiles in a directory only it can read ([`store`]) and starts or stops
//! one tunnel at a time when a GUI asks over a local channel: a Unix socket
//! on Linux and macOS (`unix`), a named pipe on Windows (`windows`). Only
//! administrators and the users an administrator allowed (the service group
//! on Unix, `--allow-sid` on Windows) can open the channel, so the service
//! trusts every client that reaches it; it still treats each line as
//! untrusted input and never panics on it.
//!
//! The service also answers the key and profile calls of the desktop GUI
//! ([`codec`]), which has no Rust core of its own (`ROADMAP.md` T-20.5).
//!
//! It also looks for new versions of the client and, where it came with the
//! Windows installer, installs them ([`updates`], `ROADMAP.md` T-26.2).
//!
//! On Linux it can switch the tunnel by the network the computer is on
//! (`network`, [`rules`], `ROADMAP.md` T-28.2).
//!
//! The protocol is one JSON object per line ([`protocol`]). Key material
//! travels base64-encoded, so the JSON parser can borrow it from the line
//! without copies, and every buffer that held it is zeroized
//! (`CLAUDE.md` §6.4).

// Built on Windows and in tests everywhere: pure rules, no system calls.
#[cfg(any(windows, test))]
pub mod access;
pub mod codec;
pub mod defaults;
#[cfg(any(target_os = "macos", test))]
pub mod launchd;
#[cfg(windows)]
pub mod msi;
#[cfg(target_os = "linux")]
pub mod network;
pub mod protocol;
pub mod rules;
pub mod runner;
mod server;
pub mod store;
#[cfg(unix)]
pub mod system_file;
#[cfg(any(target_os = "linux", test))]
pub mod systemd;
// Linux and macOS only: the Android app runs its tunnel in-process.
#[cfg(windows)]
pub mod scm;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix;
pub mod updates;
#[cfg(windows)]
pub mod windows;

pub use server::{
    serve_connection, serve_session, NetworkReader, Service, Tunnel, TunnelRunner, MAX_CLIENTS,
    STOP_TIMEOUT,
};
