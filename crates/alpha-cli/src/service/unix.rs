//! The control channel on Linux and macOS: a Unix socket
//! (`ROADMAP.md` T-20.4).
//!
//! The socket lives in a directory of its own, owned by root and the
//! service group with mode `0750`; the socket itself is `0660`. So only root
//! and members of the group (the GUI users an administrator added) can
//! connect. Without a group both are private to the service account.

use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use tokio::net::UnixListener;
use tracing::{info, warn};

use super::defaults;
use super::server::{serve_connection, Service, TunnelRunner};

/// Default socket path on Linux.
pub const DEFAULT_SOCKET_LINUX: &str = defaults::LINUX.socket;

/// Default socket path on macOS.
pub const DEFAULT_SOCKET_MACOS: &str = defaults::MACOS.socket;

/// Default name of the group whose members may use the service on Linux;
/// on macOS it is [`defaults::MACOS`]`.group` (`admin`).
pub const DEFAULT_GROUP: &str = defaults::LINUX.group;

/// Id of the group `name`, `None` if there is no such group.
pub fn group_id(name: &str) -> io::Result<Option<u32>> {
    let group = nix::unistd::Group::from_name(name).map_err(io::Error::from)?;
    Ok(group.map(|g| g.gid.as_raw()))
}

/// True if anyone but root could change `path` or a directory above it:
/// a file not owned by root, or writable by its group or by everyone. A
/// service binary like that could be replaced, and the service runs it as
/// root.
pub fn writable_by_others(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let path = fs::canonicalize(path)?;
    for p in path.ancestors() {
        let meta = fs::metadata(p)?;
        // The sticky bit (`/tmp`) still lets others create files there, but
        // not replace ours; a writable directory without it does.
        let sticky_dir = meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.uid() != 0 || (meta.mode() & 0o022 != 0 && !(sticky_dir && p != path)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Binds the control socket at `path`. `gid` is the group allowed to
/// connect, `None` for the service account alone. Replaces a stale socket
/// left by a crashed service, but nothing that is not a socket and no
/// socket another service still listens on.
///
/// The directory of `path` gets the modes above, so it must be a directory
/// of the service alone, never a shared one like `/tmp`.
///
/// Two services that start at once take turns through a lock file next to
/// the socket: otherwise both could find the same stale socket, and the
/// second would remove the socket the first one had just bound.
pub fn bind(path: &Path, gid: Option<u32>) -> io::Result<UnixListener> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "socket path has no directory")
        })?;
    fs::create_dir_all(dir)?;
    let (dir_mode, sock_mode) = if gid.is_some() {
        (0o750, 0o660)
    } else {
        (0o700, 0o600)
    };
    // Directory first: until the socket gets its final mode, the directory
    // already keeps everyone else out.
    if let Some(gid) = gid {
        std::os::unix::fs::chown(dir, None, Some(gid))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode))?;

    // Held until this function returns: by then the socket listens, so the
    // next service's `connect` below finds it alive.
    let _lock = lock_file(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another service is listening on the control socket",
                ));
            }
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the socket path exists and is not a socket",
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(sock_mode))?;
    Ok(listener)
}

/// Creates `dir` for the service account alone (`0700`), or makes it so.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Opens and locks (`flock`, exclusive, waits) the lock file of the socket
/// at `path`: `.<socket name>.lock` in the same directory. The lock goes
/// with the returned file.
fn lock_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "socket path has no file name")
    })?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let lock_path = path.with_file_name(lock_name);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        // Empty; only its lock matters.
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the socket lock path exists and is not a file",
        ));
    }
    file.lock()?;
    Ok(file)
}

/// Accepts clients on `listener` until the task is dropped.
pub async fn run<R: TunnelRunner>(service: Arc<Service<R>>, listener: UnixListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                match stream.peer_cred() {
                    Ok(cred) => info!(uid = cred.uid(), "control client connected"),
                    Err(err) => warn!(%err, "control client without credentials"),
                }
                tokio::spawn(serve_connection(Arc::clone(&service), stream));
            }
            Err(err) => {
                warn!(%err, "control socket accept failed");
                // Out of descriptors and the like: back off instead of
                // spinning.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Brings back the tunnel that ran before a restart and serves clients on
/// `listener` (bound at `path`) until `stop` completes, then stops the tunnel and removes the socket.
pub async fn serve_until<R, F>(
    service: Arc<Service<R>>,
    listener: UnixListener,
    path: &Path,
    stop: F,
) where
    R: TunnelRunner,
    F: Future<Output = ()>,
{
    let accept = tokio::spawn(run(Arc::clone(&service), listener));
    service.restore().await;
    let updates = tokio::spawn(Arc::clone(&service).run_updates());
    stop.await;
    updates.abort();
    accept.abort();
    // No new clients from here on; then the tunnel goes down.
    let _ = fs::remove_file(path);
    service.shutdown().await;
}

/// Waits for SIGINT (Ctrl+C) or SIGTERM (`systemctl stop`, `launchctl`).
pub async fn termination() -> io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = sigint.recv() => info!("received SIGINT, shutting down"),
        _ = sigterm.recv() => info!("received SIGTERM, shutting down"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use rand_core::{OsRng, RngCore};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use zeroize::Zeroizing;

    use super::*;
    use crate::client::{ClientError, Control};
    use crate::journal::TunnelJournal;
    use crate::service::store::ProfileStore;

    struct NoTunnels;

    impl TunnelRunner for NoTunnels {
        type Tunnel = Control;

        fn prepare(&self, _journal: TunnelJournal) -> Arc<Control> {
            Control::new()
        }

        fn run(
            &self,
            _profile: Zeroizing<Vec<u8>>,
            _tunnel: &Arc<Control>,
        ) -> Result<(), ClientError> {
            Err("no tunnels in this test".into())
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            // Short: socket paths are limited to about 100 bytes.
            let path = std::env::temp_dir().join(format!("as-{:08x}", OsRng.next_u32()));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn private_socket_answers_hello() {
        let dir = TempDir::new();
        let path = dir.0.join("run").join("control.sock");
        let listener = bind(&path, None).expect("bind");
        assert_eq!(mode(path.parent().expect("dir")), 0o700);
        assert_eq!(mode(&path), 0o600);

        let store = ProfileStore::open(dir.0.join("profiles")).expect("store");
        let server = tokio::spawn(run(Service::new(NoTunnels, store), listener));
        let stream = UnixStream::connect(&path).await.expect("connect");
        let (reader, mut writer) = stream.into_split();
        writer
            .write_all(b"{\"id\":1,\"method\":\"hello\"}\n")
            .await
            .expect("write");
        let mut line = String::new();
        let mut reader = BufReader::new(reader);
        tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .expect("in time")
            .expect("read");
        assert!(
            line.starts_with("{\"id\":1,\"result\":{\"protocol\":1"),
            "{line}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn group_socket_is_group_readable() {
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        // Our own primary group: chown to it needs no privileges.
        let gid = fs::metadata(&dir.0)
            .map(|m| std::os::unix::fs::MetadataExt::gid(&m))
            .expect("stat");
        let _listener = bind(&path, Some(gid)).expect("bind");
        assert_eq!(mode(&dir.0), 0o750);
        assert_eq!(mode(&path), 0o660);
    }

    #[tokio::test]
    async fn stale_socket_is_replaced() {
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        drop(bind(&path, None).expect("first bind"));
        // The socket file stays after the listener is gone, as after a crash.
        assert!(path.exists());
        let _listener = bind(&path, None).expect("second bind");
    }

    #[tokio::test]
    async fn negative_live_socket_is_not_replaced() {
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        let _first = bind(&path, None).expect("first bind");
        let err = bind(&path, None).expect_err("a second service must not take over");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_services_starting_at_once_bind_one_socket() {
        const SERVICES: usize = 8;
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        for _ in 0..20 {
            // A stale socket that every service finds at the same time.
            drop(bind(&path, None).expect("stale socket"));
            let start = Arc::new(std::sync::Barrier::new(SERVICES));
            let tries: Vec<_> = (0..SERVICES)
                .map(|_| {
                    let start = Arc::clone(&start);
                    let path = path.clone();
                    tokio::task::spawn_blocking(move || {
                        start.wait();
                        bind(&path, None)
                    })
                })
                .collect();
            let mut bound = Vec::new();
            for attempt in tries {
                match attempt.await.expect("join") {
                    Ok(listener) => bound.push(listener),
                    Err(err) => assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}"),
                }
            }
            assert_eq!(bound.len(), 1, "exactly one service may own the socket");
            UnixStream::connect(&path)
                .await
                .expect("the socket on disk is the winner's");
        }
    }

    #[tokio::test]
    async fn serve_until_stops_the_tunnel_and_removes_the_socket() {
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        let listener = bind(&path, None).expect("bind");
        let store = ProfileStore::open(dir.0.join("profiles")).expect("store");
        let service = Service::new(NoTunnels, store);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn({
            let service = Arc::clone(&service);
            let path = path.clone();
            async move {
                serve_until(service, listener, &path, async {
                    let _ = stop_rx.await;
                })
                .await;
            }
        });
        // A client is served while the service runs.
        let stream = UnixStream::connect(&path).await.expect("connect");
        drop(stream);
        stop_tx.send(()).expect("stop");
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("stopped in time")
            .expect("no panic");
        assert!(!path.exists(), "socket removed");
        assert_eq!(service.state(), crate::service::protocol::State::Down);
    }

    #[test]
    fn root_owned_system_binary_is_not_writable_by_others() {
        // Whoever runs the test: /bin/sh and the directories above it belong
        // to root and are not group or world writable.
        let sh = Path::new("/bin/sh");
        assert!(!writable_by_others(sh).expect("stat"));
    }

    #[test]
    fn negative_world_writable_binary_is_flagged() {
        let dir = TempDir::new();
        let exe = dir.0.join("alpha");
        fs::write(&exe, b"#!/bin/sh\n").expect("write");
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o757)).expect("chmod");
        assert!(writable_by_others(&exe).expect("stat"));
        // No longer world writable: fine only if root owns it and every
        // directory above it is safe (`/tmp` is, thanks to its sticky bit).
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
        let me_root = nix::unistd::geteuid().is_root();
        assert_eq!(
            writable_by_others(&exe).expect("stat"),
            !me_root || dir_writable_by_others_without_sticky(&dir.0)
        );
        assert!(writable_by_others(Path::new("/no/such/alpha")).is_err());
    }

    /// True if some directory above `dir` (or `dir` itself) is writable by
    /// others without the sticky bit, or not owned by root.
    fn dir_writable_by_others_without_sticky(dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        fs::canonicalize(dir)
            .expect("canonical")
            .ancestors()
            .any(|p| {
                let m = fs::metadata(p).expect("stat");
                m.uid() != 0 || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
            })
    }

    #[test]
    fn group_lookup() {
        // Group 0 exists on every Unix (`root` on Linux, `wheel` on macOS).
        let name = nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(0))
            .expect("lookup")
            .expect("group 0")
            .name;
        assert_eq!(group_id(&name).expect("lookup"), Some(0));
    }

    #[test]
    fn negative_missing_group_is_none() {
        for name in ["alpha-no-such-group-7f3e", "", "bad\0name"] {
            assert_eq!(group_id(name).expect("lookup"), None, "{name:?}");
        }
    }

    #[tokio::test]
    async fn negative_other_files_are_not_replaced() {
        let dir = TempDir::new();
        let path = dir.0.join("control.sock");
        fs::write(&path, b"important").expect("write");
        let err = bind(&path, None).expect_err("must refuse");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).expect("read"), b"important");
        assert!(
            bind(Path::new("control.sock"), None).is_err(),
            "relative path without a directory"
        );
    }
}
