//! The control channel on Linux and macOS: a Unix socket
//! (`ROADMAP.md` T-20.4).
//!
//! The socket lives in a directory of its own, owned by root and the
//! service group with mode `0750`; the socket itself is `0660`. So only root
//! and members of the group (the GUI users an administrator added) can
//! connect. Without a group both are private to the service account.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use tokio::net::UnixListener;
use tracing::{info, warn};

use super::server::{serve_connection, Service, TunnelRunner};

/// Default socket path on Linux.
pub const DEFAULT_SOCKET_LINUX: &str = "/run/alpha/control.sock";

/// Default socket path on macOS.
pub const DEFAULT_SOCKET_MACOS: &str = "/var/run/alpha/control.sock";

/// Default name of the group whose members may use the service.
pub const DEFAULT_GROUP: &str = "alpha";

/// Binds the control socket at `path`. `gid` is the group allowed to
/// connect, `None` for the service account alone. Replaces a stale socket
/// left by a crashed service, but nothing that is not a socket.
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

    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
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
    use crate::service::store::ProfileStore;

    struct NoTunnels;

    impl TunnelRunner for NoTunnels {
        type Tunnel = Control;

        fn prepare(&self) -> Arc<Control> {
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
