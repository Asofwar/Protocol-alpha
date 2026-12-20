//! Local, read-only snapshots requested by LuCI. No timer or writes to flash.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use super::{json, vault::private_dir, Arc, Config, Path, PathBuf, Result, Shared, Value};

const DIRECTORY: &str = "/var/run/alpha-netifd";

pub(in crate::platform) struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn listen(
    name: &str,
    cfg: &Config,
    names: Vec<String>,
    shared: Arc<Shared>,
) -> Result<Socket> {
    private_dir(Path::new(DIRECTORY))?;
    let path = Path::new(DIRECTORY).join(name);
    // netifd has exclusive ownership of the new TUN. A stale socket can
    // outlive its process after SIGKILL.
    if path.exists() {
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    let socket = Socket(path);
    let pq: Vec<_> = cfg
        .peers
        .iter()
        .map(|p| p.pq_public_key.is_some())
        .collect();
    std::thread::Builder::new().name("alpha-status".into()).spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            if stream.set_write_timeout(Some(Duration::from_secs(1))).is_err() {
                continue;
            }
            let peers: Vec<_> = shared.sessions().into_iter().zip(names.iter().zip(&pq))
                .map(|((session, addr), (name, post_quantum))| json!({
                    "name":name, "connected":session.has_session, "attempts":session.pending_attempts,
                    "endpoint":addr.map(|a| a.to_string()).unwrap_or_default(), "pq":post_quantum
                })).collect();
            let _ = writeln!(stream, "{}", json!({"peers":peers}));
        }
    })?;
    Ok(socket)
}

pub(super) fn snapshots() -> Value {
    let mut result = json!({});
    let Ok(entries) = fs::read_dir(DIRECTORY) else {
        return result;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if super::linux::validate_ifname(&name).is_err() {
            continue;
        }
        let Ok(stream) = UnixStream::connect(entry.path()) else {
            continue;
        };
        if stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .is_err()
        {
            continue;
        }
        if let Ok(value) = serde_json::from_reader::<_, Value>(stream.take(1024 * 1024)) {
            result[&name] = value;
        }
    }
    result
}
