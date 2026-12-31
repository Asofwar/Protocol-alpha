//! LuCI only reads snapshots. The profile generator has its own private
//! socket whose single operation is to reread this server's committed UCI.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use std::time::Duration;

use super::{
    check_config_files, json, notify, settings, vault::private_dir, Arc, Config, Path, PathBuf,
    Pool, Result, Shared, Value, Vault,
};

const DIRECTORY: &str = "/var/run/alpha-netifd";

pub(in crate::platform) struct Socket(Vec<PathBuf>);

impl Socket {
    fn bind(&mut self, path: PathBuf) -> Result<UnixListener> {
        // netifd has exclusive ownership of the TUN. A socket may outlive
        // its process after SIGKILL.
        if path.try_exists()? {
            if !fs::symlink_metadata(&path)?.file_type().is_socket() {
                return Err("reserved socket path in use".into());
            }
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        self.0.push(path.clone());
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

// The dot excludes this path from both valid interface names and snapshots().
fn control(name: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!(".reload-{name}"))
}

pub(super) fn reload(name: &str) -> bool {
    if super::linux::validate_ifname(name).is_err() || private_dir(Path::new(DIRECTORY)).is_err() {
        return false;
    }
    let path = control(name);
    if !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket()) {
        return false;
    }
    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    let mut reply = [0];
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .is_ok()
        && stream.read_exact(&mut reply).is_ok()
        && reply == [1]
}

struct Client {
    slot: usize,
    name: String,
    pq: bool,
}

struct State {
    shared: Arc<Shared>,
    clients: Mutex<Vec<Client>>,
}

impl State {
    fn refresh(&self, name: &str, pool: &Pool) -> Result<()> {
        let (cfg, link) = settings::load(name, &Vault(Path::new("/etc/alpha/keys")))?;
        check_config_files(&cfg)?;
        let (slots, order) = pool.router_slots(&cfg)?;
        let update = link.update(name, &cfg);
        let rows = order
            .into_iter()
            .zip(link.names)
            .map(|(slot, name)| Client {
                slot,
                name,
                pq: true,
            })
            .collect();
        {
            // Do not pair the new credentials with stale display names.
            let mut clients = self.clients.lock().map_err(|_| "client list unavailable")?;
            if !self.shared.replace_clients(slots) {
                return Err("client list rejected".into());
            }
            *clients = rows;
        }
        notify(&update)
    }

    fn snapshot(&self) -> Option<Value> {
        let clients = self.clients.lock().ok()?;
        let sessions = self.shared.sessions();
        let peers = clients.iter().map(|row| {
            let (session, addr) = sessions.get(row.slot)?;
            Some(json!({
                "name":row.name, "connected":session.has_session, "attempts":session.pending_attempts,
                "endpoint":addr.map(|a| a.to_string()).unwrap_or_default(), "pq":row.pq
            }))
        }).collect::<Option<Vec<_>>>()?;
        Some(json!({"peers":peers}))
    }
}

pub(super) fn listen(
    name: &str,
    cfg: &Config,
    names: Vec<String>,
    shared: Arc<Shared>,
    pool: Option<Pool>,
) -> Result<Socket> {
    private_dir(Path::new(DIRECTORY))?;
    let mut socket = Socket(Vec::new());
    let listener = socket.bind(Path::new(DIRECTORY).join(name))?;
    let clients = names
        .into_iter()
        .zip(&cfg.peers)
        .enumerate()
        .map(|(slot, (name, peer))| Client {
            slot,
            name,
            pq: peer.pq_public_key.is_some(),
        })
        .collect();
    let state = Arc::new(State {
        shared,
        clients: Mutex::new(clients),
    });
    if let Some(pool) = pool {
        let updates = socket.bind(control(name))?;
        let state = Arc::clone(&state);
        let name = name.to_owned();
        std::thread::Builder::new()
            .name("alpha-peers".into())
            .spawn(move || {
                while let Ok((mut conn, _)) = updates.accept() {
                    let ok = state.refresh(&name, &pool).is_ok();
                    let _ = conn.write_all(&[u8::from(ok)]);
                }
            })?;
    }
    std::thread::Builder::new()
        .name("alpha-status".into())
        .spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stream
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .is_err()
                {
                    continue;
                }
                if let Some(snapshot) = state.snapshot() {
                    let _ = writeln!(stream, "{snapshot}");
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_cannot_request_a_reload() {
        let path = control("a");
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(super::super::linux::validate_ifname(name).is_err());
    }

    #[test]
    fn reserved_paths_must_not_replace_files() {
        let dir = super::super::tests::Lab::new();
        private_dir(&dir.0).unwrap();
        let path = dir.0.join("srv");
        fs::write(&path, "keep").unwrap();
        let mut sockets = Socket(Vec::new());
        assert!(sockets.bind(path.clone()).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "keep");
    }
}
