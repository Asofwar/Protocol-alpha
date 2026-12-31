//! Pipe-based status for a child process. No on-disk status files, network
//! listener or pidfile. The last close of the control pipe stops this link.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::{
    super::{dataplane::Shared, managed::Pool},
    store::Entry,
    Result,
};

#[derive(Serialize, Deserialize)]
pub(in crate::platform) struct Session {
    pub connected: bool,
    pub attempts: u32,
    pub age: Option<u64>,
    pub dropped: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Snapshot {
    pub rx: Option<u64>,
    pub tx: Option<u64>,
    pub sessions: Vec<Session>,
}

pub(in crate::platform) fn watch(
    name: &str,
    shared: Arc<Shared>,
    dir: PathBuf,
    pool: Option<Pool>,
) -> Result<oneshot::Receiver<()>> {
    let stats = Path::new("/sys/class/net").join(name).join("statistics");
    let (done, closed) = oneshot::channel();
    std::thread::Builder::new()
        .name("alpha-control".into())
        .spawn(move || {
            let count = |file: &str| {
                std::fs::read_to_string(stats.join(file))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()
            };
            let mut input = io::stdin().lock();
            let mut byte = [0];
            let mut order = None;
            while input.read_exact(&mut byte).is_ok() {
                match byte[0] {
                    b'?' => (),
                    b'!' => {
                        // The parent committed the new file before signalling. A
                        // failed reload must not leave a revoked session alive.
                        let Some(pool) = &pool else { break };
                        let Ok((slots, indices)) = Entry::load(&dir)
                            .and_then(|entry| entry.config(&dir))
                            .and_then(|cfg| pool.router_slots(&cfg))
                        else {
                            break;
                        };
                        if !shared.replace_clients(slots) {
                            break;
                        }
                        order = Some(indices);
                    }
                    _ => break,
                }
                let sessions = shared.router_sessions();
                let sessions = match &order {
                    None => sessions,
                    Some(indices) => {
                        let mut slots: Vec<_> = sessions.into_iter().map(Some).collect();
                        let Some(ordered) =
                            indices.iter().map(|&i| slots.get_mut(i)?.take()).collect()
                        else {
                            break;
                        };
                        ordered
                    }
                };
                let snapshot = Snapshot {
                    rx: count("rx_bytes"),
                    tx: count("tx_bytes"),
                    sessions,
                };
                let mut output = io::stdout().lock();
                if serde_json::to_writer(&mut output, &snapshot).is_err()
                    || output.write_all(b"\n").is_err()
                    || output.flush().is_err()
                {
                    break;
                }
            }
            let _ = done.send(());
        })?;
    Ok(closed)
}
