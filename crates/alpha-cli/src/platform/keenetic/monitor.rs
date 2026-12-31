//! Pipe-based status for a child process. No on-disk status files, network
//! listener or pidfile. The last close of the control pipe stops this link.

use std::{
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::{super::dataplane::Shared, Result};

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

pub(in crate::platform) fn watch(name: &str, shared: Arc<Shared>) -> Result<oneshot::Receiver<()>> {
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
            while input.read_exact(&mut byte).is_ok() && byte[0] == b'?' {
                let snapshot = Snapshot {
                    rx: count("rx_bytes"),
                    tx: count("tx_bytes"),
                    sessions: shared.router_sessions(),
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
