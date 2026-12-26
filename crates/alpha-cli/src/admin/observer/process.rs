//! The sandboxed observer cannot inspect other processes. Each tunnel sends
//! a bounded sample over a local socket. No per-packet IPC or commands.
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
};

use super::{super::observation::Process, now};

const IPC: &str = "/run/alpha-observer/transport";
const LIMIT: usize = 512;

// The generation of the interface belongs only to this host. It must
// never be taken from a remote report or passed on to another node.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    name: String,
    ifindex: u32,
    at: u64,
    cpu: Option<u16>,
    rss_bytes: Option<u64>,
    queue_drops: Option<u64>,
    tcp_retrans: Option<u64>,
}

#[derive(Clone, Default)]
pub(super) struct Samples(Arc<Mutex<BTreeMap<String, (u32, Process)>>>);

impl Samples {
    pub(super) fn start(index: u8, next: bool) -> Self {
        let samples = Self::default();
        let dest = samples.clone();
        tokio::spawn(async move {
            if dest.listen(index, next).await.is_err() {
                // Keep serving routes even when local statistics are unavailable.
                eprintln!("Tunnel process statistics unavailable");
            }
        });
        samples
    }

    async fn listen(self, index: u8, next: bool) -> std::io::Result<()> {
        if Path::new(IPC)
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket())
        {
            fs::remove_file(IPC)?;
        }
        let socket = UnixListener::bind(IPC)?;
        // The sender is root without CAP_DAC_OVERRIDE. SO_PEERCRED decides
        // who can publish. The observer never replies on this socket.
        fs::set_permissions(IPC, fs::Permissions::from_mode(0o622))?;
        loop {
            let Ok((client, _)) = socket.accept().await else {
                // A transient accept failure must not stop collection.
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            if let Some(bytes) = receive(client, 0).await {
                self.record(&bytes, index, next, now());
            }
        }
    }

    fn record(&self, bytes: &[u8], index: u8, next: bool, at: u64) {
        let Ok(s) = serde_json::from_slice::<Sample>(bytes) else {
            return;
        };
        let mut process = Process {
            name: s.name,
            at: s.at,
            generation: None,
            cpu: s.cpu,
            rss_bytes: s.rss_bytes,
            queue_drops: s.queue_drops,
            tcp_retrans: s.tcp_retrans,
        };
        if s.ifindex != 0 && process.valid(index, next, at) {
            let mut samples = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A new process may exceed old counters between two observations.
            // Only preserve a series while the same interface is still fresh.
            process.generation = samples
                .get(&process.name)
                .filter(|(id, p)| *id == s.ifindex && p.fresh(at))
                .and_then(|(_, p)| p.generation)
                .or_else(|| {
                    let mut bytes = [0; 8];
                    OsRng.try_fill_bytes(&mut bytes).ok()?;
                    Some(u64::from_le_bytes(bytes) >> 11) // 53 exact bits in JS
                });
            samples.insert(process.name.clone(), (s.ifindex, process));
        }
    }

    pub(super) fn current(&self, at: u64) -> Vec<Process> {
        self.collect(at, |name| {
            fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
                .ok()?
                .trim()
                .parse()
                .ok()
        })
    }

    fn collect(&self, at: u64, id: impl Fn(&str) -> Option<u32>) -> Vec<Process> {
        let mut samples = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        samples.retain(|name, (ifindex, p)| p.fresh(at) && id(name) == Some(*ifindex));
        samples.values().map(|(_, p)| p.clone()).collect()
    }
}

async fn receive(socket: UnixStream, uid: u32) -> Option<Vec<u8>> {
    if socket.peer_cred().ok()?.uid() != uid {
        return None;
    }
    let mut bytes = Vec::with_capacity(LIMIT + 1);
    let mut reader = socket.take((LIMIT + 1) as u64);
    tokio::time::timeout(Duration::from_millis(200), reader.read_to_end(&mut bytes))
        .await
        .ok()?
        .ok()?;
    (bytes.len() <= LIMIT).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn require_expected_sender_and_limit_the_message() {
        for (allowed, size) in [(true, LIMIT), (true, LIMIT + 1), (false, LIMIT)] {
            let (mut writer, reader) = UnixStream::pair().unwrap();
            let uid = reader.peer_cred().unwrap().uid();
            writer.write_all(&vec![0; size]).await.unwrap();
            drop(writer);
            let bytes = receive(reader, if allowed { uid } else { uid ^ 1 }).await;
            assert_eq!(bytes.is_some(), allowed && size == LIMIT);
        }
    }

    #[test]
    fn discard_stale_or_replaced_interfaces_and_never_export_the_ifindex() {
        let samples = Samples::default();
        let report = br#"{"name":"pa-users","at":100,"ifindex":7,"cpu":130,"rss_bytes":4096,"queue_drops":0,"tcp_retrans":null}"#;
        samples.record(report, 0, true, 101);
        samples.record(br#"{"name":"pa-up","at":101,"ifindex":4}"#, 0, true, 101);
        samples.record(
            br#"{"name":"pa-down","at":101,"ifindex":7,"unknown":0}"#,
            0,
            true,
            101,
        );
        let valid = samples.collect(112, |_| Some(7));
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].cpu, Some(130));
        assert!(serde_json::to_value(&valid[0])
            .unwrap()
            .get("ifindex")
            .is_none());
        assert!(samples.collect(113, |_| Some(7)).is_empty());
        samples.record(report, 0, true, 102);
        assert!(samples.collect(103, |_| Some(8)).is_empty());
        assert!(samples.collect(104, |_| Some(7)).is_empty());
    }

    #[tokio::test]
    async fn a_writer_that_never_closes_cannot_block_other_publications() {
        let (_writer, reader) = UnixStream::pair().unwrap();
        let uid = reader.peer_cred().unwrap().uid();
        let deadline = tokio::time::timeout(Duration::from_secs(2), receive(reader, uid));
        assert!(deadline.await.unwrap().is_none());
    }

    #[test]
    fn distinguish_a_new_tunnel_even_if_its_counters_are_already_larger() {
        let samples = Samples::default();
        let publish = |at: u64, ifindex: u32, count: u64| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "name": "pa-down", "at": at, "ifindex": ifindex, "queue_drops": count
            }))
            .unwrap();
            samples.record(&bytes, 0, true, at);
            let items = samples.collect(at, |_| Some(ifindex));
            let item = serde_json::to_value(&items[0]).unwrap();
            let generation = item["generation"].as_u64().unwrap();
            assert!(generation < 1 << 53);
            assert!(item.get("ifindex").is_none());
            generation
        };
        let first = publish(100, 7, 1);
        assert_eq!(publish(104, 7, 2), first);
        let next = publish(108, 8, 5);
        assert_ne!(next, first);
        assert_ne!(publish(122, 8, 8), next);
    }
}
