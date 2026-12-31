//! One owner of the private store, one process per enabled link. A tunnel
//! only needs its inherited pipes to find out if its parent is still alive.

use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use nix::fcntl::{fcntl, FcntlArg, OFlag};
use serde::Serialize;

use super::{
    monitor::Snapshot,
    store::{directory, Entry, Store},
    Result,
};

const RETRY: Duration = Duration::from_secs(30);

pub(super) struct Worker {
    child: Child,
    pub stats: Snapshot,
}

impl Worker {
    pub(super) fn connected_client_pid(&self) -> Option<u32> {
        match self.stats.sessions.as_slice() {
            [session] if session.connected => Some(self.child.id()),
            _ => None,
        }
    }

    fn start(root: &Path, slot: u8, registered: bool) -> Result<Self> {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("keenetic")
            .arg("--root")
            .arg(root)
            .args(["start", "--monitor", "--slot"])
            .arg(slot.to_string());
        if registered {
            cmd.arg("--registered");
        }
        let child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut worker = Self {
            child,
            stats: Snapshot::default(),
        };
        let pipe = worker
            .child
            .stdout
            .as_ref()
            .ok_or("missing controller pipe")?;
        fcntl(pipe, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        worker.update(Duration::from_secs(10))?;
        Ok(worker)
    }

    fn update(&mut self, timeout: Duration) -> Result<()> {
        self.request(b'?', timeout)
    }

    pub(super) fn reload(&mut self) -> Result<()> {
        self.request(b'!', Duration::from_secs(5))
    }

    fn request(&mut self, command: u8, timeout: Duration) -> Result<()> {
        self.child
            .stdin
            .as_mut()
            .ok_or("missing controller input")?
            .write_all(&[command])?;
        let pipe = self
            .child
            .stdout
            .as_mut()
            .ok_or("missing controller output")?;
        self.stats = receive(pipe, Instant::now() + timeout)?;
        Ok(())
    }
}

// Only one question is outstanding. Limit even a locally generated answer.
fn receive(pipe: &mut ChildStdout, deadline: Instant) -> Result<Snapshot> {
    let mut reader = BufReader::new(pipe.take(64 * 1024));
    let mut buf = Vec::new();
    while Instant::now() < deadline {
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) if buf.ends_with(b"\n") => return Ok(serde_json::from_slice(&buf)?),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => break,
        }
    }
    Err("tunnel did not report readiness".into())
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.child.stdin.take();
        for _ in 0..40 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Serialize)]
pub(super) struct Event {
    at: u64,
    slot: u8,
    code: &'static str,
}

pub(super) struct Service {
    pub entries: BTreeMap<u8, Entry>,
    pub workers: BTreeMap<u8, Worker>,
    pub events: VecDeque<Event>,
    retry: BTreeMap<u8, Instant>,
    // Drop the store lock only after the workers have exited.
    pub store: Store,
}

impl Service {
    pub fn open(root: &Path) -> Result<Self> {
        let mut service = Self {
            store: Store::open(root)?,
            entries: BTreeMap::new(),
            workers: BTreeMap::new(),
            events: VecDeque::new(),
            retry: BTreeMap::new(),
        };
        for slot in 0..=15 {
            let dir = directory(root, slot)?;
            if dir.try_exists()? {
                match Entry::load(&dir) {
                    Ok(entry) => {
                        service.entries.insert(slot, entry);
                    }
                    Err(_) => service.record(slot, "invalid_profile"),
                }
            }
        }
        Ok(service)
    }

    pub fn record(&mut self, slot: u8, code: &'static str) {
        tracing::info!(slot, code, "Keenetic");
        if self.events.len() >= 64 {
            self.events.pop_front();
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.events.push_front(Event { at, slot, code });
    }

    fn start(&mut self, slot: u8, registered: bool) -> Result<()> {
        if self.workers.contains_key(&slot) {
            return Err("already active".into());
        }
        let name = format!("opkgtun{slot}");
        let present = nix::net::if_::if_nametoindex(name.as_str()).is_ok();
        if present != registered {
            self.record(
                slot,
                if present {
                    "occupied"
                } else {
                    "missing_device"
                },
            );
            return Err("check the OpkgTun registration".into());
        }
        if let Some(entry) = self.entries.get(&slot) {
            entry
                .check_addresses(slot)
                .inspect_err(|_| self.record(slot, "overlap"))?;
        }
        let worker = Worker::start(&self.store.root, slot, registered).inspect_err(|_| {
            self.record(slot, "start_failed");
        })?;
        self.workers.insert(slot, worker);
        self.retry.remove(&slot);
        self.record(slot, "started");
        Ok(())
    }

    pub fn stop(&mut self, slot: u8) {
        self.retry.remove(&slot);
        if self.workers.remove(&slot).is_some() {
            self.record(slot, "stopped");
        }
    }

    pub fn tick(&mut self) {
        for slot in 0..=15 {
            if let Some(worker) = self.workers.get_mut(&slot) {
                let before = worker.stats.sessions.iter().filter(|s| s.connected).count();
                if worker.update(Duration::from_secs(2)).is_err() {
                    self.stop(slot);
                    self.record(slot, "interrupted");
                    self.retry.insert(slot, Instant::now() + RETRY);
                } else {
                    let now = worker.stats.sessions.iter().filter(|s| s.connected).count();
                    if now > before {
                        self.record(slot, "connected");
                    }
                    if now < before {
                        self.record(slot, "disconnected");
                    }
                }
                continue;
            }
            if self.retry.get(&slot).is_some_and(|at| Instant::now() < *at) {
                continue;
            }
            self.resume(slot);
        }
    }

    pub fn resume(&mut self, slot: u8) {
        let Some(entry) = self.entries.get(&slot) else {
            return;
        };
        if entry.enabled
            && !self.workers.contains_key(&slot)
            && self.start(slot, entry.registered).is_err()
        {
            self.retry.insert(slot, Instant::now() + RETRY);
        }
    }
}

pub(super) fn run(root: &Path) -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut service = Service::open(root)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut term = signal(SignalKind::terminate())?;
            loop {
                service.tick();
                tokio::select! {
                    _ = term.recv()=> break,
                    res = tokio::signal::ctrl_c()=> {res?; break;},
                    _ = tokio::time::sleep(Duration::from_secs(2))=>(),
                }
            }
            Ok(())
        })
}
