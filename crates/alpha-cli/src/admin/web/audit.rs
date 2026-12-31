//! Bounded activity log. Only store enumerated actions and public numbers.
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use hyper::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};

use super::{
    super::{bounded, now, save_json},
    fail,
    request::Choice,
    respond, Action, Reply, Result, State, JSON,
};

const LIMIT: usize = 200;
const MAX_BYTES: usize = 64 * 1024;

// Keep the existing event readable after rollback. Source indexes are 0–7
// and the reserve is 9, so 8 cannot name an individual segment.
const WHOLE_CASCADE: u8 = 8;

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(
    rename_all = "snake_case",
    tag = "action",
    content = "number",
    deny_unknown_fields
)]
/// A panel operation. Numbers refer to public profile IDs or zero-based hops.
pub(super) enum Event {
    LoginToken,
    LoginTotp,
    LoginPasskey,
    LoginPasskeyTotp,
    Logout,
    Revoke,
    RevokeOthers,
    BeginTotp,
    EnableTotp,
    DisableTotp,
    BeginPasskey,
    AddPasskey,
    RemovePasskey,
    IssueServer(u8),
    CancelServer,
    TakeInvite(u8),
    LabelNode(u8),
    ExitPrimary,
    ExitReserve,
    ExitAuto,
    TransportTcp(u8),
    TransportUdp(u8),
    Speedtest(u8),
    Create,
    Rate(u64),
    Quota(u64),
    ClientPath(u64),
    Terms(u64),
    Rename(u64),
    Resume(u64),
    Pause(u64),
    Offer,
    CancelOffer,
    Claim,
    Reissue(u64),
    Delete(u64),
}

impl Event {
    /// Attach only an internal marker. The HTTP layer records it after handler locks drop.
    pub(super) fn mark(self, mut reply: Reply) -> Reply {
        // Ignore 401s from missing or expired sessions to prevent anonymous log spam.
        // A bad admin token also returns 401 and shares the failed-login budget.
        if reply.status() != StatusCode::UNAUTHORIZED || matches!(self, Self::LoginToken) {
            reply.extensions_mut().insert(self);
        }
        reply
    }

    fn outcome(self, status: StatusCode) -> Outcome {
        if status.is_client_error() {
            Outcome::Denied
        } else if status.is_success()
            && !matches!(self, Self::TransportTcp(_) | Self::TransportUdp(_))
        {
            Outcome::Ok
        } else {
            // A queued transport switch or a lost RPC reply cannot confirm the final state.
            Outcome::Unknown
        }
    }

    /// Discard names, grants, request bodies and all read-only activity.
    pub(super) fn request(action: &Action) -> Option<Self> {
        Some(match *action {
            Action::Snapshot {}
            | Action::History { .. }
            | Action::Metrics {}
            | Action::ReleaseStatus { .. } => return None,
            // Logged without identifiers by the local agent. A new on-disk
            // event would prevent an older panel from opening its audit log.
            Action::ApplyPrepared { .. } => return None,
            Action::TakeInvite { hop } => Self::TakeInvite(hop),
            Action::LabelNode { hop, .. } => Self::LabelNode(hop),
            Action::SelectExit { mode, .. } => match mode {
                Choice::Primary => Self::ExitPrimary,
                Choice::Reserve => Self::ExitReserve,
                Choice::Auto => Self::ExitAuto,
            },
            Action::Transport { hop, tcp: true } => Self::TransportTcp(hop),
            Action::Transport { hop, tcp: false } => Self::TransportUdp(hop),
            Action::Speedtest { hop } => Self::Speedtest(hop),
            Action::SpeedtestChain { .. } => Self::Speedtest(WHOLE_CASCADE),
            Action::Create { .. } => Self::Create,
            Action::Rate { id, .. } => Self::Rate(id),
            Action::Quota { id, .. } => Self::Quota(id),
            Action::ClientPath { id, .. } => Self::ClientPath(id),
            // Keep the on-disk event readable by panels predating router labels.
            Action::Terms { id, .. } | Action::ClientPlatform { id, .. } => Self::Terms(id),
            Action::Rename { id, .. } => Self::Rename(id),
            Action::Access {
                id, enabled: true, ..
            } => Self::Resume(id),
            Action::Access {
                id, enabled: false, ..
            } => Self::Pause(id),
            Action::Offer { enable: true, .. } => Self::Offer,
            Action::Offer { enable: false, .. } => Self::CancelOffer,
            Action::Claim { .. } => Self::Claim,
            Action::Reissue { id, .. } => Self::Reissue(id),
            Action::Delete { id, .. } => Self::Delete(id),
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
/// Unknown includes accepted operations without confirmation of completion.
pub(super) enum Outcome {
    Ok,
    Denied,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    at: u64,
    event: Event,
    outcome: Outcome,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Who failed to sign in. Each kind has a budget of its own, so anonymous
/// noise never hides that someone already has the administrator key.
enum Failure {
    Anonymous,
    /// The key or the passkey was right, the one-time code was not.
    Code,
}

impl Entry {
    fn failed_login(&self) -> Option<Failure> {
        if matches!(self.outcome, Outcome::Ok) {
            return None;
        }
        match self.event {
            Event::LoginToken | Event::LoginPasskey => Some(Failure::Anonymous),
            Event::LoginTotp | Event::LoginPasskeyTotp => Some(Failure::Code),
            _ => None,
        }
    }
}

#[derive(Default)]
/// Newest entries first. The default is an in-memory log for tests.
pub(super) struct Audit {
    path: Option<PathBuf>,
    entries: VecDeque<Entry>,
    warning: bool,
    last_failure: [Option<Instant>; 2],
}

impl Audit {
    /// Load a private log without replacing unreadable history on failure.
    pub(super) fn open(dir: &Path) -> Self {
        let path = dir.join("audit.json");
        match load(&path) {
            Ok(entries) => Self {
                path: Some(path),
                entries,
                ..Self::default()
            },
            // Preserve unreadable history for recovery. Never replace it with an empty file.
            Err(_) => Self {
                warning: true,
                ..Self::default()
            },
        }
    }

    // Report whether a write is needed before submitting work to the blocking pool.
    fn record(&mut self, event: Event, outcome: Outcome) -> bool {
        let entry = Entry {
            at: now(),
            event,
            outcome,
        };
        if let Some(kind) = entry.failed_login() {
            // One budget per kind for all methods, including disk writes.
            let last = &mut self.last_failure[kind as usize];
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return false;
            }
            *last = Some(Instant::now());
            // Even a prolonged flood must not evict the entire operator history.
            let mut failures = 0;
            self.entries.retain(|e| {
                if e.failed_login() != Some(kind) {
                    return true;
                }
                failures += 1;
                failures < 16
            });
        }
        self.entries.truncate(LIMIT - 1);
        self.entries.push_front(entry);
        if self.path.is_none() {
            return false;
        }
        // A cancelled blocking job must not look like a successful write.
        self.warning = true;
        true
    }

    fn flush(&mut self) {
        if let Some(path) = &self.path {
            self.warning = save_json(path, &self.entries).is_err();
        }
    }

    /// Expose only the events and whether persistence needs attention.
    pub(super) fn list(&self) -> impl Serialize + '_ {
        #[derive(Serialize)]
        struct Report<'a> {
            entries: &'a VecDeque<Entry>,
            warning: bool,
        }
        Report {
            entries: &self.entries,
            warning: self.warning,
        }
    }
}

impl State {
    /// Never hold a session or key lock during persistence. Serialize generations
    /// before dispatching blocking I/O, so even concurrent writers stay ordered.
    pub(super) async fn audit_reply(&self, mut reply: Reply) -> Reply {
        if let Some(event) = reply.extensions_mut().remove::<Event>() {
            let mut audit = self.audit.clone().lock_owned().await;
            if audit.record(event, event.outcome(reply.status())) {
                let _ = tokio::task::spawn_blocking(move || audit.flush()).await;
            }
        }
        reply
    }

    /// Recheck access after waiting behind any slow write. The owner may have
    /// revoked this session while the snapshot was pending.
    pub(super) async fn audit_report(&self, headers: &HeaderMap) -> Reply {
        let data = serde_json::to_vec(&self.audit.lock().await.list());
        if !self.authorize(headers, false) {
            return fail(StatusCode::UNAUTHORIZED, "login");
        }
        match data {
            Ok(data) => respond(StatusCode::OK, JSON, data),
            Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        }
    }
}

fn load(path: &Path) -> Result<VecDeque<Entry>> {
    let private = |m: &fs::Metadata| {
        m.mode() & 0o077 == 0 && m.uid() == nix::unistd::Uid::effective().as_raw()
    };
    if !private(&fs::metadata(path.parent().ok_or("missing parent")?)?) {
        return Err("insecure audit directory".into());
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(VecDeque::new()),
        result => result?,
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private(&metadata) {
        return Err("insecure audit file".into());
    }
    let entries: VecDeque<Entry> = serde_json::from_slice(&bounded(file, MAX_BYTES)?)?;
    if entries.len() > LIMIT {
        return Err("too many audit entries".into());
    }
    Ok(entries)
}

#[cfg(test)]
#[path = "audit/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "audit/http.rs"]
mod http;
