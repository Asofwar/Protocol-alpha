//! Connection journal (`ROADMAP.md` T-27): what a tunnel tried, what the
//! server answered and why the connection failed or was lost, for the user
//! of an app to read.
//!
//! It holds events with a code and a few values, not log text, so that the
//! apps can explain them in the user's language. The tunnel reports them
//! through [`TunnelJournal`]; the desktop service and the Android bridge
//! give them out as a [`Page`].
//!
//! Keys, PSKs, the secret HTTPS path and packet contents never get here
//! (`CLAUDE.md` §6.6). Server addresses and tunnel names do: whoever may
//! read the journal may read the profiles too.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::client::Transport;

/// Most entries kept; the oldest go first.
pub const MAX_ENTRIES: usize = 500;

/// Longest text of a value, in characters; the rest is cut.
pub const MAX_TEXT: usize = 300;

/// Most bytes of entries in one [`Page`]. With the rest of the answer it
/// fits in one line of the control channel
/// ([`crate::service::protocol::MAX_LINE`]).
const PAGE_BYTES: usize = 64 * 1024;

/// A repeated event is counted in the entry it repeats if that entry is not
/// older than this.
const REPEAT_WITHIN_MS: u64 = 10 * 60 * 1000;

/// Entries of repeated events in a row above which an event is counted in an
/// older entry even if a newer one says the opposite: a connection that goes
/// up and down all night must not push everything else out.
const MAX_ROW: usize = 50;

/// Lines in the file above which it is written anew: a repeated event adds
/// a line of its own.
const MAX_LINES: usize = 2 * MAX_ENTRIES;

/// Longest line read back from the file; no entry comes near.
const MAX_LINE_LEN: usize = 8 * 1024;

/// Most bytes read back from the file.
const MAX_FILE_LEN: u64 = (MAX_LINES * MAX_LINE_LEN) as u64;

/// How bad an event is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// The normal course of things.
    Info,
    /// Something does not work, and the tunnel goes on trying.
    Warn,
    /// The tunnel stopped.
    Error,
}

/// Why an HTTPS connection to the server was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsFailure {
    /// The server name in the profile is not a valid name or address.
    Host,
    /// The server name has no address.
    Dns,
    /// No answer in time.
    Timeout,
    /// The TCP connection was refused or there is no way to the server.
    Tcp,
    /// The certificate of the server is not accepted.
    Certificate,
    /// The TLS handshake failed for another reason.
    Tls,
    /// The server answered with another HTTP status than expected.
    Status,
    /// The server does not offer HTTP/2, which the profile requires.
    NoHttp2,
    /// The exchange inside TLS failed.
    Protocol,
}

/// Stable findings of the TLS verifier. No certificate names or chain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateIssue {
    /// The chain did not lead to a trusted authority.
    UnknownIssuer,
    /// The validity period ended.
    Expired,
    /// The validity period has not started.
    NotYetValid,
    /// The name or address did not match the certificate.
    NameMismatch,
    /// The certificate was revoked.
    Revoked,
    /// Keep the event if a newer service knows more issues.
    #[serde(other)]
    Unknown,
}

/// The last operation observed on a live HTTPS connection. Only stable
/// categories go into the journal, never a message or a peer's close text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsLoss {
    /// The interface no longer owns the local address of the socket.
    AddressLost,
    /// The local sender of the outgoing queue went away.
    QueueClosed,
    /// Sending a WebSocket message failed.
    WriteFailed,
    /// The send deadline expired without progress.
    WriteTimeout,
    /// The HTTP/2 request body stopped accepting data.
    RequestClosed,
    /// Reading a WebSocket message or an HTTP/2 frame failed.
    ReadFailed,
    /// The HTTP/2 record length was invalid (SPEC.md §12.4.2).
    InvalidRecord,
    /// The incoming stream reached its end.
    StreamEnded,
    /// Preserve the rest of an entry written by a newer service.
    #[serde(other)]
    Unknown,
}

/// A lifecycle callback reported by the client. The platform does not tell
/// us who revoked permission or why an active service was destroyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The app or a notification requested a stop.
    Requested,
    /// A new start replaced the existing connection.
    Replaced,
    /// Android called VpnService.onRevoke.
    PermissionRevoked,
    /// Android destroyed the service while a tunnel was still running.
    ServiceDestroyed,
    /// A journal from a newer client.
    #[serde(other)]
    Unknown,
}

/// One event. Its `code` is the name in snake case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Event {
    /// The service started.
    ServiceStarted {
        /// Its version.
        version: String,
    },
    /// The service is about to end. Without this entry before a
    /// [`Event::ServiceStarted`] it was killed or the computer lost power.
    ServiceStopped,
    /// A tunnel was started.
    Start {
        /// True when the system started it by itself: the service after a
        /// restart, or Android with an always-on VPN. False when the app
        /// did, for the user or by the rules of its auto-connect.
        restored: bool,
    },
    /// The network interface is up and the tunnel looks for the server.
    Connecting {
        /// UDP address of the server, if the profile uses UDP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp: Option<String>,
        /// Name and port of the HTTPS server, if the profile uses HTTPS.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        https: Option<String>,
    },
    /// The server leaves handshakes unanswered.
    NoAnswer {
        /// Transport they were sent on.
        transport: Transport,
        /// Address they were sent to.
        server: String,
    },
    /// A session with the server is up.
    Connected {
        /// Its transport.
        transport: Transport,
        /// Address of the server.
        server: String,
    },
    /// The tunnel works over another transport now.
    Moved {
        /// The transport before.
        from: Transport,
        /// The transport now.
        to: Transport,
        /// Address of the server.
        server: String,
    },
    /// The session ended and the server does not answer. A session that
    /// ends because nothing was sent is not an event.
    Lost {
        /// The transport it ran on.
        transport: Transport,
    },
    /// The computer has no network that leads to the server.
    Offline,
    /// The computer is on another network, or on one again.
    NetworkChanged,
    /// UDP does not work, HTTPS is tried.
    HttpsOn,
    /// The HTTPS connection is up; the handshake with the server follows.
    HttpsConnected {
        /// Address of the server.
        server: String,
        /// `h2` or `websocket`.
        framing: String,
    },
    /// An attempt to connect over HTTPS failed.
    HttpsFailed {
        /// What went wrong.
        reason: HttpsFailure,
        /// The HTTP status for [`HttpsFailure::Status`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        /// Present for a recognized certificate verification failure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_issue: Option<CertificateIssue>,
        /// The error of the system or the TLS library.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The HTTPS connection was cut.
    HttpsLost {
        /// Address of the server.
        server: String,
        /// Observed cause, absent in older journals.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<HttpsLoss>,
        /// Actual framing on this connection, not the preference in the profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        framing: Option<String>,
        /// Scheduled wait. A network change or shutdown may interrupt it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_ms: Option<u64>,
    },
    /// The name of the HTTPS server had no address when the tunnel started;
    /// it is looked up again while the tunnel tries UDP.
    HttpsNoAddress {
        /// The name.
        host: String,
    },
    /// The system does not use the DNS servers of the profile.
    DnsNotApplied,
    /// The system refused to send packets to the server.
    SendFailed {
        /// The error of the system.
        error: String,
    },
    /// The tunnel ended with an error.
    Failed {
        /// The error, as the app shows it in the tunnel state.
        error: String,
    },
    /// The tunnel is started again after an error.
    Retry {
        /// Pause before the next start.
        delay_secs: u64,
    },
    /// The tunnel was stopped.
    Stopped {
        /// Absent on the desktop and in logs from older Android builds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<StopReason>,
    },
}

impl Event {
    fn level(&self) -> Level {
        match self {
            Self::ServiceStarted { .. }
            | Self::ServiceStopped
            | Self::Start { .. }
            | Self::Connecting { .. }
            | Self::Connected { .. }
            | Self::Moved { .. }
            | Self::NetworkChanged
            | Self::HttpsOn
            | Self::HttpsConnected { .. }
            | Self::Retry { .. }
            | Self::Stopped {
                reason:
                    None | Some(StopReason::Requested | StopReason::Replaced | StopReason::Unknown),
            } => Level::Info,
            Self::Stopped {
                reason: Some(StopReason::PermissionRevoked | StopReason::ServiceDestroyed),
            }
            | Self::NoAnswer { .. }
            | Self::Lost { .. }
            | Self::Offline
            | Self::HttpsFailed { .. }
            | Self::HttpsLost { .. }
            | Self::HttpsNoAddress { .. }
            | Self::DnsNotApplied
            | Self::SendFailed { .. } => Level::Warn,
            Self::Failed { .. } => Level::Error,
        }
    }

    /// True for what a tunnel without a connection reports over and over:
    /// such events are counted in one entry, so that hours without a server
    /// do not push everything else out of the journal.
    fn repeats(&self) -> bool {
        matches!(
            self,
            Self::Connecting { .. }
                | Self::NoAnswer { .. }
                | Self::HttpsConnected { .. }
                | Self::HttpsFailed { .. }
                | Self::HttpsLost { .. }
                | Self::HttpsNoAddress { .. }
                | Self::DnsNotApplied
                | Self::SendFailed { .. }
                | Self::Failed { .. }
                | Self::Retry { .. }
        )
    }

    /// True if `event`, told after this one, is news even if it was told
    /// before: the last entry has to say if HTTPS works.
    fn undoes(&self, event: &Self) -> bool {
        matches!(
            (self, event),
            (Self::HttpsConnected { .. }, Self::HttpsFailed { .. })
                | (Self::HttpsFailed { .. }, Self::HttpsConnected { .. })
        )
    }

    /// Cuts long texts and takes line breaks and other control characters
    /// out of them: some come from the system or the server.
    fn clean(&mut self) {
        match self {
            Self::ServiceStarted { version: text }
            | Self::NoAnswer { server: text, .. }
            | Self::Connected { server: text, .. }
            | Self::Moved { server: text, .. }
            | Self::HttpsNoAddress { host: text }
            | Self::SendFailed { error: text }
            | Self::Failed { error: text } => clean(text),
            Self::HttpsLost {
                server, framing, ..
            } => {
                clean(server);
                framing.iter_mut().for_each(clean);
            }
            Self::HttpsConnected { server, framing } => {
                clean(server);
                clean(framing);
            }
            Self::Connecting { udp, https } => {
                udp.iter_mut().chain(https).for_each(clean);
            }
            Self::HttpsFailed { detail, .. } => detail.iter_mut().for_each(clean),
            Self::ServiceStopped
            | Self::Start { .. }
            | Self::Lost { .. }
            | Self::Offline
            | Self::NetworkChanged
            | Self::HttpsOn
            | Self::DnsNotApplied
            | Self::Retry { .. }
            | Self::Stopped { .. } => {}
        }
    }
}

fn clean(text: &mut String) {
    if text.chars().count() > MAX_TEXT || text.chars().any(char::is_control) {
        *text = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_TEXT)
            .collect();
    }
}

/// An event with its time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Number of the entry, growing.
    pub seq: u64,
    /// When it happened, milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// When it happened for the last time; `time_ms` unless repeated.
    pub last_ms: u64,
    /// How many times it happened.
    pub count: u64,
    /// How bad it is.
    pub level: Level,
    /// Name of the tunnel, `None` for events of the service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<String>,
    /// What happened.
    pub event: Event,
}

/// Entries that are new or changed since a reader last asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Page {
    /// Identifies the running journal. When it differs from the one before,
    /// the reader drops what it has and reads from 0.
    pub journal: u32,
    /// Pass this as `after` to [`Journal::read`] next time.
    pub next: u64,
    /// Entries with a smaller `seq` are gone: too old, or cleared.
    pub first: u64,
    /// More entries wait: read again at once.
    pub more: bool,
    /// The entries, in the order they changed. One with a known `seq`
    /// replaces the older copy.
    pub entries: Vec<Entry>,
}

/// The journal: the last [`MAX_ENTRIES`] events, in memory and, if it was
/// opened from a file, on disk.
#[derive(Debug)]
pub struct Journal {
    id: u32,
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    /// By `seq`.
    entries: VecDeque<Kept>,
    next_seq: u64,
    /// Number of the last change.
    rev: u64,
    file: Option<JournalFile>,
}

#[derive(Debug)]
struct Kept {
    entry: Entry,
    /// The change that wrote the entry last.
    rev: u64,
    /// The file has an older count of this entry.
    unsaved: bool,
}

impl Default for Journal {
    fn default() -> Self {
        Self::new()
    }
}

impl Journal {
    /// An empty journal that lives in memory only.
    #[must_use]
    pub fn new() -> Self {
        Self::with(Vec::new(), None)
    }

    /// The journal kept in the file `path`, readable only by its owner.
    /// Never fails: what cannot be read is left out, and what cannot be
    /// written stays in memory. The directory must exist and be closed to
    /// other users.
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let mut file = JournalFile {
            path: path.into(),
            lines: 0,
        };
        let entries = file.load();
        // Without the lines that were left out: a half one at the end would
        // swallow the next event.
        if file.path.exists() {
            file.rewrite(entries.iter());
        }
        Self::with(entries, Some(file))
    }

    fn with(entries: Vec<Entry>, file: Option<JournalFile>) -> Self {
        let count = entries.len() as u64;
        Self {
            id: OsRng.next_u32(),
            inner: Mutex::new(Inner {
                entries: entries
                    .into_iter()
                    .map(|entry| Kept {
                        rev: entry.seq,
                        entry,
                        unsaved: false,
                    })
                    .collect(),
                next_seq: count + 1,
                rev: count,
                file,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic of another thread leaves at worst one event unwritten.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `event`, of `tunnel` or of the service itself.
    pub fn note(&self, tunnel: Option<&str>, event: Event) {
        self.note_at(tunnel, event, now_ms());
    }

    fn note_at(&self, tunnel: Option<&str>, mut event: Event, now: u64) {
        event.clean();
        let mut inner = self.lock();
        let inner = &mut *inner;
        inner.rev += 1;
        let rev = inner.rev;
        let row = inner
            .entries
            .iter()
            .rev()
            .take_while(|kept| kept.entry.event.repeats())
            .count();
        let again = inner
            .entries
            .iter_mut()
            .rev()
            .take_while(|kept| kept.entry.event.repeats())
            .filter(|kept| kept.entry.tunnel.as_deref() == tunnel)
            .take_while(|kept| row >= MAX_ROW || !kept.entry.event.undoes(&event))
            .find(|kept| kept.entry.event == event)
            .filter(|kept| now.saturating_sub(kept.entry.last_ms) <= REPEAT_WITHIN_MS);
        if let Some(kept) = again {
            kept.rev = rev;
            kept.entry.count = kept.entry.count.saturating_add(1);
            kept.entry.last_ms = kept.entry.last_ms.max(now);
            // The disk need not see every one of thousands: the final count
            // follows with the event that ends the row.
            kept.unsaved = !kept.entry.count.is_power_of_two();
            if !kept.unsaved {
                let entry = kept.entry.clone();
                inner.save(&entry);
            }
            return;
        }
        if !event.repeats() {
            inner.save_counts();
        }
        let entry = Entry {
            seq: inner.next_seq,
            time_ms: now,
            last_ms: now,
            count: 1,
            level: event.level(),
            tunnel: tunnel.map(str::to_owned),
            event,
        };
        inner.next_seq += 1;
        if inner.entries.len() >= MAX_ENTRIES {
            inner.entries.pop_front();
        }
        inner.entries.push_back(Kept {
            entry: entry.clone(),
            rev,
            unsaved: false,
        });
        inner.save(&entry);
    }

    /// What changed after the change `after`: 0, or [`Page::next`] of the
    /// page before.
    #[must_use]
    pub fn read(&self, after: u64) -> Page {
        let inner = self.lock();
        let mut changed: Vec<&Kept> = inner.entries.iter().filter(|k| k.rev > after).collect();
        changed.sort_by_key(|kept| kept.rev);
        let mut page = Page {
            journal: self.id,
            next: inner.rev,
            first: inner
                .entries
                .front()
                .map_or(inner.next_seq, |kept| kept.entry.seq),
            more: false,
            entries: Vec::new(),
        };
        let mut size = 0;
        let mut last = after;
        for kept in changed {
            size += line_of(&kept.entry).len();
            if size > PAGE_BYTES && !page.entries.is_empty() {
                page.more = true;
                page.next = last;
                break;
            }
            last = kept.rev;
            page.entries.push(kept.entry.clone());
        }
        page
    }

    /// Forgets every entry.
    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.entries.clear();
        inner.rev += 1;
        if let Some(file) = &mut inner.file {
            file.remove();
        }
    }
}

impl Inner {
    /// Writes the final counts of the row of repeated events at the end:
    /// nothing is added to them once another event follows.
    fn save_counts(&mut self) {
        let row = self.entries.iter_mut().rev();
        let mut unsaved: Vec<Entry> = row
            .take_while(|kept| kept.entry.event.repeats())
            .filter_map(|kept| std::mem::take(&mut kept.unsaved).then(|| kept.entry.clone()))
            .collect();
        unsaved.reverse();
        for entry in &unsaved {
            self.save(entry);
        }
    }

    /// Writes a new or changed entry to the file, if there is one.
    fn save(&mut self, entry: &Entry) {
        let Some(file) = &mut self.file else { return };
        if file.lines >= MAX_LINES {
            file.rewrite(self.entries.iter().map(|kept| &kept.entry));
        } else {
            file.append(entry);
        }
    }
}

/// One entry per line, in JSON. A repeated event is written again under its
/// `seq`; the last line with a `seq` counts.
#[derive(Debug)]
struct JournalFile {
    path: PathBuf,
    /// Lines in the file; [`MAX_LINES`] makes the next write replace it.
    lines: usize,
}

impl JournalFile {
    /// The entries of the file, numbered from 1. Lines that make no sense,
    /// like the last one after a power cut, are left out.
    fn load(&self) -> Vec<Entry> {
        let mut data = Vec::new();
        let read =
            fs::File::open(&self.path).and_then(|f| f.take(MAX_FILE_LEN).read_to_end(&mut data));
        if let Err(err) = read {
            if err.kind() != io::ErrorKind::NotFound {
                debug!(%err, "cannot read the connection journal");
            }
        }
        let mut entries: Vec<Entry> = Vec::new();
        for line in data.split(|b| *b == b'\n') {
            if line.len() > MAX_LINE_LEN {
                continue;
            }
            let Ok(entry) = serde_json::from_slice::<Entry>(line) else {
                continue;
            };
            // A repeated event is close to the end.
            let mut recent = entries.iter_mut().rev().take(MAX_LINES);
            match recent.find(|e| e.seq == entry.seq) {
                Some(older) => *older = entry,
                None => entries.push(entry),
            }
        }
        let extra = entries.len().saturating_sub(MAX_ENTRIES);
        entries.drain(..extra);
        for (seq, entry) in (1..).zip(&mut entries) {
            entry.seq = seq;
        }
        entries
    }

    fn append(&mut self, entry: &Entry) {
        let written = private_file(OpenOptions::new().append(true), &self.path)
            .and_then(|mut file| file.write_all(&line_of(entry)));
        match written {
            Ok(()) => self.lines += 1,
            Err(err) => self.failed(&err),
        }
    }

    /// Replaces the file by one with `entries` alone.
    fn rewrite<'a>(&mut self, entries: impl Iterator<Item = &'a Entry>) {
        let mut data = Vec::new();
        let mut lines = 0;
        for entry in entries {
            data.extend_from_slice(&line_of(entry));
            lines += 1;
        }
        let tmp = self.path.with_extension("tmp");
        // On the disk before it takes the place of the old one: a power cut
        // must not leave an empty journal.
        let written = private_file(OpenOptions::new().write(true).truncate(true), &tmp)
            .and_then(|mut file| {
                file.write_all(&data)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&tmp, &self.path));
        match written {
            Ok(()) => self.lines = lines,
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                self.failed(&err);
            }
        }
    }

    fn remove(&mut self) {
        match fs::remove_file(&self.path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => self.failed(&err),
            _ => self.lines = 0,
        }
    }

    /// The journal goes on in memory. The next event writes the whole file:
    /// this write may have left half a line.
    fn failed(&mut self, err: &io::Error) {
        debug!(%err, "cannot write the connection journal");
        self.lines = MAX_LINES;
    }
}

/// Opens `path` with `options`, creating it readable only by its owner. On
/// Windows it takes the access rights of its directory.
fn private_file(options: &mut OpenOptions, path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.create(true).open(path)
}

fn line_of(entry: &Entry) -> Vec<u8> {
    // Plain structs always serialize.
    let mut line = serde_json::to_vec(entry).unwrap_or_default();
    line.push(b'\n');
    line
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or_default()
}

/// The journal as one tunnel writes to it.
#[derive(Debug, Clone)]
pub struct TunnelJournal {
    journal: Arc<Journal>,
    tunnel: Arc<str>,
}

impl TunnelJournal {
    /// Events of the tunnel named `tunnel` go to `journal`.
    #[must_use]
    pub fn new(journal: Arc<Journal>, tunnel: &str) -> Self {
        Self {
            journal,
            tunnel: tunnel.into(),
        }
    }

    /// Adds `event`.
    pub fn note(&self, event: Event) {
        self.journal.note(Some(&self.tunnel), event);
    }
}

#[cfg(test)]
mod tests;
