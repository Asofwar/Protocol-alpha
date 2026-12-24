//! The connection journal of the app (`ROADMAP.md` T-27, `docs/android.md`).
//!
//! One journal for all tunnels of the process, in a file in the app's
//! private storage. The client loop writes down how a connection goes
//! ([`alpha_cli::journal`]); the app adds what only it knows: who started
//! the tunnel, and why the system refused one. Until [`open`] is called
//! nothing is kept, and tunnels run as without a journal.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use alpha_cli::journal::{Event, Journal, TunnelJournal};

static JOURNAL: Mutex<Option<Arc<Journal>>> = Mutex::new(None);

fn journal() -> Option<Arc<Journal>> {
    // The lock only guards the assignment of an `Arc`.
    JOURNAL
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Opens the journal kept in the file `path`. Only the first call counts:
/// a second journal on the same file would overwrite the first one.
pub fn open(path: impl Into<PathBuf>) {
    let mut journal = JOURNAL.lock().unwrap_or_else(PoisonError::into_inner);
    if journal.is_none() {
        *journal = Some(Arc::new(Journal::open(path)));
    }
}

/// Where the tunnel named `tunnel` writes; `None` without a journal.
#[must_use]
pub fn of_tunnel(tunnel: &str) -> Option<TunnelJournal> {
    journal().map(|journal| TunnelJournal::new(journal, tunnel))
}

/// Adds an event of the app, given as the JSON object the journal gives
/// out, such as `{"code":"start","restored":false}`. One that is not in
/// [`Event`] is left out: a mistake in the app must not stop a tunnel.
pub fn note(tunnel: Option<&str>, event: &str) {
    if let (Some(journal), Ok(event)) = (journal(), serde_json::from_str::<Event>(event)) {
        journal.note(tunnel, event);
    }
}

/// The page of entries that changed after `after`, as JSON
/// ([`alpha_cli::journal::Page`]); `None` without a journal.
#[must_use]
pub fn read(after: u64) -> Option<String> {
    serde_json::to_string(&journal()?.read(after)).ok()
}

/// Forgets every entry.
pub fn clear() {
    if let Some(journal) = journal() {
        journal.clear();
    }
}
