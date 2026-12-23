//! Wrong one-time codes. Whoever holds the administrator key may guess six
//! digits, so every five wrong codes in a row start a longer pause.
use std::time::{Duration, Instant};

pub(super) const LIMIT: u32 = 5;
const LONGEST: u32 = 60;

/// What was proven before the code. Every way has a pause of its own: a
/// stolen administrator key must not keep out the owner of a passkey.
#[derive(Clone, Copy)]
pub(in super::super) enum Way {
    Admin,
    #[cfg_attr(not(feature = "panel-passkeys"), allow(dead_code))]
    Passkey,
    Session,
}

/// Wrong codes in a row for one way.
#[derive(Default)]
pub(super) struct Row {
    wrong: u32,
    until: Option<Instant>,
}

impl Row {
    /// Whole seconds until the next code is accepted, rounded up.
    pub(super) fn wait(&self, at: Instant) -> Option<u64> {
        let left = self.until?.saturating_duration_since(at);
        (!left.is_zero()).then(|| left.as_millis().div_ceil(1000) as u64)
    }

    pub(super) fn wrong(&mut self, at: Instant) {
        self.wrong = self.wrong.saturating_add(1);
        if self.wrong.is_multiple_of(LIMIT) {
            let minutes = LONGEST.min(1 << (self.wrong / LIMIT - 1).min(6));
            self.until = Some(at + Duration::from_secs(u64::from(minutes) * 60));
        }
    }
}

#[derive(Default)]
pub(in super::super) struct Attempts {
    rows: [Row; 3],
    /// Wrong codes at a login since the last successful one.
    unseen: u32,
}

impl Attempts {
    pub(super) fn wait(&self, way: Way) -> Option<u64> {
        self.rows[way as usize].wait(Instant::now())
    }

    pub(super) fn wrong(&mut self, way: Way) {
        self.rows[way as usize].wrong(Instant::now());
        if !matches!(way, Way::Session) {
            self.unseen = self.unseen.saturating_add(1);
        }
    }

    pub(super) fn right(&mut self, way: Way) {
        self.rows[way as usize] = Row::default();
    }

    /// For the operator who has just signed in, once.
    pub(in super::super) fn report(&mut self) -> u32 {
        std::mem::take(&mut self.unseen)
    }

    #[cfg(test)]
    pub(super) fn untouched(&self) -> bool {
        self.unseen == 0 && self.rows.iter().all(|row| row.wrong == 0)
    }
}
