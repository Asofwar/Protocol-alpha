//! Sliding-window replay protection (`SPEC.md` §5).
//!
//! Callers MUST check with [`ReplayWindow::check`] before verifying AEAD and
//! call [`ReplayWindow::update`] only **after** AEAD verification succeeds
//! (`SPEC.md` §5, `CLAUDE.md` §6.9).

use crate::constants::REPLAY_WINDOW_SIZE;
use crate::AlphaError;

const WORDS: usize = (REPLAY_WINDOW_SIZE as usize) / 64;
const _: () = assert!(REPLAY_WINDOW_SIZE > 0 && REPLAY_WINDOW_SIZE.is_multiple_of(64));

// Every counter in the active window has a distinct slot (SPEC.md §5).
fn slot(counter: u64) -> (usize, u64) {
    let index = counter % REPLAY_WINDOW_SIZE;
    ((index / 64) as usize, index % 64)
}

/// A fixed-size sliding bitmap window tracking seen packet counters.
///
/// Covers `REPLAY_WINDOW_SIZE` (2048) counters ending at the highest accepted
/// counter. Zero allocations, no panics, safe against `u64` overflow.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u64,
    initialized: bool,
    bitmap: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Creates an empty replay window with no packets accepted yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest: 0,
            initialized: false,
            bitmap: [0u64; WORDS],
        }
    }

    /// Checks whether `counter` is acceptable without mutating state.
    ///
    /// Returns `Err(AlphaError::ReplayedPacket)` if the counter was already
    /// accepted or is too old (outside the 2048-packet window).
    pub fn check(&self, counter: u64) -> Result<(), AlphaError> {
        if !self.initialized {
            return Ok(());
        }

        if counter > self.highest {
            return Ok(());
        }

        let diff = self.highest - counter;
        if diff >= REPLAY_WINDOW_SIZE {
            return Err(AlphaError::ReplayedPacket);
        }

        let (word_idx, bit_idx) = slot(counter);
        if (self.bitmap[word_idx] & (1u64 << bit_idx)) != 0 {
            return Err(AlphaError::ReplayedPacket);
        }

        Ok(())
    }

    /// Records `counter` as accepted after successful AEAD verification.
    ///
    /// Returns `Err(AlphaError::ReplayedPacket)` if the counter is now a replay
    /// or outside the window (for example, when another packet advanced the
    /// window concurrently).
    pub fn update(&mut self, counter: u64) -> Result<(), AlphaError> {
        self.check(counter)?;

        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
        } else if counter > self.highest {
            // The arriving counter overwrites its own slot. Only skipped
            // counters need clearing when old slots re-enter the window.
            if counter - self.highest > 1 {
                self.clear_gap(counter);
            }
            self.highest = counter;
        }
        let (word, bit) = slot(counter);
        self.bitmap[word] |= 1u64 << bit;

        Ok(())
    }

    /// Returns the highest accepted counter, or `None` if empty.
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest)
        } else {
            None
        }
    }

    fn clear_gap(&mut self, counter: u64) {
        if counter - self.highest >= REPLAY_WINDOW_SIZE {
            self.bitmap.fill(0);
            return;
        }

        // Only called for a gap of at least one missing counter.
        let first = self.highest + 1;
        let last = counter - 1;
        let (start, low) = slot(first);
        let (end, high) = slot(last);
        let from_low = u64::MAX << low;
        let to_high = u64::MAX >> (63 - high);
        if first / 64 == last / 64 {
            self.bitmap[start] &= !(from_low & to_high);
            return;
        }

        // A gap can wrap back into the same physical word. Clear both
        // ends separately and preserve the still-live bits between them.
        self.bitmap[start] &= !from_low;
        self.bitmap[end] &= !to_high;
        if start < end {
            self.bitmap[start + 1..end].fill(0);
        } else {
            self.bitmap[start + 1..].fill(0);
            self.bitmap[..end].fill(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_first_packet_including_zero() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.highest(), None);
        assert!(w.check(0).is_ok());
        assert!(w.update(0).is_ok());
        assert_eq!(w.highest(), Some(0));
    }

    #[test]
    fn rejects_exact_replay() {
        let mut w = ReplayWindow::new();
        assert!(w.update(5).is_ok());
        assert_eq!(w.check(5), Err(AlphaError::ReplayedPacket));
        assert_eq!(w.update(5), Err(AlphaError::ReplayedPacket));
    }

    #[test]
    fn check_does_not_mutate_state() {
        let mut w = ReplayWindow::new();
        assert!(w.check(10).is_ok());
        assert_eq!(w.highest(), None);
        assert!(w.check(10).is_ok());
        assert!(w.update(10).is_ok());
        assert_eq!(w.highest(), Some(10));
    }

    #[test]
    fn accepts_out_of_order_within_window() {
        let mut w = ReplayWindow::new();
        assert!(w.update(100).is_ok());
        assert!(w.update(99).is_ok());
        assert!(w.update(0).is_ok());
        assert!(w.update(50).is_ok());
        assert_eq!(w.check(99), Err(AlphaError::ReplayedPacket));
        assert_eq!(w.check(0), Err(AlphaError::ReplayedPacket));
        assert_eq!(w.check(50), Err(AlphaError::ReplayedPacket));
        assert!(w.check(51).is_ok());
    }

    #[test]
    fn window_boundary_exact() {
        let mut w = ReplayWindow::new();
        let high = REPLAY_WINDOW_SIZE;
        assert!(w.update(high).is_ok());
        // Oldest allowed counter: highest - (REPLAY_WINDOW_SIZE - 1) = 1.
        assert!(w.check(1).is_ok());
        assert!(w.update(1).is_ok());
        assert_eq!(w.check(1), Err(AlphaError::ReplayedPacket));
        // One step older than window: rejected.
        assert_eq!(w.check(0), Err(AlphaError::ReplayedPacket));
        assert_eq!(w.update(0), Err(AlphaError::ReplayedPacket));
    }

    #[test]
    fn large_jump_clears_old_window() {
        let mut w = ReplayWindow::new();
        assert!(w.update(10).is_ok());
        assert!(w.update(10 + REPLAY_WINDOW_SIZE).is_ok());
        assert_eq!(w.check(10), Err(AlphaError::ReplayedPacket));
        assert!(w.check(11).is_ok());
        assert!(w.update(11).is_ok());
    }

    #[test]
    fn word_boundary_shifts_preserve_bits() {
        let mut w = ReplayWindow::new();
        assert!(w.update(0).is_ok());
        assert!(w.update(63).is_ok());
        assert!(w.update(64).is_ok());
        assert!(w.update(127).is_ok());
        assert!(w.update(128).is_ok());

        for seen in [0, 63, 64, 127, 128] {
            assert_eq!(w.check(seen), Err(AlphaError::ReplayedPacket));
        }
        for unseen in [1, 62, 65, 126, 129] {
            assert!(w.check(unseen).is_ok());
        }
    }

    #[test]
    fn handles_u64_max_without_overflow() {
        let mut w = ReplayWindow::new();
        assert!(w.update(u64::MAX - 10).is_ok());
        assert!(w.update(u64::MAX).is_ok());
        assert_eq!(w.check(u64::MAX - 10), Err(AlphaError::ReplayedPacket));
        assert_eq!(w.check(u64::MAX), Err(AlphaError::ReplayedPacket));
        assert!(w.check(u64::MAX - 1).is_ok());
    }

    #[test]
    fn advancing_by_one_does_not_move_previous_bits() {
        let mut w = ReplayWindow::new();
        w.update(47).unwrap();
        w.update(211).unwrap();
        let before = w.bitmap;
        w.update(212).unwrap();
        let changes: u32 = before
            .iter()
            .zip(w.bitmap)
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        assert_eq!(changes, 1);
    }

    #[test]
    fn wrapped_gaps_free_only_the_slots_they_replace() {
        const SIZE: u64 = REPLAY_WINDOW_SIZE;
        for high in [2 * SIZE + 3, u64::MAX] {
            for gap in [1, 2, 63, 64, 65, 129, SIZE - 2, SIZE - 1, SIZE, SIZE + 1] {
                let previous = high - gap;
                let mut w = ReplayWindow::new();
                for n in previous + 1 - SIZE..=previous {
                    w.update(n).unwrap();
                }
                w.update(high).unwrap();
                for age in 0..=SIZE {
                    let n = high - age;
                    let unseen = age > 0 && age < gap && age < SIZE;
                    assert_eq!(w.check(n).is_ok(), unseen);
                    assert_eq!(w.update(n).is_ok(), unseen);
                    assert_eq!(w.check(n), Err(AlphaError::ReplayedPacket));
                }
                assert_eq!(w.highest(), Some(high));
            }
        }
    }

    #[test]
    fn sequential_stream_over_two_windows() {
        let mut w = ReplayWindow::new();
        for c in 0..(REPLAY_WINDOW_SIZE * 2) {
            assert!(w.update(c).is_ok());
            assert_eq!(w.check(c), Err(AlphaError::ReplayedPacket));
        }
        assert_eq!(w.highest(), Some(REPLAY_WINDOW_SIZE * 2 - 1));
    }
}
