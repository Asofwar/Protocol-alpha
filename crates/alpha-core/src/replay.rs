//! Sliding-window replay protection (`SPEC.md` §5).
//!
//! Callers MUST check with [`ReplayWindow::check`] before verifying AEAD and
//! call [`ReplayWindow::update`] only **after** AEAD verification succeeds
//! (`SPEC.md` §5, `CLAUDE.md` §6.9).

use crate::constants::REPLAY_WINDOW_SIZE;
use crate::AlphaError;

const WORDS: usize = (REPLAY_WINDOW_SIZE as usize) / 64;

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

        let word_idx = (diff / 64) as usize;
        let bit_idx = diff % 64;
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
            self.bitmap[0] = 1;
            return Ok(());
        }

        if counter > self.highest {
            let shift = counter - self.highest;
            self.shift_left(shift);
            self.highest = counter;
            self.bitmap[0] |= 1;
        } else {
            let diff = self.highest - counter;
            let word_idx = (diff / 64) as usize;
            let bit_idx = diff % 64;
            self.bitmap[word_idx] |= 1u64 << bit_idx;
        }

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

    fn shift_left(&mut self, shift: u64) {
        if shift >= REPLAY_WINDOW_SIZE {
            self.bitmap = [0u64; WORDS];
            return;
        }

        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;

        for i in (0..WORDS).rev() {
            let mut val = if i >= word_shift {
                self.bitmap[i - word_shift] << bit_shift
            } else {
                0
            };
            if bit_shift > 0 && i > word_shift {
                val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
            }
            self.bitmap[i] = val;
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
    fn sequential_stream_over_two_windows() {
        let mut w = ReplayWindow::new();
        for c in 0..(REPLAY_WINDOW_SIZE * 2) {
            assert!(w.update(c).is_ok());
            assert_eq!(w.check(c), Err(AlphaError::ReplayedPacket));
        }
        assert_eq!(w.highest(), Some(REPLAY_WINDOW_SIZE * 2 - 1));
    }
}
