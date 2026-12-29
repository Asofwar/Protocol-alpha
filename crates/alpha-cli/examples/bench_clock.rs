//! Detect clock disagreement before a Linux throughput benchmark (T-29.14l).
//! This is a local diagnostic. It neither changes the clocks nor needs a tunnel.

#[cfg(target_os = "linux")]
mod linux {
    use std::{error::Error, thread, time::Duration};

    use nix::time::ClockId;

    struct Sample {
        mono: i128,
        raw: i128,
        wall: i128,
    }

    impl Sample {
        fn read() -> Result<Self, Box<dyn Error>> {
            let nanos = |clock: ClockId| -> nix::Result<i128> {
                Ok(Duration::from(clock.now()?).as_nanos() as i128)
            };
            let before = nanos(ClockId::CLOCK_MONOTONIC)?;
            let raw = nanos(ClockId::CLOCK_MONOTONIC_RAW)?;
            let wall = nanos(ClockId::CLOCK_REALTIME)?;
            let after = nanos(ClockId::CLOCK_MONOTONIC)?;
            // A descheduled reader cannot reliably judge small differences.
            if !(0..=5_000_000).contains(&(after - before)) {
                return Err("Clock sampling interrupted, retry on an idle host".into());
            }
            Ok(Self {
                mono: (before + after) / 2,
                raw,
                wall,
            })
        }

        fn agrees(&self) -> bool {
            self.raw > 0
                && (self.mono - self.raw).abs() * 100 <= self.raw
                && (self.wall - self.mono).abs() <= 50_000_000
        }
    }

    pub fn run() -> Result<(), Box<dyn Error>> {
        let start = Sample::read()?;
        thread::sleep(Duration::from_secs(5));
        let end = Sample::read()?;
        let elapsed = Sample {
            mono: end.mono - start.mono,
            raw: end.raw - start.raw,
            wall: end.wall - start.wall,
        };
        println!(
            "Elapsed (ms): monotonic {:.3}, raw {:.3}, realtime {:.3}",
            elapsed.mono as f64 / 1e6,
            elapsed.raw as f64 / 1e6,
            elapsed.wall as f64 / 1e6
        );
        if !elapsed.agrees() {
            return Err("Clocks disagree. Check the benchmark host before comparing rates".into());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn elapsed(mono_ms: i128, raw_ms: i128, wall_ms: i128) -> Sample {
            Sample {
                mono: mono_ms * 1_000_000,
                raw: raw_ms * 1_000_000,
                wall: wall_ms * 1_000_000,
            }
        }

        #[test]
        fn tolerates_small_adjustments_and_late_wakeup() {
            assert!(elapsed(6_102, 6_100, 6_100).agrees());
            assert!(elapsed(5_050, 5_000, 5_050).agrees());
        }

        #[test]
        fn catches_fast_slow_and_stalled_clocks() {
            assert!(!elapsed(5_000, 4_615, 5_000).agrees());
            assert!(!elapsed(5_000, 5_100, 5_000).agrees());
            assert!(!elapsed(0, 0, 0).agrees());
        }

        #[test]
        fn detects_wall_clock_steps_in_either_direction() {
            assert!(!elapsed(5_000, 5_000, 2_685).agrees());
            assert!(!elapsed(5_000, 5_000, 5_051).agrees());
            assert!(!elapsed(5_000, 5_000, -100).agrees());
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), &'static str> {
    Err("bench_clock requires Linux")
}
