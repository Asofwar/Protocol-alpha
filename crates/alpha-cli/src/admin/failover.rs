//! Monitor two preconfigured routes. The only forwarding decision is a
//! choice between two local nftables marks, never an address from a report.
use std::{
    fs::{self, File},
    path::Path,
    process::Command,
    thread,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::{
    atomic, checked, now,
    observation::{Hop, Internet, RESERVE},
    observer, read_json, save_json, Result,
};

const RUN: &str = "/run/alpha-network";
const STATUS: &str = "paths.json";

pub(super) use super::request::Choice;
impl std::str::FromStr for Choice {
    type Err = &'static str;
    fn from_str(s: &str) -> std::result::Result<Choice, Self::Err> {
        match s {
            "primary" => Ok(Self::Primary),
            "reserve" => Ok(Self::Reserve),
            "auto" => Ok(Self::Auto),
            _ => Err("invalid path preference"),
        }
    }
}

impl Choice {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Primary => "основной",
            Self::Reserve => "резервный",
            Self::Auto => "автоматический",
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Reserve => "reserve",
            Self::Auto => "auto",
        }
    }
    fn read(path: &Path) -> Result<Self> {
        Ok(fs::read_to_string(path)?.trim().parse()?)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Status {
    pub(super) at: u64,
    pub(super) since: u64,
    pub(super) mode: Choice,
    pub(super) active: Choice,
    pub(super) primary_ok: bool,
    pub(super) reserve_connected: bool,
    pub(super) reserve_ok: bool,
    pub(super) reserve_exit: Option<Internet>,
}

#[derive(Default)]
struct Streak {
    good: u8,
    bad: u8,
}
impl Streak {
    fn record(&mut self, ok: bool) {
        self.good = if ok { self.good.saturating_add(1) } else { 0 };
        self.bad = if ok { 0 } else { self.bad.saturating_add(1) };
    }
}

#[derive(Default)]
struct Window {
    primary: Streak,
    reserve: Streak,
}

impl Window {
    fn select(&mut self, mode: Choice, active: Choice, primary: bool, reserve: bool) -> Choice {
        self.primary.record(primary);
        self.reserve.record(reserve);
        match (mode, active) {
            (Choice::Auto, Choice::Primary) if self.primary.bad >= 3 && self.reserve.good >= 2 => {
                Choice::Reserve
            }
            (Choice::Auto, Choice::Reserve)
                if self.primary.good >= 6 || self.reserve.bad >= 3 && self.primary.good >= 2 =>
            {
                Choice::Primary
            }
            (Choice::Auto, _) => active,
            (pinned, _) => pinned,
        }
    }
}

// A partial route (including a responsive first relay without its exit)
// must not be counted as an operational path.
fn healthy(path: &[Hop]) -> bool {
    path.last().is_some_and(|hop| {
        hop.next.is_none()
            && hop.internet.as_ref().is_none_or(|probe| {
                (!probe.check4 || probe.ipv4.is_some()) && (!probe.check6 || probe.ipv6.is_some())
            })
    })
}

/// A primary path must reach an exit beyond the entry node.
pub(super) fn primary_available(path: &[Hop]) -> bool {
    path.len() > 1 && healthy(path)
}

fn lock(run: &Path) -> Result<File> {
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(run.join("choice.lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn active(run: &Path) -> Result<Choice> {
    match Choice::read(&run.join("exit"))? {
        Choice::Auto => Err("invalid active route".into()),
        selected => Ok(selected),
    }
}

fn preference(dir: &Path) -> Result<Choice> {
    let path = dir.join("exit");
    if !path.try_exists()? {
        return Ok(Choice::Primary);
    }
    Choice::read(&path)
}

pub(super) fn status() -> Option<Status> {
    let state: Status = read_json(&Path::new(RUN).join(STATUS)).ok()?;
    (state.at.abs_diff(now()) <= 20).then_some(state)
}

fn apply(to: Choice) -> Result<()> {
    checked(Command::new("/usr/local/lib/alpha-console/network.sh").args(["select", to.text()]))?;
    eprintln!("active path: {}", to.text());
    Ok(())
}

pub(super) fn choose(dir: &Path, mode: Choice, expected: Option<Choice>) -> Result<()> {
    if !dir.join("reserve/port").is_file() {
        return Err("Резервный выход не настроен.".into());
    }
    let run = Path::new(RUN);
    let _guard = lock(run)?;
    let mut state = status().ok_or("Нет свежих данных. Проверьте службу alpha-exit.")?;
    if (mode == Choice::Primary && !state.primary_ok)
        || (mode == Choice::Reserve && !state.reserve_ok)
    {
        return Err("Выбранный путь недоступен. Маршрут не изменился.".into());
    }
    let old = preference(dir)?;
    if expected.is_some_and(|v| v != old) {
        return Err("Режим уже изменился.".into());
    }
    let current = active(run)?;
    let path = dir.join("exit");
    atomic(&path, mode.text().as_bytes())?;
    if mode != Choice::Auto && mode != current {
        if let Err(error) = apply(mode) {
            atomic(&path, old.text().as_bytes())?;
            return Err(error);
        }
        state.since = now();
        state.active = mode;
    }
    state.mode = mode;
    save_json(&run.join(STATUS), &state)?;
    Ok(())
}

pub(super) fn watch(dir: &Path) -> Result<()> {
    let run = Path::new(RUN);
    let mut window = Window::default();
    loop {
        // Keep network I/O outside the command lock.
        let main = observer::local(0).unwrap_or_default();
        let spare = observer::downstream(RESERVE).unwrap_or_default();
        let primary_ok = primary_available(&main);
        let reserve_connected = !spare.is_empty();
        let reserve_ok = healthy(&spare);
        let reserve_exit = spare.into_iter().next().and_then(|peer| peer.internet);
        {
            let _guard = lock(run)?;
            let current = active(run)?;
            let mode = preference(dir)?;
            let selected = window.select(mode, current, primary_ok, reserve_ok);
            if current != selected {
                apply(selected)?;
            }
            let at = now();
            let since = status()
                .filter(|state| state.active == selected)
                .map_or(at, |state| state.since);
            save_json(
                &run.join(STATUS),
                &Status {
                    at,
                    since,
                    mode,
                    active: selected,
                    primary_ok,
                    reserve_connected,
                    reserve_ok,
                    reserve_exit,
                },
            )?;
        }
        thread::sleep(Duration::from_secs(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Choice::*;

    #[test]
    fn automatic_paths_require_sustained_failure_and_slower_recovery() {
        let mut w = Window::default();
        let mut route = Primary;
        for (a, b, expected) in [
            (false, true, Primary),
            (false, true, Primary),
            (true, true, Primary),
            (false, true, Primary),
            (false, true, Primary),
            (false, true, Reserve),
            (false, false, Reserve),
            (false, false, Reserve),
            (false, false, Reserve),
            (true, true, Reserve),
            (true, true, Reserve),
            (true, true, Reserve),
            (true, true, Reserve),
            (true, true, Reserve),
            (true, true, Primary),
        ] {
            route = w.select(Auto, route, a, b);
            assert_eq!(route, expected);
        }
    }

    #[test]
    fn never_switch_to_an_unconfirmed_path_or_override_a_pin() {
        let mut w = Window::default();
        for _ in 0..300 {
            assert_eq!(w.select(Auto, Primary, false, false), Primary);
            assert_eq!(w.select(Primary, Primary, false, true), Primary);
            assert_eq!(w.select(Reserve, Reserve, true, false), Reserve);
        }
        assert_eq!(w.select(Auto, Reserve, true, false), Reserve);
        assert_eq!(w.select(Auto, Reserve, true, false), Primary);
    }

    #[test]
    fn a_missing_terminal_or_a_failed_enabled_probe_blocks_selection() {
        let mut route: Vec<Hop> =
            serde_json::from_str(r#"[{"index":9,"at":1,"next":null,"internet":null}]"#).unwrap();
        assert!(!healthy(&[]));
        assert!(healthy(&route));
        route[0].internet = Some(Internet {
            at: 1,
            check4: false,
            check6: true,
            ipv4: None,
            ipv6: None,
        });
        assert!(!healthy(&route));
        route[0].internet.as_mut().unwrap().ipv6 = Some("2001:db8::1".parse().unwrap());
        assert!(healthy(&route));
    }
}
