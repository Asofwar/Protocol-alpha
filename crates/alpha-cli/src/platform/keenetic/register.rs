//! Register a new OpkgTun in the running configuration only. The user owns
//! persistence, WAN policy and firewall changes in the KeeneticOS UI.

use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::{ndm, Config, Result};
use crate::platform::router_tool;

const SHOW: &str = "show running-config";
type Reply = Zeroizing<Vec<u8>>;

pub(super) fn tool() -> Option<&'static str> {
    ["/bin/ndmc", "/sbin/ndmc", "/usr/bin/ndmc", "/usr/sbin/ndmc"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

pub(super) fn create(cfg: &Config, slot: u8) -> Result<()> {
    if nix::net::if_::if_nametoindex(format!("opkgtun{slot}").as_str()).is_ok() {
        return Err("stop the link and choose an unused OpkgTun".into());
    }
    let path = tool().ok_or("ndmc not installed")?;
    let deadline = Instant::now() + Duration::from_secs(8);
    register(&ndm::commands(cfg, slot, false)?, slot, |line| {
        // The firmware utility must use firmware libraries, not Entware's.
        let mut cmd = Command::new(path);
        cmd.env_remove("LD_LIBRARY_PATH").args(["-c", line]);
        let rollback =
            line.starts_with("no interface ") || (line == SHOW && Instant::now() >= deadline);
        let until = if rollback {
            Instant::now() + Duration::from_secs(2)
        } else {
            deadline
        };
        router_tool::capture(&mut cmd, b"", 512 * 1024, until)
    })
}

fn section<'a>(reply: &'a [u8], name: &str) -> Result<Option<&'a str>> {
    let text = std::str::from_utf8(reply).map_err(|_| "unreadable router settings")?;
    let mut seen = false;
    let mut start = None;
    let mut offset = 0;
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_end();
        if let Some(begin) = start {
            if !line.is_empty() && !line.starts_with(char::is_whitespace) {
                return Ok(Some(&text[begin..offset]));
            }
        } else if let Some(value) = line.strip_prefix("interface ") {
            let id = value
                .split_whitespace()
                .next()
                .ok_or("invalid interface row")?;
            seen = true;
            if id.eq_ignore_ascii_case(name) {
                start = Some(offset + raw.len());
            }
        }
        offset += raw.len();
    }
    if !seen {
        return Err("cannot check existing interfaces".into());
    }
    Ok(start.map(|begin| &text[begin..]))
}

fn owned(block: &str, label: &str) -> bool {
    block.lines().any(|l| {
        l.trim()
            .strip_prefix("description ")
            .is_some_and(|d| d.trim_matches('"') == label)
    })
}

fn register(plan: &[String], slot: u8, mut exec: impl FnMut(&str) -> Result<Reply>) -> Result<()> {
    let name = format!("OpkgTun{slot}");
    if section(&exec(SHOW)?, &name)?.is_some() {
        return Err("OpkgTun is already configured".into());
    }
    let (description, commands) = plan.split_first().ok_or("empty OpkgTun plan")?;
    let (up, commands) = commands.split_last().ok_or("missing up command")?;
    let marker = format!("AlphaSetup{:016x}", OsRng.next_u64());
    let pending = format!("interface {name} description {marker}");
    let setup = (|| {
        exec(&pending)?;
        if !section(&exec(SHOW)?, &name)?.is_some_and(|b| owned(b, &marker)) {
            return Err("could not verify the new OpkgTun".into());
        }
        for command in commands {
            exec(command)?;
        }
        // Some versions report CLI errors in the response instead of the
        // exit status. Confirm addresses and public isolation before handoff.
        let reply = exec(SHOW)?;
        let block = section(&reply, &name)?.ok_or("OpkgTun disappeared")?;
        let prefix = format!("interface {name} ");
        if !owned(block, &marker)
            || commands
                .iter()
                .filter_map(|c| c.strip_prefix(&prefix))
                .filter(|c| {
                    c.starts_with("security-level ")
                        || c.contains(" address ")
                        || c.starts_with("ip mtu ")
                })
                .any(|c| !block.lines().any(|line| line.trim() == c))
        {
            return Err("KeeneticOS did not accept the interface settings".into());
        }
        exec(up)?;
        if !section(&exec(SHOW)?, &name)?
            .is_some_and(|b| owned(b, &marker) && b.lines().any(|l| l.trim() == "up"))
        {
            return Err("could not enable OpkgTun".into());
        }
        exec(description)?;
        let label = description
            .split_whitespace()
            .last()
            .ok_or("missing label")?;
        if !section(&exec(SHOW)?, &name)?.is_some_and(|b| owned(b, label)) {
            return Err("could not verify the OpkgTun name".into());
        }
        Ok(())
    })();
    if setup.is_err() {
        let reply = exec(SHOW).map_err(|_| "check the unfinished OpkgTun in KeeneticOS")?;
        if let Some(block) = section(&reply, &name)? {
            if !owned(block, &marker) {
                return Err("ownership changed, check OpkgTun in KeeneticOS".into());
            }
            exec(&format!("no interface {name}"))?;
            if section(&exec(SHOW)?, &name)?.is_some() {
                return Err("remove the unfinished OpkgTun in KeeneticOS".into());
            }
        }
    }
    setup
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_slot_prefixes_and_ignores_descriptions() {
        let config = b"interface OpkgTun10\n    description \"interface OpkgTun1\"\ninterface OpkgTun1\n    description first\ninterface Bridge0\n    description second\n!";
        let b = section(config, "OpkgTun1").unwrap().unwrap();
        assert!(owned(b, "first"));
        assert!(!owned(b, "second"));
        assert!(section(config, "OpkgTun2").unwrap().is_none());
        assert!(section(b"command failed", "OpkgTun1").is_err());
    }

    fn run(case: &str) -> (bool, Vec<String>) {
        let plan = [
            "description AlphaClient1",
            "security-level public",
            "ip address 10.71.9.2 255.255.255.255",
            "up",
        ]
        .map(|c| format!("interface OpkgTun1 {c}"));
        let mut calls = Vec::new();
        let mut lines = Vec::<String>::new();
        if case == "occupied" {
            lines.push("description Other".into());
        }
        let result = register(&plan, 1, |line| {
            calls.push(line.to_owned());
            if line == SHOW {
                let mut config = String::from("interface Bridge0\n    up\n");
                if !lines.is_empty() {
                    config.push_str("interface OpkgTun1\n    ");
                    config.push_str(&lines.join("\n    "));
                }
                return Ok(Zeroizing::new(config.into_bytes()));
            }
            if line == "no interface OpkgTun1" {
                lines.clear();
            } else {
                let item = line.strip_prefix("interface OpkgTun1 ").unwrap();
                if item.starts_with("description ") {
                    lines.retain(|l| !l.starts_with("description "));
                }
                if item.starts_with("security-level ") {
                    match case {
                        "lost" => {
                            lines.clear();
                            lines.push("description Other".into());
                            return Err("busy".into());
                        }
                        "silent" => return Ok(Zeroizing::default()),
                        _ => (),
                    }
                }
                lines.push(item.to_owned());
            }
            Ok(Zeroizing::default())
        });
        (result.is_ok(), calls)
    }

    #[test]
    fn only_registers_unused_slots_and_leaves_policy_to_the_router() {
        let (ok, calls) = run("normal");
        assert!(ok);
        assert!(calls.iter().any(|s| s == "interface OpkgTun1 up"));
        assert!(!calls.iter().any(|s| s.starts_with("no ")
            || s.contains("global")
            || s.contains("save")
            || s.contains("route ")));
        assert_eq!(run("occupied"), (false, vec![SHOW.to_string()]));
    }

    #[test]
    fn rolls_back_only_its_own_incomplete_device() {
        for case in ["silent", "lost"] {
            let (ok, calls) = run(case);
            assert!(!ok);
            assert!(!calls.iter().any(|s| s.ends_with(" up")));
            assert_eq!(
                calls.iter().any(|s| s == "no interface OpkgTun1"),
                case == "silent"
            );
        }
    }
}
