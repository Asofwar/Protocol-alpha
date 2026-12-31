//! Replace the live access list after checking firewall rules. Fall back to
//! restarting only the selected server on unsupported or failed changes.
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::super::{check_config_files, settings};
use super::stage::Change;
use super::{json, ubus, Value, Vault};

fn status(object: &str) -> Option<Value> {
    ubus(object, "status", &json!({})).ok()
}

fn ready(data: &Value, count: usize) -> bool {
    data["up"] == true
        && data["pending"] == false
        && data["data"]["server"] == true
        && data["data"]["peers"] == count
}

fn wait_for(object: &str, condition: impl Fn(&Value) -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        if status(object).as_ref().is_some_and(&condition) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    false
}

fn firewall(action: &str) -> bool {
    Command::new("/sbin/fw4")
        .arg(action)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub(super) fn active(name: &str, count: usize) -> Change<()> {
    if status(&format!("network.interface.{name}")).is_some_and(|s| ready(&s, count)) {
        Ok(())
    } else {
        Err("NOT_CONFIGURED")
    }
}

pub(super) fn activate(vault: &Vault<'_>, name: &str, count: usize) -> bool {
    let object = format!("network.interface.{name}");
    let Ok((cfg, _)) = settings::load(name, vault) else {
        return false;
    };
    if cfg.peers.len() != count
        || check_config_files(&cfg).is_err()
        || !firewall("check")
        || !firewall("reload")
    {
        return false;
    }
    if super::super::status::reload(name) && wait_for(&object, |s| ready(s, count)) {
        return true;
    }
    ubus(&object, "down", &json!({})).is_ok()
        && wait_for(&object, |s| s["up"] == false && s["pending"] == false)
        && ubus(&object, "up", &json!({})).is_ok()
        && wait_for(&object, |s| ready(s, count))
}
