//! `alpha` with its stdout closed early, as in `alpha diagnose | head`:
//! the program ends quietly instead of panicking (`ROADMAP.md` T-23.6).

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// Exit code of `alpha` when the reader of its stdout is gone.
const EXIT_STDOUT_CLOSED: i32 = 141;

/// Runs `alpha` with `args` and `stdin`, its stdout a pipe whose reader is
/// already closed. Returns the exit code and stderr.
fn run_with_closed_stdout(args: &[&str], stdin: &[u8]) -> (Option<i32>, String) {
    // On macOS, pipe creation and setting close-on-exec are separate steps.
    // A concurrent spawn can inherit the reader in between and let a write succeed.
    static SPAWN: Mutex<()> = Mutex::new(());
    let guard = SPAWN.lock().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = Command::new(env!("CARGO_BIN_EXE_alpha"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(guard);

    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    (child.wait().unwrap().code(), stderr)
}

#[test]
fn negative_closed_stdout_ends_genpsk_quietly() {
    let (code, stderr) = run_with_closed_stdout(&["genpsk"], b"");
    assert_eq!(code, Some(EXIT_STDOUT_CLOSED), "stderr: {stderr}");
    // No panic message, and nothing about the secret that was not printed.
    assert!(stderr.is_empty(), "stderr: {stderr}");
}

#[test]
fn negative_closed_stdout_ends_pubkey_quietly() {
    // A test key: 32 bytes of 0x11, base64.
    let key = b"ERERERERERERERERERERERERERERERERERERERERERE=\n";
    let (code, stderr) = run_with_closed_stdout(&["pubkey"], key);
    assert_eq!(code, Some(EXIT_STDOUT_CLOSED), "stderr: {stderr}");
    assert!(stderr.is_empty(), "stderr: {stderr}");
}

/// `check-config` prints its summary after reading a config file; a closed
/// stdout there ends it quietly as well.
#[test]
fn negative_closed_stdout_ends_check_config_quietly() {
    let dir = std::env::temp_dir().join(format!("alpha-stdout-closed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Test keys: 32 bytes of 0x11 (private) and of 0x22 (the peer), base64.
    let key = dir.join("client.key");
    std::fs::write(&key, "ERERERERERERERERERERERERERERERERERERERERERE=\n").unwrap();
    let config = dir.join("client.toml");
    std::fs::write(
        &config,
        format!(
            "[interface]\nprivate_key_file = '{}'\naddress = [\"10.77.0.2/32\"]\n\n\
             [[peer]]\npublic_key = \"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=\"\n\
             endpoint = \"192.0.2.1:51820\"\nallowed_ips = [\"10.77.0.0/24\"]\n",
            key.display()
        ),
    )
    .unwrap();
    let (code, stderr) = run_with_closed_stdout(&["check-config", config.to_str().unwrap()], b"");
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(code, Some(EXIT_STDOUT_CLOSED), "stderr: {stderr}");
    assert!(stderr.is_empty(), "stderr: {stderr}");
}
