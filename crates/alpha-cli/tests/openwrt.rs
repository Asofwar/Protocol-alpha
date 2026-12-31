//! The rpcd executable contract and the CLI boundary of the OpenWrt package.
#![cfg(all(target_os = "linux", feature = "openwrt"))]

use std::io::Write;
use std::process::{Command, Stdio};

fn alpha(args: &[&str], input: &str) -> std::process::Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_alpha"))
        .arg("openwrt")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    process.wait_with_output().unwrap()
}

#[test]
fn rpcd_can_discover_the_methods_and_parameter_types() {
    let out = alpha(&["rpc", "list"], "");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let methods: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(methods["store"]["kind"].is_string());
    assert!(methods["import"]["profile"].is_string());
    assert!(methods["status"].is_object());
    assert_eq!(
        methods["check_exit"],
        serde_json::json!({"interface":"", "family":""})
    );
    assert_eq!(methods["profiles"], serde_json::json!({}));
    assert!(methods["public"]["id"].is_string());
    assert_eq!(
        methods["issue"],
        serde_json::json!({
            "interface":"", "name":"", "transport":"", "access":""
        })
    );
    assert_eq!(
        methods["revoke"],
        serde_json::json!({"interface":"", "id":""})
    );
}

#[test]
fn exit_check_only_accepts_an_interface_and_an_explicit_ip_family() {
    for input in [
        r#"{"interface":"../DO_NOT_PRINT","family":"v4"}"#,
        r#"{"interface":"test","family":"DO_NOT_PRINT"}"#,
        r#"{"interface":"test"}"#,
        r#"{"family":"v6"}"#,
        r#"{"interface":"test","family":"v6","target":"DO_NOT_PRINT"}"#,
    ] {
        let out = alpha(&["rpc", "call", "check_exit"], input);
        assert!(out.status.success() && out.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            serde_json::json!({"error":"BAD_REQUEST"})
        );
    }
    // A missing local client must not trigger a lookup through another route.
    for family in ["v4", "v6"] {
        let input = format!(r#"{{"interface":"no_such_alpha","family":"{family}"}}"#);
        let out = alpha(&["rpc", "call", "check_exit"], &input);
        assert!(out.status.success() && out.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            serde_json::json!({"error":"EXIT_UNAVAILABLE"})
        );
    }
}

#[test]
fn rpc_errors_never_echo_a_profile_or_a_secret() {
    for (method, input) in [
        ("store", r#"{"kind":"x25519","value":"DO_NOT_PRINT"}"#),
        ("import", r#"{"profile":"private_key = 'DO_NOT_PRINT'"}"#),
        (
            "issue",
            r#"{"name":"DO_NOT_PRINT","transport":"https","access":"admin"}"#,
        ),
        ("revoke", r#"{"interface":"../lan","id":"DO_NOT_PRINT"}"#),
        ("public", r#"{"id":"../DO_NOT_PRINT"}"#),
        ("store", r#"{"kind":"../../DO_NOT_PRINT","value":"test"}"#),
    ] {
        let out = alpha(&["rpc", "call", method], input);
        assert!(out.status.success());
        let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(reply["error"].is_string());
        assert!(!reply.to_string().contains("DO_NOT_PRINT"));
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn profile_preparation_rejects_bad_interfaces_before_calling_ubus() {
    let out = alpha(&["prepare", "../lan", "https"], "");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid interface name"));
}

#[test]
fn checking_the_firewall_requires_an_interface_name() {
    for args in [
        vec!["check-access", "../lan"],
        vec!["check-access", "../lan", "--home"],
    ] {
        let out = alpha(&args, "");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid interface name"));
    }
}

#[test]
fn registration_rejects_bad_arguments_without_producing_a_profile() {
    for args in [
        vec!["issue", "../lan", "Name", "https"],
        vec!["issue", "alpha_srv", "Name", "invalid"],
        vec!["revoke", "../lan", "ap0123456789abcdef"],
    ] {
        let out = alpha(&args, "");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).trim(),
            "error: BAD_REQUEST"
        );
    }
}

#[test]
fn rejects_bad_names_before_calling_ubus() {
    for name in ["../lan", "alpha;true", "0123456789abcdef", ""] {
        let out = alpha(&["run", name], "");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid interface name"));
    }
}
