//! `alpha update verify`, the check that the release workflow runs before it
//! publishes an update file (`ROADMAP.md` T-26, `docs/updates.md`).

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// TEST KEY: the public key of RFC 8032, §7.1, test 1, in base64.
const TEST_KEY: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

/// Signed with that key by `openssl pkeyutl -sign -rawin`.
const SIGNED: &str = concat!(
    "5Psp+j7CebVzuxbMqvFuJ5tdYjpoLTXf/OJSltmOULyGVPcwULi3RJNyTczBUffry2opK5VksZfUi28v9s1oDA==\n",
    r#"{"format":1,"version":"0.2.0","automatic":true,"files":{"windows-x64-msi":"#,
    r#"{"url":"https://example.com/a.msi","size":3,"sha256":"#,
    r#""ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}"#,
    "\n"
);

/// A folder of its own under Cargo's directory for test files.
fn dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("update-verify-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn verify(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_alpha"))
        .args(["update", "verify"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn a_signed_file_and_its_packages_are_accepted() {
    let dir = dir("good");
    let file = dir.join("clients-v1");
    fs::write(&file, SIGNED).unwrap();
    fs::write(dir.join("a.msi"), "abc").unwrap();
    let (file, dir) = (file.to_str().unwrap(), dir.to_str().unwrap());
    let output = verify(&[file, "--public-key", TEST_KEY, "--packages", dir]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(text.contains("version 0.2.0, installs by itself"), "{text}");
    assert!(text.contains("https://example.com/a.msi"), "{text}");
}

#[test]
fn negative_a_wrong_key_file_or_package_fails() {
    let dir = dir("bad");
    let file = dir.join("clients-v1");
    fs::write(&file, SIGNED).unwrap();
    let path = file.to_str().unwrap();
    let folder = dir.to_str().unwrap();
    let with_packages = [path, "--public-key", TEST_KEY, "--packages", folder];

    assert!(!verify(&[path]).status.success(), "not the release key");
    assert!(!verify(&with_packages).status.success(), "no package");
    for wrong in ["", "ab", "abd", "abcd"] {
        fs::write(dir.join("a.msi"), wrong).unwrap();
        assert!(!verify(&with_packages).status.success(), "{wrong:?}");
    }

    fs::write(&file, SIGNED.replace("0.2.0", "0.2.1")).unwrap();
    let output = verify(&[path, "--public-key", TEST_KEY]);
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("signature"), "{error}");
}

#[test]
fn a_single_download_is_selected_by_its_exact_name() {
    let dir = dir("one");
    let manifest = dir.join("clients-v1");
    fs::write(&manifest, SIGNED).unwrap();
    let path = manifest.to_str().unwrap();
    let package = dir.join("a.msi");
    let file = package.to_str().unwrap();
    let args = [path, "--public-key", TEST_KEY, "--package", file];
    assert!(!verify(&args).status.success(), "missing package");
    for wrong in ["", "ab", "abd", "abcd"] {
        fs::write(&package, wrong).unwrap();
        assert!(!verify(&args).status.success(), "{wrong:?}");
    }

    fs::write(&package, "abc").unwrap();
    let output = verify(&args);
    assert!(output.status.success(), "{:?}", output.stderr);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("a.msi") && text.contains("0.2.0"), "{text}");
    assert!(!verify(&[path, "--package", file]).status.success());
    let mut conflicting = args.to_vec();
    conflicting.extend(["--packages", dir.to_str().unwrap()]);
    assert!(!verify(&conflicting).status.success());

    let other = dir.join("another-a.msi");
    fs::write(&other, "abc").unwrap();
    let renamed = [
        path,
        "--public-key",
        TEST_KEY,
        "--package",
        other.to_str().unwrap(),
    ];
    assert!(!verify(&renamed).status.success(), "different name");
    fs::write(&manifest, SIGNED.replace("0.2.0", "0.2.1")).unwrap();
    assert!(!verify(&args).status.success(), "modified manifest");
}
