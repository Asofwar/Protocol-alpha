use alpha_cli::update::fetch::FetchError;
use alpha_cli::update::manifest::ManifestError;

use super::*;

fn release(version: &str, target: &str) -> Manifest {
    let json = format!(
        r#"{{"format":1,"version":"{version}","automatic":true,"files":{{"{target}":
            {{"url":"https://example.com/a.apk","size":3,"sha256":"{}"}}}}}}"#,
        "0".repeat(64)
    );
    Manifest::parse(json.as_bytes()).unwrap()
}

#[test]
fn a_newer_apk_is_offered() {
    let json = answer(async { Ok(Some(release("999.0.0", ANDROID_APK))) });
    assert_eq!(
        json,
        r#"{"update":{"version":"999.0.0","automatic":true,"size":3}}"#
    );
}

#[test]
fn nothing_is_offered_without_a_newer_apk() {
    let current = Version::current().to_string();
    for manifest in [
        Some(release(&current, ANDROID_APK)),
        Some(release("0.0.1", ANDROID_APK)),
        Some(release("999.0.0", "windows-x64-msi")),
        None,
    ] {
        assert_eq!(answer(async { Ok(manifest) }), "{}");
    }
}

#[test]
fn a_failure_is_a_word_for_the_app() {
    for (err, word) in [
        (
            FetchError::Network("secret.example".into()).into(),
            "network",
        ),
        (FetchError::Status(404).into(), "missing"),
        (FetchError::Hash.into(), "refused"),
        (ManifestError::Signature.into(), "refused"),
        (
            FetchError::Write(std::io::Error::other("full")).into(),
            "disk",
        ),
    ] {
        let json = answer(async { Err(err) });
        assert_eq!(json, format!(r#"{{"problem":"{word}"}}"#));
    }
}
