use ring::signature::{Ed25519KeyPair, KeyPair as _};

use super::*;

/// TEST KEY, public knowledge: the first test vector of RFC 8032, §7.1.
const TEST_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// The public key of RFC 8032, §7.1, test 1.
const TEST_PUBLIC: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// The test key as a trusted key.
pub(crate) const TEST_KEY: UpdateKey = UpdateKey(TEST_PUBLIC);

/// A valid update file, and the text the vector below was signed from.
const JSON: &str = concat!(
    r#"{"format":1,"version":"0.2.0","automatic":true,"files":{"windows-x64-msi":"#,
    r#"{"url":"https://example.com/a.msi","size":3,"sha256":"#,
    r#""ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}"#,
    "\n"
);

/// Signature of [`JSON`] made with the command of the release workflow:
/// `openssl pkeyutl -sign -rawin` over [`SIGNATURE_CONTEXT`] and the text.
const OPENSSL_SIGNATURE: &str =
    "5Psp+j7CebVzuxbMqvFuJ5tdYjpoLTXf/OJSltmOULyGVPcwULi3RJNyTczBUffry2opK5VksZfUi28v9s1oDA==";

/// Signs `json` with the test key and returns a whole update file.
pub(crate) fn sign(json: &str) -> Vec<u8> {
    sign_with_context(SIGNATURE_CONTEXT, json)
}

fn sign_with_context(context: &[u8], json: &str) -> Vec<u8> {
    let key = Ed25519KeyPair::from_seed_unchecked(&TEST_SEED).unwrap();
    assert_eq!(key.public_key().as_ref(), TEST_PUBLIC);
    let signature = key.sign(&[context, json.as_bytes()].concat());
    let mut file = BASE64_STANDARD.encode(signature).into_bytes();
    file.push(b'\n');
    file.extend_from_slice(json.as_bytes());
    file
}

fn open(file: &[u8]) -> Result<Manifest, ManifestError> {
    Manifest::open(file, &[TEST_KEY])
}

fn version(text: &str) -> Version {
    text.parse().unwrap()
}

#[test]
fn a_file_signed_by_openssl_opens() {
    let file = format!("{OPENSSL_SIGNATURE}\n{JSON}");
    assert_eq!(file.as_bytes(), sign(JSON), "ed25519 is deterministic");
    let manifest = open(file.as_bytes()).unwrap();
    assert_eq!(manifest.version, version("0.2.0"));
    assert!(manifest.automatic);
    let package = &manifest.packages[WINDOWS_X64_MSI];
    assert_eq!(package.url, "https://example.com/a.msi");
    assert_eq!(package.size, 3);
    // SHA-256 of "abc", FIPS 180-2.
    assert_eq!(package.sha256[..4], [0xba, 0x78, 0x16, 0xbf]);
    assert_eq!(package.sha256[31], 0xad);
}

#[test]
fn every_changed_byte_is_refused() {
    let file = sign(JSON);
    for at in 0..file.len() {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(open(&bad).is_err(), "byte {at}");
    }
    for len in 0..file.len() {
        assert!(open(&file[..len]).is_err(), "cut to {len}");
    }
    let mut longer = file;
    longer.push(b' ');
    assert_eq!(open(&longer), Err(ManifestError::Signature));
}

#[test]
fn only_a_trusted_key_and_this_purpose_count() {
    let file = sign(JSON);
    let other = UpdateKey([7; 32]);
    assert_eq!(
        Manifest::open(&file, &[other]),
        Err(ManifestError::Signature)
    );
    assert!(Manifest::open(&file, &[other, TEST_KEY]).is_ok());
    assert_eq!(Manifest::open(&file, &[]), Err(ManifestError::NoKeys));
    for context in [
        b"".as_slice(),
        b"protocol-alpha client update v2\n",
        b"protocol-alpha client update v1",
    ] {
        let file = sign_with_context(context, JSON);
        assert_eq!(open(&file), Err(ManifestError::Signature));
    }
}

#[test]
fn a_file_without_a_signature_line_is_refused() {
    for bad in [
        b"".as_slice(),
        b"\n",
        JSON.as_bytes(),
        format!("\n{JSON}").as_bytes(),
        format!("{OPENSSL_SIGNATURE}\r\n{JSON}").as_bytes(),
        format!("{}\n{JSON}", "!".repeat(SIGNATURE_B64_LEN)).as_bytes(),
    ] {
        assert_eq!(open(bad), Err(ManifestError::Malformed));
    }
    let long = sign(&format!("{JSON}{}", " ".repeat(MAX_MANIFEST_LEN)));
    assert_eq!(open(&long), Err(ManifestError::Malformed));
}

#[test]
fn unknown_fields_and_targets_are_ignored() {
    let json = JSON.replace(
        r#""files":{"#,
        concat!(
            r#""notes":["x"],"files":{"toaster":{"url":"https://a.b/c","size":1,"#,
            r#""sha256":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""later":1},"#
        ),
    );
    let manifest = open(&sign(&json)).unwrap();
    assert_eq!(manifest.packages.len(), 2);
    assert!(manifest.update_for(ANDROID_APK, version("0.1.0")).is_none());
}

#[test]
fn a_signed_file_with_wrong_fields_is_refused() {
    let format2 = JSON.replace(r#""format":1"#, r#""format":2"#);
    assert_eq!(open(&sign(&format2)), Err(ManifestError::Format));
    // A later format may drop fields; the answer stays "newer format".
    assert_eq!(open(&sign(r#"{"format":2}"#)), Err(ManifestError::Format));

    let long_url = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN));
    let too_big = format!(r#""size":{}"#, MAX_PACKAGE_LEN + 1);
    for (from, to) in [
        (r#""format":1,"#, ""),
        (r#""version":"0.2.0","#, ""),
        (r#""version":"0.2.0""#, r#""version":"0.2""#),
        (r#""version":"0.2.0""#, r#""version":2"#),
        (r#""automatic":true,"#, ""),
        (r#""automatic":true"#, r#""automatic":"yes""#),
        (r#""size":3"#, r#""size":0"#),
        (r#""size":3"#, r#""size":-3"#),
        (r#""size":3"#, too_big.as_str()),
        ("https://", "http://"),
        ("https://example.com", "https://user@example.com"),
        ("https://example.com/a.msi", long_url.as_str()),
        // The fragment is never sent, but the whole URL is kept.
        ("a.msi", "a.msi#a b"),
        ("a.msi", r"a.msi#\n"),
        ("a.msi", "a.msi#é"),
        ("15ad", "15AD"),
        ("15ad", "15a"),
        ("15ad", "15adad"),
        ("15ad", "15é"),
        (r#""files""#, r#""file""#),
    ] {
        let json = JSON.replace(from, to);
        assert_ne!(json, JSON, "{from}");
        assert_eq!(
            open(&sign(&json)),
            Err(ManifestError::Invalid),
            "{from} -> {to}"
        );
    }
}

#[test]
fn versions_parse_strictly_and_compare_by_number() {
    for good in ["0.0.0", "0.1.1", "1.20.300", "999.999.999"] {
        assert_eq!(version(good).to_string(), good);
    }
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "1.2.",
        ".1.2",
        "1..2",
        "v1.2.3",
        "1.2.3-rc1",
        "1.2.+3",
        " 1.2.3",
        "1.2.3 ",
        "1.02.3",
        "1.2.1000",
        "1.2.65537",
        "1.2.٣",
    ] {
        assert!(bad.parse::<Version>().is_err(), "{bad:?}");
    }
    assert!(version("0.10.0") > version("0.9.9"));
    assert!(version("1.0.0") > version("0.999.999"));
    assert!(version("0.1.2") > version("0.1.1"));
    assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn an_old_or_equal_version_is_never_an_update() {
    let manifest = open(&sign(JSON)).unwrap();
    for (installed, offered) in [
        ("0.1.9", true),
        ("0.2.0", false),
        ("0.2.1", false),
        ("1.0.0", false),
    ] {
        let update = manifest.update_for(WINDOWS_X64_MSI, version(installed));
        assert_eq!(update.is_some(), offered, "{installed}");
    }
}

#[test]
fn update_keys_parse_from_base64() {
    let text = BASE64_STANDARD.encode(TEST_PUBLIC);
    assert_eq!(text.parse(), Ok(TEST_KEY));
    for bad in ["", "AAAA", "?", &format!("{text}A")] {
        assert!(bad.parse::<UpdateKey>().is_err());
    }
}

/// `UPDATE_KEYS` holds the key whose private half is the release secret: the
/// owner signed this text with it when it was made (2026-12-23).
#[test]
fn the_built_in_key_is_the_one_of_the_owner() {
    let signature = BASE64_STANDARD
        .decode(concat!(
            "mEfpcCttSOcvTZ1lZzDWQcZakqLsdUv3AoUMdPmBegcHwhKi",
            "IgJCaSGRgPMscdnpp2MT7KcdZXSZov05dc80Bw=="
        ))
        .unwrap();
    let [key] = crate::update::UPDATE_KEYS else {
        panic!("one key");
    };
    UnparsedPublicKey::new(&ED25519, key.0)
        .verify(b"protocol-alpha key check", &signature)
        .unwrap();
}

#[test]
fn the_file_name_of_a_package_is_plain() {
    let name = |url: &str| {
        let package = Package {
            url: url.into(),
            size: 1,
            sha256: [0; 32],
        };
        package.file_name().map(str::to_owned)
    };
    assert_eq!(
        name("https://example.com/v1/ProtocolAlpha-0.2.0_x64.msi").as_deref(),
        Some("ProtocolAlpha-0.2.0_x64.msi")
    );
    for bad in [
        "https://example.com/",
        "https://example.com/..",
        "https://example.com/.hidden",
        "https://example.com/a%2Fb",
        "https://example.com/a?b=c",
        r"https://example.com/..\a",
        "https://example.com/C:a",
        "https://example.com/\u{439}",
    ] {
        assert_eq!(name(bad), None, "{bad}");
    }
}
