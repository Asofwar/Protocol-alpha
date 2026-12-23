//! The certificate of the panel's domain for the tunnel over HTTPS
//! (`SPEC.md` §12.2). Caddy gets and renews it in a directory that only
//! Caddy's own account can read. This service copies it to a file for the
//! tunnel, so neither of the two needs access to the other's files.

use std::{
    fs::{self, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use alpha_cli::transport::https::server_tls_config;
use zeroize::Zeroizing;

use super::{atomic, bounded, checked, node, Result, ROOT};

/// The chain and the key in one file, so they are always replaced together.
pub(super) const FILE: &str = "/var/lib/alpha-certificate/site.pem";
pub(super) const SERVICE: &str = "alpha-certificate";
pub(super) const UNIT: &str = include_str!("../../../../deploy/units/alpha-certificate.service");
const STORE: &str = "/var/lib/alpha-tls/caddy/certificates";
const LIMIT: usize = 64 * 1024;
/// Caddy asks one or two authorities. The tunnel waits for the first look,
/// so whoever controls Caddy must not be able to make it a long one.
const AUTHORITIES: usize = 16;

/// Runs until the service stops. `once` returns after the first look, with
/// some certificate in place: the tunnel does not start without one.
pub(super) fn serve(once: bool) -> Result<()> {
    let address = fs::read_to_string(Path::new(ROOT).join("domain"))?;
    let (host, port) = node::split_address(&address);
    if !node::valid_address(&address) || port.is_none() {
        // An interrupted switch can leave the service enabled.
        println!("HTTPS of the tunnel is off.");
        return Ok(());
    }
    let mut problem = String::new();
    loop {
        let found = match update(Path::new(STORE), host, Path::new(FILE)) {
            Ok(found) => found,
            Err(error) => {
                let error = error.to_string();
                if error != problem {
                    eprintln!("alpha-admin: {error}");
                    problem = error;
                }
                false
            }
        };
        if once {
            return Ok(());
        }
        // The first certificate comes within a minute, renewals once in weeks.
        std::thread::sleep(Duration::from_secs(if found { 300 } else { 5 }));
    }
}

/// Copies Caddy's newest usable certificate of `host` to `file`. Until there
/// is one, leaves the previous copy or a self-signed certificate there.
fn update(store: &Path, host: &str, file: &Path) -> Result<bool> {
    let found = newest(store, host, file);
    if let Some(text) = &found {
        if !fs::read(file).is_ok_and(|old| *Zeroizing::new(old) == **text) {
            atomic(file, text)?;
            println!("The certificate of {host} is ready for the tunnel.");
        }
    } else if server_tls_config(file, file).is_err() {
        atomic(file, &self_signed(file, host)?)?;
    }
    Ok(found.is_some())
}

fn newest(store: &Path, host: &str, file: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let pairs = candidates(store, host);
    pairs.iter().find_map(|path| usable(path, file).ok())
}

/// Where Caddy may keep the pair, newest first: one directory per authority.
fn candidates(store: &Path, host: &str) -> Vec<PathBuf> {
    let mut pairs: Vec<(SystemTime, PathBuf)> = fs::read_dir(store)
        .into_iter()
        .flatten()
        .take(AUTHORITIES)
        .filter_map(|entry| {
            let path = entry.ok()?.path().join(host).join(host);
            let time = fs::symlink_metadata(with(&path, "crt")).ok()?.modified();
            Some((time.ok()?, path))
        })
        .collect();
    pairs.sort_by(|a, b| b.cmp(a));
    pairs.into_iter().map(|(_, path)| path).collect()
}

fn with(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    name.into()
}

/// The pair as one text. Caddy talks to the internet, so its files are not
/// trusted: a link or a device is not followed, and the server that will
/// use the pair has to accept it first.
fn usable(path: &Path, file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let read = |extension: &str| -> Result<Zeroizing<Vec<u8>>> {
        let source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(with(path, extension))?;
        if !source.metadata()?.is_file() {
            return Err("not a regular file".into());
        }
        bounded(source, LIMIT)
    };
    let mut text = read("crt")?;
    if text.last() != Some(&b'\n') {
        text.push(b'\n');
    }
    text.extend_from_slice(&read("key")?);
    let trial = with(file, "trial");
    atomic(&trial, &text)?;
    let checked = server_tls_config(&trial, &trial);
    fs::remove_file(&trial)?;
    checked?;
    Ok(text)
}

fn self_signed(file: &Path, host: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (cert, key) = (with(file, "cert"), with(file, "key"));
    checked(
        Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "3650"])
            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
            // A common name holds 64 characters, a domain up to 253.
            .args(["-subj", "/"])
            .args(["-addext", &format!("subjectAltName=critical,DNS:{host}")])
            .arg("-out")
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .stderr(std::process::Stdio::null()),
    )?;
    let mut text = Zeroizing::new(fs::read(&cert)?);
    text.extend_from_slice(&Zeroizing::new(fs::read(&key)?));
    fs::remove_file(cert)?;
    fs::remove_file(key)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::super::tests::Temp;
    use super::*;

    const HOST: &str = "panel.example.org";

    fn pair() -> (String, String) {
        let ck = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    }

    /// Writes a pair the way Caddy keeps it, `age` seconds old.
    fn issue(dir: &Temp, authority: &str, (cert, key): &(String, String), age: u64) -> PathBuf {
        let path = dir.0.join("store").join(authority).join(HOST);
        fs::create_dir_all(&path).unwrap();
        let path = path.join(HOST);
        fs::write(with(&path, "key"), key).unwrap();
        fs::write(with(&path, "crt"), cert).unwrap();
        let time = SystemTime::now() - Duration::from_secs(age);
        fs::File::options()
            .write(true)
            .open(with(&path, "crt"))
            .unwrap()
            .set_modified(time)
            .unwrap();
        path
    }

    fn files(dir: &Temp) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir.0.join("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_long_domain_gets_a_temporary_certificate() {
        let dir = Temp::new();
        let file = dir.0.join("site.pem");
        let host = format!("{}.{}.example.org", "a".repeat(63), "b".repeat(63));
        assert!(!update(&dir.0.join("store"), &host, &file).unwrap());
        server_tls_config(&file, &file).unwrap();
    }

    /// The directory belongs to an account that talks to the internet. The
    /// tunnel waits for this service, so the work has a limit.
    #[test]
    fn negative_only_a_few_authorities_are_looked_at() {
        let dir = Temp::new();
        let bad = (pair().0, pair().1);
        for n in 0..AUTHORITIES * 3 {
            issue(&dir, &format!("{n}"), &bad, 10);
        }
        let store = dir.0.join("store");
        assert_eq!(candidates(&store, HOST).len(), AUTHORITIES);
    }

    #[test]
    fn the_tunnel_gets_the_newest_usable_certificate() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = Temp::new();
        let (store, file) = (dir.0.join("store"), dir.0.join("out/site.pem"));
        fs::create_dir(dir.0.join("out")).unwrap();

        // Before Caddy has one, the server can already start.
        assert!(!update(&store, HOST, &file).unwrap());
        server_tls_config(&file, &file).unwrap();
        let first = fs::read(&file).unwrap();
        assert!(!update(&store, HOST, &file).unwrap());
        assert_eq!(fs::read(&file).unwrap(), first);
        assert_eq!(files(&dir), ["site.pem"]);

        let (old, new) = (pair(), pair());
        issue(&dir, "old-authority", &old, 1000);
        assert!(update(&store, HOST, &file).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), old.0.clone() + &old.1);
        let path = issue(&dir, "authority", &new, 10);
        assert!(update(&store, HOST, &file).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), new.0.clone() + &new.1);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // A renewal in progress, a foreign key, a link to another file.
        let key = with(&path, "key");
        for text in [String::new(), pair().1] {
            fs::write(&key, text).unwrap();
            assert!(update(&store, HOST, &file).unwrap());
            assert_eq!(fs::read_to_string(&file).unwrap(), old.0.clone() + &old.1);
        }
        fs::write(dir.0.join("secret"), &new.1).unwrap();
        fs::remove_file(&key).unwrap();
        symlink(dir.0.join("secret"), &key).unwrap();
        assert!(update(&store, HOST, &file).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), old.0.clone() + &old.1);

        // Caddy's directory is gone: keep what works.
        fs::remove_dir_all(&store).unwrap();
        assert!(!update(&store, HOST, &file).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), old.0 + &old.1);
        assert_eq!(files(&dir), ["site.pem"]);
    }
}
