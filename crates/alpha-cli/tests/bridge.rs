//! Command line of `alpha-bridge`: `--check` never opens a socket.

use std::{
    fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use alpha_cli::keys::{derive_public_key_b64, generate_private_key_b64, write_secret_file};
use rand_core::{OsRng, RngCore};

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("alpha-bridge-cli-{:016x}", OsRng.next_u64()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// Write one responder profile and return its path.
    fn leg(&self, id: u8, port: u16, https: &str) -> PathBuf {
        let key = self.0.join(format!("{id}.key"));
        write_secret_file(&key, &generate_private_key_b64()).unwrap();
        let peer = derive_public_key_b64(&generate_private_key_b64()).unwrap();
        let profile = self.0.join(format!("{id}.toml"));
        let text = format!(
            "[interface]\nprivate_key_file = '{}'\naddress = ['10.{id}.0.1/24']\n\
             listen_port = {port}\n[[peer]]\npublic_key = '{peer}'\n\
             allowed_ips = ['10.{id}.0.2/32']\n{https}",
            key.display()
        );
        fs::write(&profile, text).unwrap();
        profile
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bridge(udp: &Path, https: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_alpha-bridge"))
        .arg("--udp")
        .arg(udp)
        .arg("--https")
        .arg(https)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn check_validates_without_binding_and_a_start_needs_the_port() {
    let lab = Lab::new();
    let cert = rcgen::generate_simple_self_signed(vec!["exit.test".into()]).unwrap();
    let (pem, key) = (lab.0.join("cert.pem"), lab.0.join("tls.key"));
    fs::write(&pem, cert.cert.pem()).unwrap();
    write_secret_file(&key, &cert.signing_key.serialize_pem()).unwrap();
    // Taken for the whole test: a successful check proves it was not bound.
    let taken = UdpSocket::bind("0.0.0.0:0").unwrap();
    let udp = lab.leg(92, taken.local_addr().unwrap().port(), "");
    let https = lab.leg(
        93,
        51821,
        &format!(
            "[https]\nlisten = '[2001:db8::1]:18443'\ncert_file = '{}'\nkey_file = '{}'\n",
            pem.display(),
            key.display()
        ),
    );

    let checked = bridge(&udp, &https, &["--check"]);
    let errors = String::from_utf8_lossy(&checked.stderr);
    assert!(checked.status.success(), "{errors}");
    assert_eq!(checked.stdout, b"Bridge configuration valid\n");

    let started = bridge(&udp, &https, &[]);
    assert!(!started.status.success());
    assert!(started.stdout.is_empty());
    #[cfg(target_os = "linux")]
    assert!(String::from_utf8_lossy(&started.stderr).contains("AddrInUse"));

    // Both modes reject the same leg used twice.
    for args in [&["--check"][..], &[]] {
        assert!(!bridge(&udp, &udp, args).status.success());
    }
}
