//! The certificate of the HTTPS server (`SPEC.md` §12.2). It is read again
//! after a renewal, so the server keeps its tunnels.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{info, warn};
use zeroize::Zeroizing;

use super::https::{ring_provider, HttpsError};

/// A new connection looks for a renewed certificate at most this often.
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// A certificate chain and its key in PEM files. Both may be in one file.
pub(super) struct FileCertificate {
    cert: PathBuf,
    key: PathBuf,
    every: Duration,
    current: RwLock<Arc<CertifiedKey>>,
    watch: Mutex<Watch>,
}

struct Watch {
    next: Instant,
    /// Why the files cannot be used now, as already reported.
    problem: Option<String>,
}

impl fmt::Debug for FileCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileCertificate")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

impl FileCertificate {
    pub(super) fn open(cert: &Path, key: &Path) -> Result<Self, HttpsError> {
        Self::checked_every(cert, key, CHECK_EVERY)
    }

    fn checked_every(cert: &Path, key: &Path, every: Duration) -> Result<Self, HttpsError> {
        Ok(Self {
            current: RwLock::new(Arc::new(load(cert, key)?)),
            watch: Mutex::new(Watch {
                next: Instant::now() + every,
                problem: None,
            }),
            cert: cert.into(),
            key: key.into(),
            every,
        })
    }

    /// The certificate for a new connection.
    fn latest(&self) -> Arc<CertifiedKey> {
        // One connection looks at the files, the others do not wait for it.
        if let Ok(mut watch) = self.watch.try_lock() {
            let now = Instant::now();
            if now >= watch.next {
                watch.next = now + self.every;
                self.refresh(&mut watch);
            }
        }
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// A renewal that cannot be used, a half-written one for example, leaves
    /// the old certificate in place.
    fn refresh(&self, watch: &mut Watch) {
        match load(&self.cert, &self.key) {
            Ok(pair) => {
                watch.problem = None;
                let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
                if pair.cert != current.cert {
                    *current = Arc::new(pair);
                    info!("the renewed HTTPS certificate is in use");
                }
            }
            Err(error) => {
                let problem = error.to_string();
                if watch.problem.as_ref() != Some(&problem) {
                    warn!(%error, "cannot use the renewed HTTPS certificate, keeping the old one");
                    watch.problem = Some(problem);
                }
            }
        }
    }
}

impl ResolvesServerCert for FileCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.latest())
    }
}

/// PEM errors are dropped on purpose: some carry raw lines of the file,
/// which for the key file could be key material.
fn load(cert: &Path, key: &Path) -> Result<CertifiedKey, HttpsError> {
    // The key may be in the same file.
    let text = fs::read(cert).map_err(|_| HttpsError::Certificate { path: cert.into() })?;
    let chain = CertificateDer::pem_slice_iter(&Zeroizing::new(text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| HttpsError::Certificate { path: cert.into() })?;
    if chain.is_empty() {
        return Err(HttpsError::NoCertificates { path: cert.into() });
    }
    let failed = || HttpsError::PrivateKey { path: key.into() };
    let text = Zeroizing::new(fs::read(key).map_err(|_| failed())?);
    let key = PrivateKeyDer::from_pem_slice(&text).map_err(|_| failed())?;
    CertifiedKey::from_der(chain, key, &ring_provider()).map_err(HttpsError::Tls)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Files {
        dir: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    }

    impl Files {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("alpha-certificate-{tag}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self {
                cert: dir.join("cert.pem"),
                key: dir.join("key.pem"),
                dir,
            }
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Certificate and key in PEM, and the certificate as the client sees it.
    fn issue() -> (String, String, CertificateDer<'static>) {
        let pair = rcgen::generate_simple_self_signed(vec!["a.test".to_owned()]).unwrap();
        let key = pair.signing_key.serialize_pem();
        (pair.cert.pem(), key, pair.cert.der().clone())
    }

    fn shown(certificate: &FileCertificate) -> CertificateDer<'static> {
        certificate.latest().cert[0].clone()
    }

    #[test]
    fn a_renewed_certificate_is_used_without_a_restart() {
        let files = Files::new("renewed");
        let (pem, key, old) = issue();
        // Certificate and key in one file, replaced at once.
        fs::write(&files.cert, key + &pem).unwrap();
        let served =
            FileCertificate::checked_every(&files.cert, &files.cert, Duration::ZERO).unwrap();
        assert_eq!(shown(&served), old);
        let (pem, key, new) = issue();
        fs::write(&files.key, key + &pem).unwrap();
        fs::rename(&files.key, &files.cert).unwrap();
        assert_eq!(shown(&served), new);
    }

    #[test]
    fn negative_an_unusable_renewal_keeps_the_old_certificate() {
        let files = Files::new("unusable");
        let (pem, key, old) = issue();
        fs::write(&files.cert, &pem).unwrap();
        fs::write(&files.key, &key).unwrap();
        let served =
            FileCertificate::checked_every(&files.cert, &files.key, Duration::ZERO).unwrap();
        let (new_pem, new_key, new) = issue();
        // Half written, gone, and the key still the old one.
        for bad in [
            Some("-----BEGIN CERTIFICATE-----\nMII"),
            None,
            Some(new_pem.as_str()),
        ] {
            match bad {
                Some(text) => fs::write(&files.cert, text).unwrap(),
                None => fs::remove_file(&files.cert).unwrap(),
            }
            assert_eq!(shown(&served), old, "{bad:?}");
        }
        // The key follows: the pair is complete now.
        fs::write(&files.key, new_key).unwrap();
        assert_eq!(shown(&served), new);
    }

    /// The operator learns about a renewal that the server cannot read, once,
    /// and again if it happens after a good one.
    #[test]
    fn negative_every_problem_is_reported_once() {
        let files = Files::new("reported");
        let (pem, key, _) = issue();
        fs::write(&files.cert, key.clone() + &pem).unwrap();
        let served =
            FileCertificate::checked_every(&files.cert, &files.cert, Duration::ZERO).unwrap();
        let problem = || {
            served.latest();
            served.watch.lock().unwrap().problem.clone()
        };
        assert_eq!(problem(), None);
        fs::remove_file(&files.cert).unwrap();
        let missing = problem().unwrap();
        assert!(missing.contains("cert.pem"), "{missing}");
        assert_eq!(problem(), Some(missing));
        fs::write(&files.cert, key + &pem).unwrap();
        assert_eq!(problem(), None);
    }

    #[test]
    fn files_are_not_read_for_every_connection() {
        let files = Files::new("rarely");
        let (pem, key, old) = issue();
        fs::write(&files.cert, key + &pem).unwrap();
        let served = FileCertificate::open(&files.cert, &files.cert).unwrap();
        let (pem, key, _) = issue();
        fs::write(&files.cert, key + &pem).unwrap();
        assert_eq!(shown(&served), old);
    }
}
