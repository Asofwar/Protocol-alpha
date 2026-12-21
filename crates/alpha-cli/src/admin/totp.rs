//! Local second factor for the single panel administrator. The web service
//! serializes enrollment, authentication and disable with the same lock.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use totp_rs::{Builder, Secret, Totp as Generator};
use zeroize::Zeroizing;

use super::{atomic, bounded, Result};

const FILE: &str = "totp.json";
const LIFETIME: Duration = Duration::from_secs(300);
const MAX_RECORD: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<S> {
    secret: S,
    last_step: u64,
}

struct Pending {
    otp: Generator,
    session: Zeroizing<String>,
    since: Instant,
}

pub(super) struct Totp {
    path: PathBuf,
    pending: Option<Pending>,
    enabled: bool,
}

fn seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn generator(secret: Secret) -> Result<Generator> {
    if secret.as_bytes().len() != 20 {
        return Err("invalid TOTP secret length".into());
    }
    // RFC 6238 defaults for compatibility with authenticator apps.
    Ok(Builder::new()
        .with_secret(secret)
        .with_digits(6)
        .with_step_duration(30)
        .with_skew(1)
        .build()?)
}

fn private(md: &fs::Metadata) -> bool {
    md.mode() & 0o077 == 0 && md.uid() == nix::unistd::Uid::effective().as_raw()
}

fn load(path: &Path) -> Result<Option<(Generator, u64)>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let md = file.metadata()?;
    if !md.is_file() || !private(&md) {
        return Err("insecure TOTP file".into());
    }
    let record: Record<Secret> =
        serde_json::from_slice(&bounded(file, MAX_RECORD)?).map_err(|_| "invalid TOTP file")?;
    Ok(Some((generator(record.secret)?, record.last_step)))
}

fn save(path: &Path, otp: &Generator, last_step: u64) -> Result<()> {
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_RECORD));
    serde_json::to_writer(
        &mut *data,
        &Record {
            secret: otp.secret(),
            last_step,
        },
    )?;
    atomic(path, &data)
}

impl Totp {
    /// Missing state is allowed only on startup, e.g. after an offline reset.
    pub(super) fn open(dir: &Path) -> Result<Self> {
        let md = fs::metadata(dir)?;
        if !md.is_dir() || !private(&md) {
            return Err("insecure TOTP directory".into());
        }
        let path = dir.join(FILE);
        Ok(Self {
            enabled: load(&path)?.is_some(),
            path,
            pending: None,
        })
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Return the provisioning URI only once. Starting over cancels the old QR.
    pub(super) fn begin(&mut self, session: &str) -> Result<Option<Zeroizing<String>>> {
        if self.enabled || session.is_empty() {
            return Ok(None);
        }
        let mut key = Zeroizing::new([0; 20]);
        OsRng
            .try_fill_bytes(&mut *key)
            .map_err(|_| "TOTP entropy unavailable")?;
        let otp = generator(Secret::new_stack(*key))?;
        let secret = Zeroizing::new(otp.secret().to_base32());
        let uri = Zeroizing::new(format!(
            "otpauth://totp/Protocol%20Alpha:admin?secret={}&issuer=Protocol%20Alpha&algorithm=SHA1&digits=6&period=30",
            secret.as_str()
        ));
        self.pending = Some(Pending {
            otp,
            session: Zeroizing::new(session.to_owned()),
            since: Instant::now(),
        });
        Ok(Some(uri))
    }

    pub(super) fn can_confirm(&mut self, session: &str) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.since.elapsed() >= LIFETIME)
        {
            self.pending = None;
        }
        self.pending
            .as_ref()
            .is_some_and(|p| bool::from(p.session.as_bytes().ct_eq(session.as_bytes())))
    }

    /// Consume the first code during enrollment, before allowing any login.
    pub(super) fn confirm(&mut self, session: &str, code: &str) -> Result<bool> {
        if !self.can_confirm(session) {
            return Ok(false);
        }
        let Some(pending) = &self.pending else {
            return Ok(false);
        };
        let Some(step) = pending.otp.check(code, seconds()?) else {
            return Ok(false);
        };
        let result = save(&self.path, &pending.otp, step);
        self.pending = None;
        // Even if the final directory fsync failed after the rename, never
        // allow a login with the admin token alone if the file might exist.
        self.enabled = result.is_ok() || self.path.try_exists().unwrap_or(true);
        result?;
        Ok(true)
    }

    pub(super) fn verify(&mut self, code: &str) -> Result<bool> {
        self.verify_at(code, seconds()?)
    }

    fn verify_at(&mut self, code: &str, time: u64) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        let (otp, last) = load(&self.path)?.ok_or("missing TOTP state")?;
        // Persist the matched step (not the server's current step) so clock
        // drift, a backward clock jump or a restart cannot replay a code.
        let Some(step) = otp.check(code, time).filter(|&step| step > last) else {
            return Ok(false);
        };
        save(&self.path, &otp, step)?;
        Ok(true)
    }

    pub(super) fn disable(&mut self, code: &str) -> Result<bool> {
        if !self.verify(code)? {
            return Ok(false);
        }
        fs::remove_file(&self.path)?;
        File::open(self.path.parent().ok_or("missing TOTP directory")?)?.sync_all()?;
        self.enabled = false;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "totp/tests.rs"]
mod tests;
