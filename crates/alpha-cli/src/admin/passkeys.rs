//! Optional WebAuthn for the one console administrator. Only the public
//! credentials survive a restart. The caller serializes operations and
//! checks the live session and administrator proof before managing keys.
use std::{
    collections::VecDeque,
    fs::{self, File, Metadata, OpenOptions},
    io::ErrorKind,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};
use zeroize::Zeroizing;

use super::{atomic, bounded, node, now, random_token, Result};

#[path = "passkeys/wire.rs"]
mod wire;

const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_KEYS: usize = 8;
/// Logins waiting for the device, of all visitors together. The page that
/// asks for them needs no session, so the oldest one gives way.
const MAX_LOGINS: usize = 1024;
/// The same for one visitor, who can only push out their own.
const VISITOR_LOGINS: usize = 4;
const STORE_LIMIT: usize = 1024 * 1024;
const REJECTED: &str = "passkey unavailable";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    id: String,
    name: String,
    created: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    entry: Entry,
    key: Passkey,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Store {
    domain: String,
    user: Uuid,
    keys: Vec<Record>,
    #[serde(skip)]
    file: Option<Metadata>,
}

impl Store {
    fn read(path: &Path, domain: &str) -> Result<Self> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    domain: domain.into(),
                    user: Uuid::new_v4(),
                    keys: Vec::new(),
                    file: None,
                })
            }
            Err(_) => return Err(REJECTED.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(REJECTED.into());
        }
        let mut db: Self =
            serde_json::from_slice(&bounded(file, STORE_LIMIT)?).map_err(|_| REJECTED)?;
        if db.domain != domain || db.user.is_nil() || db.keys.is_empty() || db.keys.len() > MAX_KEYS
        {
            return Err(REJECTED.into());
        }
        for (i, record) in db.keys.iter().enumerate() {
            let id = &record.entry.id;
            if !wire::valid_name(&record.entry.name)
                || id.len() != 43
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                || !(1..=1023).contains(&record.key.cred_id().len())
                || db
                    .keys
                    .iter()
                    .take(i)
                    .any(|other| other.entry.id == *id || other.key == record.key)
            {
                return Err(REJECTED.into());
            }
        }
        db.file = Some(meta);
        Ok(db)
    }

    // The panel is the only writer. A replacement, removal or in-place
    // edit from outside the service must not revive stale credentials.
    fn check_file(&self, path: &Path) -> Result<()> {
        match (&self.file, path.symlink_metadata()) {
            (None, Err(e)) if e.kind() == ErrorKind::NotFound => Ok(()),
            (Some(old), Ok(new))
                if old.dev() == new.dev()
                    && old.ino() == new.ino()
                    && old.ctime() == new.ctime()
                    && old.ctime_nsec() == new.ctime_nsec() =>
            {
                Ok(())
            }
            _ => Err(REJECTED.into()),
        }
    }
}

struct Registration {
    session: Zeroizing<String>,
    name: String,
    state: PasskeyRegistration,
}

struct Pending<T> {
    ticket: Zeroizing<String>,
    until: Instant,
    state: T,
}

impl<T> Pending<T> {
    fn issue(options: impl Serialize, state: T) -> Result<(Self, Value)> {
        let mut body = serde_json::to_value(options)?;
        let ticket = random_token();
        body.as_object_mut()
            .ok_or(REJECTED)?
            .insert("ticket".into(), Value::String(ticket.to_string()));
        Ok((
            Self {
                ticket,
                until: Instant::now() + TIMEOUT,
                state,
            },
            body,
        ))
    }

    fn matches(&self, ticket: &str) -> bool {
        self.until > Instant::now() && bool::from(self.ticket.as_bytes().ct_eq(ticket.as_bytes()))
    }
}

pub(super) struct Passkeys {
    path: PathBuf,
    address: String,
    web: Webauthn,
    store: Option<Store>,
    registration: Option<Pending<Registration>>,
    logins: VecDeque<(Option<IpAddr>, Pending<PasskeyAuthentication>)>,
}

impl Passkeys {
    /// `address` is the panel's domain, with a port if the panel has its own.
    pub(super) fn open(dir: &Path, address: &str) -> Result<Self> {
        if address.is_empty() || !node::valid_address(address) || !dir.is_dir() {
            return Err(REJECTED.into());
        }
        // Browsers bind a key to the domain, whatever the port.
        let (domain, _) = node::split_address(address);
        let origin = Url::parse(&format!("https://{address}"))?;
        let web = WebauthnBuilder::new(domain, &origin)?
            .rp_name("Protocol Alpha")
            .timeout(TIMEOUT)
            .build()?;
        let path = dir.join("passkeys.json");
        let store = Some(Store::read(&path, domain)?);
        Ok(Self {
            path,
            address: address.into(),
            web,
            store,
            registration: None,
            logins: VecDeque::new(),
        })
    }

    fn current(&self) -> Result<&Store> {
        let db = self.store.as_ref().ok_or(REJECTED)?;
        db.check_file(&self.path)?;
        Ok(db)
    }

    // Authentication challenges include a snapshot of keys and counters.
    // Never use a stale snapshot after a revocation or a counter change.
    // A failed write (including directory sync) locks out passkeys until restart.
    fn save(&mut self) -> Result<()> {
        self.logins.clear();
        self.registration = None;
        let mut db = self.store.take().ok_or(REJECTED)?;
        db.check_file(&self.path)?;
        if db.keys.is_empty() {
            // The rollback guard uses file presence to detect active keys.
            fs::remove_file(&self.path)?;
            File::open(self.path.parent().ok_or(REJECTED)?)?.sync_all()?;
            db.file = None;
            db.user = Uuid::new_v4();
        } else {
            let bytes = serde_json::to_vec(&db)?;
            if bytes.len() > STORE_LIMIT {
                return Err(REJECTED.into());
            }
            atomic(&self.path, &bytes)?;
            db.file = Some(self.path.symlink_metadata()?);
        }
        self.store = Some(db);
        Ok(())
    }

    pub(super) fn list(&self) -> Result<Vec<Entry>> {
        Ok(self
            .current()?
            .keys
            .iter()
            .map(|r| r.entry.clone())
            .collect())
    }

    pub(super) fn remove(&mut self, id: &str) -> Result<()> {
        let db = self.store.as_mut().ok_or(REJECTED)?;
        let index = db
            .keys
            .iter()
            .position(|r| r.entry.id == id)
            .ok_or(REJECTED)?;
        db.keys.remove(index);
        self.save()
    }

    pub(super) fn start_registration(&mut self, session: &str, name: &str) -> Result<Value> {
        let db = self.current()?;
        if db.keys.len() >= MAX_KEYS || !wire::valid_name(name) || session.len() != 43 {
            return Err(REJECTED.into());
        }
        let exclude = db.keys.iter().map(|r| r.key.cred_id().clone()).collect();
        let (options, state) = self.web.start_passkey_registration(
            db.user,
            "admin",
            "Protocol Alpha",
            Some(exclude),
        )?;
        let (pending, body) = Pending::issue(
            options,
            Registration {
                session: Zeroizing::new(session.into()),
                name: name.into(),
                state,
            },
        )?;
        self.registration = Some(pending);
        Ok(body)
    }

    pub(super) fn finish_registration(
        &mut self,
        session: &str,
        ticket: &str,
        credential: &[u8],
    ) -> Result<()> {
        if !self
            .registration
            .as_ref()
            .is_some_and(|r| r.matches(ticket))
        {
            return Err(REJECTED.into());
        }
        let pending = self.registration.take().ok_or(REJECTED)?.state;
        if !bool::from(pending.session.as_bytes().ct_eq(session.as_bytes())) {
            return Err(REJECTED.into());
        }
        let db = self.store.as_mut().ok_or(REJECTED)?;
        let client = wire::registration(credential, &self.address).ok_or(REJECTED)?;
        let key = self
            .web
            .finish_passkey_registration(&client, &pending.state)
            .map_err(|_| REJECTED)?;
        if key.cred_id() != &client.raw_id || db.keys.iter().any(|r| r.key == key) {
            return Err(REJECTED.into());
        }
        let entry = Entry {
            id: random_token().to_string(),
            name: pending.name,
            created: now(),
        };
        db.keys.push(Record { entry, key });
        self.save()
    }

    pub(super) fn start_login(&mut self, visitor: Option<IpAddr>) -> Result<Value> {
        let now = Instant::now();
        self.logins.retain(|(_, p)| p.until > now);
        let db = self.current()?;
        if db.keys.is_empty() {
            return Err(REJECTED.into());
        }
        let keys: Vec<_> = db.keys.iter().map(|r| r.key.clone()).collect();
        let (options, state) = self.web.start_passkey_authentication(&keys)?;
        let (pending, body) = Pending::issue(options, state)?;
        let own = |(from, _): &(Option<IpAddr>, _)| *from == visitor;
        if self.logins.iter().filter(|p| own(p)).count() >= VISITOR_LOGINS {
            if let Some(oldest) = self.logins.iter().position(own) {
                self.logins.remove(oldest);
            }
        } else if self.logins.len() >= MAX_LOGINS {
            self.logins.pop_front();
        }
        self.logins.push_back((visitor, pending));
        Ok(body)
    }

    pub(super) fn finish_login(&mut self, ticket: &str, credential: &[u8]) -> Result<()> {
        let index = self
            .logins
            .iter()
            .position(|(_, r)| r.matches(ticket))
            .ok_or(REJECTED)?;
        let (_, pending) = self.logins.remove(index).ok_or(REJECTED)?;
        let db = self.current()?;
        let client =
            wire::assertion(credential, &self.address, db.user.as_bytes()).ok_or(REJECTED)?;
        let result = self
            .web
            .finish_passkey_authentication(&client, &pending.state)
            .map_err(|_| REJECTED)?;
        if !result.user_verified() {
            return Err(REJECTED.into());
        }
        let changed = self
            .store
            .as_mut()
            .ok_or(REJECTED)?
            .keys
            .iter_mut()
            .find_map(|r| r.key.update_credential(&result))
            .ok_or(REJECTED)?;
        if changed {
            self.save()?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "panel-passkeys-tests"))]
#[path = "passkeys/tests.rs"]
mod tests;
