//! Each numbered slot has a private directory. Only a complete, validated
//! entry can be published. No imported string is ever used as a file name.

use std::{
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use alpha_cli::{
    keys,
    profile::{Profile, ProfileView, MAX_PROFILE_LEN},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Config, Result};

pub(super) struct Store {
    pub root: PathBuf,
    _lock: File,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub registered: bool,
    pub source: Source,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Source {
    Server(super::server::Server),
    Client {
        view: Box<ProfileView>,
        psk: bool,
        pq: bool,
    },
}

pub(super) fn directory(root: &Path, slot: u8) -> Result<PathBuf> {
    if slot > 15 {
        return Err("invalid slot".into());
    }
    Ok(root.join(format!("slot-{slot}")))
}

pub(super) fn label(value: &str) -> Result<String> {
    let name = value.trim();
    if name.is_empty() || name.chars().count() > 48 || value.chars().any(char::is_control) {
        return Err("invalid profile name".into());
    }
    Ok(name.to_owned())
}

pub(super) fn check_private(path: &Path, dir: bool) -> Result<()> {
    let m = path.symlink_metadata()?;
    let regular = if dir {
        m.is_dir()
    } else {
        m.is_file() && m.len() <= 512 * 1024 && m.nlink() == 1
    };
    if !regular || m.mode() & 0o077 != 0 || m.uid() != nix::unistd::geteuid().as_raw() {
        return Err("expected private storage (directories 0700, files 0600)".into());
    }
    Ok(())
}

pub(super) fn read_key(dir: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let path = dir.join(name);
    check_private(&path, false)?;
    let b64 = Zeroizing::new(fs::read_to_string(path)?);
    STANDARD
        .decode(b64.trim())
        .map(Zeroizing::new)
        .map_err(|_| "invalid stored key".into())
}

impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        if !root.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(root)?;
        }
        check_private(root, true)?;
        let lock = File::open(root)?;
        lock.try_lock().map_err(|_| "profile store is busy")?;
        Ok(Self {
            root: root.to_owned(),
            _lock: lock,
        })
    }

    pub fn import(&self, slot: u8, name: &str, text: &str) -> Result<()> {
        if text.len() > MAX_PROFILE_LEN {
            return Err("profile too large".into());
        }
        let profile = Profile::from_toml(text).map_err(|_| "invalid app profile")?;
        let view = profile.view();
        if !view.included_apps.is_empty() || !view.excluded_apps.is_empty() {
            return Err("remove app filters before importing on a router".into());
        }
        let source = Source::Client {
            view: Box::new(view.clone()),
            psk: profile.psk_bytes().is_some(),
            pq: profile.pq_private_key_bytes().is_some(),
        };
        self.create(slot, name, source, |dir| {
            let write = |file: &str, bytes: &[u8]| {
                keys::write_secret_file(&dir.join(file), &Zeroizing::new(STANDARD.encode(bytes)))
            };
            write("key", profile.private_key_bytes())?;
            if let Some(value) = profile.psk_bytes() {
                write("psk", value)?;
            }
            if let Some(value) = profile.pq_private_key_bytes() {
                write("pq", value)?;
            }
            Ok(())
        })
    }

    pub fn create(
        &self,
        slot: u8,
        name: &str,
        source: Source,
        fill: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let entry = Entry {
            name: label(name)?,
            id: format!("{:016x}", OsRng.next_u64()),
            enabled: false,
            registered: false,
            source,
        };
        let dir = directory(&self.root, slot)?;
        if dir.try_exists()? {
            return Err("occupied slot".into());
        }
        let temp = self.root.join(format!(".create-{}", entry.id));
        fs::DirBuilder::new().mode(0o700).create(&temp)?;
        let result = (|| {
            fill(&temp)?;
            entry.config(&temp)?;
            entry.save(&temp)?;
            fs::rename(&temp, dir)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temp);
        }
        result
    }
}

impl Entry {
    pub fn check_addresses(&self, slot: u8) -> Result<()> {
        match &self.source {
            Source::Client { view, .. } => {
                let hosts: Vec<_> = view.addresses.iter().map(|a| a.addr().into()).collect();
                super::ndm::check_addresses(&hosts, slot)
            }
            Source::Server(server) => {
                super::ndm::check_addresses(&[server.settings.address.into()], slot)
            }
        }
    }

    pub fn load(dir: &Path) -> Result<Self> {
        check_private(dir.parent().ok_or("missing store")?, true)?;
        check_private(dir, true)?;
        let file = dir.join("profile.json");
        check_private(&file, false)?;
        let raw = Zeroizing::new(fs::read(file)?);
        serde_json::from_slice(&raw).map_err(|_| "invalid stored profile".into())
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let tmp = dir.join(format!(".write-{:016x}", OsRng.next_u64()));
        let data = Zeroizing::new(serde_json::to_string(self)?);
        if data.len() >= 512 * 1024 {
            return Err("profile storage limit reached".into());
        }
        keys::write_secret_file(&tmp, &data)?;
        if let Err(error) = fs::rename(&tmp, dir.join("profile.json")) {
            let _ = fs::remove_file(tmp);
            return Err(error.into());
        }
        Ok(())
    }

    pub fn config(&self, dir: &Path) -> Result<Config> {
        match &self.source {
            Source::Server(server) => server.config(dir),
            Source::Client { view, psk, pq } => {
                let key = read_key(dir, "key")?;
                let shared = psk.then(|| read_key(dir, "psk")).transpose()?;
                let seed = pq.then(|| read_key(dir, "pq")).transpose()?;
                let profile = Profile::new(
                    (**view).clone(),
                    &key,
                    shared.as_deref().map(Vec::as_slice),
                    seed.as_deref().map(Vec::as_slice),
                )?;
                let mut config = profile.to_config()?;
                config.interface.private_key_file = dir.join("key");
                config.interface.pq_private_key_file = pq.then(|| dir.join("pq"));
                config.peers[0].psk_file = psk.then(|| dir.join("psk"));
                Ok(config)
            }
        }
    }
}
