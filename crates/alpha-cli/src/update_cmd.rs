//! `alpha update`: looks for a new version and checks signed update files
//! (`ROADMAP.md` T-26, `docs/updates.md`). It installs nothing.

use std::error::Error;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use alpha_cli::update::fetch::{Fetcher, PackageCheck};
use alpha_cli::update::manifest::{Manifest, UpdateKey, Version, MAX_MANIFEST_LEN};
use alpha_cli::update::{self, UPDATE_KEYS, UPDATE_URL};

/// Subcommands of `alpha update`.
#[derive(Debug, clap::Subcommand)]
pub enum UpdateCommand {
    /// Ask whether a version newer than this one has been released.
    Check,
    /// Check the signature of an update file and print what it offers.
    Verify {
        /// The update file (`clients-v1` of a release).
        file: PathBuf,
        /// Public key in base64 to trust instead of the built-in ones.
        #[arg(long, value_name = "BASE64")]
        public_key: Option<UpdateKey>,
        /// Folder with the packages: each one named in the file must be
        /// there with the right length and SHA-256.
        #[arg(long, value_name = "DIR")]
        packages: Option<PathBuf>,
    },
}

/// Runs the command and returns the text to print.
pub fn run(command: UpdateCommand) -> Result<String, Box<dyn Error>> {
    match command {
        UpdateCommand::Check => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let fetcher = Fetcher::new();
            let manifest = runtime.block_on(update::latest(&fetcher, UPDATE_URL, UPDATE_KEYS))?;
            Ok(describe_check(&manifest, Version::current()))
        }
        UpdateCommand::Verify {
            file,
            public_key,
            packages,
        } => {
            let manifest = match &public_key {
                Some(key) => Manifest::open(&read_manifest(&file)?, std::slice::from_ref(key)),
                None => Manifest::open(&read_manifest(&file)?, UPDATE_KEYS),
            }?;
            if let Some(dir) = packages {
                check_packages(&manifest, &dir)?;
            }
            Ok(describe(&manifest))
        }
    }
}

fn describe_check(manifest: &Manifest, installed: Version) -> String {
    if manifest.version > installed {
        format!(
            "version {0} is out, this is {installed}: \
             https://github.com/Asofwar/Protocol-alpha/releases/tag/v{0}",
            manifest.version
        )
    } else {
        format!("this is the newest version, {installed}")
    }
}

fn describe(manifest: &Manifest) -> String {
    let mut text = format!(
        "update file OK: version {}, installs {}",
        manifest.version,
        if manifest.automatic {
            "by itself"
        } else {
            "only when asked"
        }
    );
    for (target, package) in &manifest.packages {
        // Signed, but still text from a file: Debug escapes control
        // characters, so the terminal sees none.
        text += &format!("\n{target:?}: {} bytes, {:?}", package.size, package.url);
    }
    text
}

/// Reads at most one byte more than the limit, which `Manifest::open` then
/// refuses.
fn read_manifest(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut file = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_MANIFEST_LEN as u64 + 1).read_to_end(&mut file))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(file)
}

/// Compares the files in `dir`, named like the last part of their URLs, with
/// the manifest.
fn check_packages(manifest: &Manifest, dir: &Path) -> Result<(), Box<dyn Error>> {
    for package in manifest.packages.values() {
        let name = package.url.rsplit('/').next().unwrap_or_default();
        let plain = !name.starts_with('.')
            && !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !plain {
            return Err(format!("no plain file name in {:?}", package.url).into());
        }
        let mut file = File::open(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        let mut check = PackageCheck::new(package);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| format!("{name}: {e}"))?;
            if n == 0 {
                break;
            }
            check
                .update(buf.get(..n).unwrap_or_default())
                .map_err(|e| format!("{name}: {e}"))?;
        }
        check.finish().map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}
