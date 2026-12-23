//! The Windows installer (MSI) of the desktop app as an [`Installer`] of new
//! versions (`ROADMAP.md` T-26.2, `docs/updates.md`).
//!
//! `msiexec` does the work. It runs as SYSTEM like this service, stops the
//! service, replaces the app and the service and starts the service again;
//! a failure brings the old version back (`apps/desktop/build.gradle.kts`).
//! The app itself runs as the user, so afterwards it is opened with the
//! token of the user of that logon session, never as SYSTEM.
//!
//! The `unsafe` blocks here are Windows system calls (`CLAUDE.md` §6.3).

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSTALL_ALREADY_RUNNING, ERROR_SHARING_VIOLATION, ERROR_SUCCESS,
    ERROR_SUCCESS_REBOOT_INITIATED, ERROR_SUCCESS_REBOOT_REQUIRED, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MsiEnumRelatedProductsW, MsiGetProductInfoW,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, OpenMutexW, ReleaseMutex, WaitForSingleObject,
    CREATE_UNICODE_ENVIRONMENT, MUTEX_MODIFY_STATE, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::access;
use super::updates::{InstallError, Installer};
use super::windows::wide;
use crate::update::manifest::{Version, WINDOWS_X64_MSI};

/// What all versions of the MSI have in common (`upgradeUuid` in
/// `apps/desktop/build.gradle.kts`).
const UPGRADE_CODE: &str = "{0F8A61EA-62F3-40F3-85D4-926C66F05D4E}";

/// Folder of the service below Program Files (`alpha-service.wxi`).
const SERVICE_DIR: [&str; 2] = ["ProtocolAlpha", "service"];

/// The app in its folder.
const APP_EXE: &str = "ProtocolAlpha.exe";

/// Held by Windows Installer while it installs something.
const INSTALLER_MUTEX: &str = r"Global\_MSIExecute";

/// Length of a product code with its terminator.
const PRODUCT_CODE_LEN: usize = 39;

/// Longest value read from Windows Installer, in UTF-16 units.
const MAX_INFO_LEN: usize = 1024;

/// Most products looked at; there is one unless something went wrong.
const MAX_PRODUCTS: u32 = 16;

/// The MSI that this service came with.
#[derive(Debug)]
pub struct Msi {
    default_app: PathBuf,
}

impl Msi {
    /// `None` if this service runs from another folder than the one of the
    /// MSI: then somebody has installed it by hand and updates it so.
    #[must_use]
    pub fn of_this_service() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let program_files = PathBuf::from(
            std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))?,
        );
        let app_dir = program_files.join(SERVICE_DIR[0]);
        let service_dir = app_dir.join(SERVICE_DIR[1]);
        access::is_inside(exe.to_str()?, service_dir.to_str()?).then(|| Self {
            default_app: app_dir.join(APP_EXE),
        })
    }

    /// The installed app: where the MSI says it put it.
    fn app(&self) -> PathBuf {
        app_dir().map_or_else(|| self.default_app.clone(), |dir| dir.join(APP_EXE))
    }
}

/// The folder that the user chose for the app when they installed it.
fn app_dir() -> Option<PathBuf> {
    products()
        .iter()
        .filter_map(|product| product_info(product, "InstallLocation"))
        .map(PathBuf::from)
        .find(|dir| dir.is_absolute() && dir.join(APP_EXE).is_file())
}

/// The property of the MSI that keeps the app in the folder `dir`: without it
/// a new version goes to the default folder. Quoted in the way of `msiexec`,
/// which knows no `"PROPERTY=value"`.
fn app_dir_property(dir: &Path) -> Option<String> {
    // Windows allows no quotes in a path.
    let dir = dir.to_str().filter(|dir| !dir.contains('"'))?;
    let dir = dir.trim_end_matches('\\');
    // The root of a drive needs its backslash.
    let root = if dir.ends_with(':') { "\\" } else { "" };
    Some(format!("INSTALLDIR=\"{dir}{root}\""))
}

impl Installer for Msi {
    fn target(&self) -> &'static str {
        WINDOWS_X64_MSI
    }

    fn suffix(&self) -> &'static str {
        ".msi"
    }

    fn installed(&self) -> io::Result<Version> {
        products()
            .iter()
            .filter_map(|product| product_info(product, "VersionString"))
            .filter_map(|version| version.parse().ok())
            .max()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Windows does not list the app"))
    }

    fn app_is_open(&self) -> bool {
        // Windows opens the file of a running program for writing to nobody.
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(self.app());
        matches!(opened, Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32))
    }

    fn is_busy(&self) -> bool {
        installer_runs()
    }

    fn install(&self, package: &Path, log: &Path) -> Result<(), InstallError> {
        let failed = |err: io::Error| InstallError::Failed(format!("msiexec: {err}"));
        let system = system_dir().map_err(failed)?;
        let folder = app_dir().as_deref().and_then(app_dir_property);
        let status = Command::new(system.join("msiexec.exe"))
            .arg("/i")
            .arg(package)
            .args(["/qn", "/norestart", "/l*v"])
            .arg(log)
            .raw_arg(folder.unwrap_or_default())
            // Not the folder of the service, which is replaced.
            .current_dir(&system)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(failed)?;
        // The exit code of a Windows process is a u32.
        match status.code().map(|code| code as u32) {
            Some(
                ERROR_SUCCESS | ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED,
            ) => Ok(()),
            Some(ERROR_INSTALL_ALREADY_RUNNING) => Err(InstallError::Busy),
            code => Err(InstallError::Failed(format!(
                "msiexec exited with {}",
                code.unwrap_or_default()
            ))),
        }
    }

    fn open_app(&self, session: u32) -> io::Result<()> {
        let app = self.app();
        if !app.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not there", app.display()),
            ));
        }
        start_as_user(&app, session)
    }
}

/// `%SystemRoot%\System32`.
fn system_dir() -> io::Result<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("System32"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "%SystemRoot% is not set"))
}

/// Product codes of the installed versions of the MSI.
fn products() -> Vec<Vec<u16>> {
    let Ok(upgrade_code) = wide(OsStr::new(UPGRADE_CODE)) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for index in 0..MAX_PRODUCTS {
        let mut code = vec![0u16; PRODUCT_CODE_LEN];
        // SAFETY: `upgrade_code` is NUL-terminated; `code` has the 39 units
        // that the function writes at most.
        let err =
            unsafe { MsiEnumRelatedProductsW(upgrade_code.as_ptr(), 0, index, code.as_mut_ptr()) };
        if err != ERROR_SUCCESS {
            break;
        }
        found.push(code);
    }
    found
}

/// What Windows Installer knows about the product with the NUL-terminated
/// code `product`.
fn product_info(product: &[u16], what: &str) -> Option<String> {
    let what = wide(OsStr::new(what)).ok()?;
    let mut value = vec![0u16; MAX_INFO_LEN];
    let mut len = u32::try_from(value.len()).ok()?;
    // SAFETY: `product` and `what` are NUL-terminated; `value` has `len`
    // units, and both out pointers live past the call.
    let err = unsafe {
        MsiGetProductInfoW(
            product.as_ptr(),
            what.as_ptr(),
            value.as_mut_ptr(),
            &mut len,
        )
    };
    if err != ERROR_SUCCESS {
        return None;
    }
    String::from_utf16(value.get(..len as usize)?).ok()
}

/// True while Windows Installer carries out an installation, of any program.
fn installer_runs() -> bool {
    let Ok(name) = wide(OsStr::new(INSTALLER_MUTEX)) else {
        return false;
    };
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let mutex = unsafe { OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, 0, name.as_ptr()) };
    if mutex.is_null() {
        return false;
    }
    // SAFETY: a handle just opened for us; `OwnedHandle` closes it once.
    let mutex = unsafe { OwnedHandle::from_raw_handle(mutex) };
    // The mutex may stay after an installation, but then nobody holds it.
    // SAFETY: the handle is open and has the SYNCHRONIZE right.
    match unsafe { WaitForSingleObject(mutex.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            // SAFETY: this thread has just got the mutex and gives it back.
            unsafe { ReleaseMutex(mutex.as_raw_handle()) };
            false
        }
        _ => true,
    }
}

/// The environment of a user, freed on drop.
struct Environment(*mut c_void);

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: made by `CreateEnvironmentBlock` and freed only here, once.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// Starts `program` as the user logged on in `session`, on their desktop and
/// with the rights of a program they start themselves. Only SYSTEM can do
/// this.
fn start_as_user(program: &Path, session: u32) -> io::Result<()> {
    let mut token = ptr::null_mut();
    // SAFETY: `token` is a valid out pointer.
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a token handle just opened for us; `OwnedHandle` closes it once.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    let mut environment = ptr::null_mut();
    // SAFETY: `environment` is a valid out pointer and the token is open.
    if unsafe { CreateEnvironmentBlock(&mut environment, token.as_raw_handle(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let environment = Environment(environment);

    let application = wide(program.as_os_str())?;
    // Quoted: the path has spaces, and the program sees it as its argument 0.
    let mut quoted = std::ffi::OsString::from("\"");
    quoted.push(program);
    quoted.push("\"");
    let mut command_line = wide(&quoted)?;
    let folder = wide(program.parent().unwrap_or(program).as_os_str())?;
    let mut desktop = wide(OsStr::new(r"winsta0\default"))?;
    let startup = STARTUPINFOW {
        cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX),
        lpDesktop: desktop.as_mut_ptr(),
        ..STARTUPINFOW::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated, `command_line` is writable, the
    // environment block is a Unicode one as the flag says, and all of them,
    // `startup` and the token live past the call. No handle is inherited.
    let started = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT,
            environment.0,
            folder.as_ptr(),
            &startup,
            &mut process,
        )
    };
    if started == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success both are handles for us to close, each once.
    drop(unsafe {
        (
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        )
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_program_did_not_come_with_the_msi() {
        assert!(Msi::of_this_service().is_none());
    }

    #[test]
    fn the_upgrade_code_is_the_one_of_the_msi() {
        let build = include_str!("../../../../apps/desktop/build.gradle.kts");
        let code = UPGRADE_CODE.trim_matches(['{', '}']).to_lowercase();
        assert!(build.contains(&format!("upgradeUuid = \"{code}\"")));
        let service = include_str!("../../../../apps/desktop/windows/alpha-service.wxi");
        for dir in SERVICE_DIR {
            assert!(service.contains(&format!("Name=\"{dir}\"")), "{dir}");
        }
    }

    #[test]
    fn the_app_stays_in_its_folder() {
        let property = |dir: &str| app_dir_property(Path::new(dir));
        for (dir, expected) in [
            (
                r"C:\Program Files\ProtocolAlpha\",
                r#"INSTALLDIR="C:\Program Files\ProtocolAlpha""#,
            ),
            (r"D:\Apps", r#"INSTALLDIR="D:\Apps""#),
            (r"D:\", r#"INSTALLDIR="D:\""#),
        ] {
            assert_eq!(property(dir).as_deref(), Some(expected));
        }
        assert_eq!(property(r#"C:\a" ALLUSERS="2"#), None);
    }

    #[test]
    fn negative_no_app_no_user() {
        let msi = Msi {
            default_app: std::env::temp_dir().join("no-such-app.exe"),
        };
        if products().is_empty() {
            let err = msi.installed().expect_err("nothing is installed");
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
            assert!(!msi.app_is_open());
            assert!(msi.open_app(0).is_err());
        }
        // Whether something is being installed right now depends on the
        // computer; asking twice must leave the mutex free.
        let _ = (msi.is_busy(), msi.is_busy());
        // Session 0 has no logged on user, and a test is not SYSTEM.
        assert!(start_as_user(&std::env::current_exe().expect("exe"), 0).is_err());
    }

    #[test]
    fn a_running_program_is_open() {
        let open = Msi {
            default_app: std::env::current_exe().expect("exe"),
        };
        if products().is_empty() {
            assert!(open.app_is_open(), "this very program");
        }
    }
}
