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
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::Duration;

use tracing::warn;
use windows_sys::Win32::Foundation::{
    ERROR_INSTALL_ALREADY_RUNNING, ERROR_SUCCESS, ERROR_SUCCESS_REBOOT_INITIATED,
    ERROR_SUCCESS_REBOOT_REQUIRED, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MsiEnumRelatedProductsW, MsiGetProductInfoW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, OpenMutexW, ReleaseMutex, WaitForSingleObject,
    CREATE_UNICODE_ENVIRONMENT, MUTEX_MODIFY_STATE, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::access;
use super::updates::{InstallError, Installer};
use super::windows::{exe_in_protected_dir, wide};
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

    /// The installed app: where the MSI says it put it, or in the default
    /// folder.
    fn app(&self) -> Option<PathBuf> {
        app_dir()
            .map(|dir| dir.join(APP_EXE))
            .or_else(|| Some(self.default_app.clone()))
            .filter(|app| app.is_file())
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

    fn is_safe(&self) -> bool {
        self.app().is_some_and(|app| exe_in_protected_dir(&app))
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
        // By its name: trying to open its file could wait for whoever holds
        // that file. If Windows does not tell, better no installation.
        running(APP_EXE).map_or_else(
            |err| {
                warn!(%err, "cannot tell whether the app is open");
                true
            },
            |processes| !processes.is_empty(),
        )
    }

    fn app_is_open_in(&self, session: u32) -> bool {
        // If Windows does not tell, better a second window than none.
        running(APP_EXE).is_ok_and(|processes| {
            processes
                .iter()
                .any(|&process| session_of(process) == Some(session))
        })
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
        let app = self
            .app()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the app is not there"))?;
        start_as_user(&app, session)
    }

    fn uptime(&self) -> Duration {
        // SAFETY: the function takes nothing and cannot fail.
        Duration::from_millis(unsafe { GetTickCount64() })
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

/// The processes of the program with the file name `name`, in any session.
fn running(name: &str) -> io::Result<Vec<u32>> {
    // SAFETY: the function takes no pointers.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle just opened for us; `OwnedHandle` closes it once.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut found = Vec::new();
    let mut process = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: the snapshot is open; `process` is writable and says its size.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut process) } != 0;
    while more {
        let exe = process.szExeFile.split(|&unit| unit == 0).next();
        if String::from_utf16_lossy(exe.unwrap_or_default()).eq_ignore_ascii_case(name) {
            found.push(process.th32ProcessID);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut process) } != 0;
    }
    Ok(found)
}

/// The logon session of the process `process`; `None` if it has ended, which
/// may happen any time after [`running`] listed it. Then the app is closed there.
fn session_of(process: u32) -> Option<u32> {
    let mut session = 0;
    // SAFETY: `session` is a valid out pointer.
    let known = unsafe { ProcessIdToSessionId(process, &mut session) } != 0;
    known.then_some(session)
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
            assert!(!msi.is_safe(), "nobody knows where it is");
            assert!(msi.open_app(0).is_err());
        }
        // Whether something is being installed right now depends on the
        // computer; asking twice must leave the mutex free.
        let _ = (msi.is_busy(), msi.is_busy());
        // Session 0 has no logged on user, and a test is not SYSTEM.
        assert!(start_as_user(&std::env::current_exe().expect("exe"), 0).is_err());
    }

    #[test]
    fn only_a_protected_folder_is_safe() {
        if !products().is_empty() {
            return;
        }
        let app = |path: PathBuf| Msi { default_app: path };
        // The test program lies in a folder of the user, `cmd.exe` does not.
        assert!(!app(std::env::current_exe().expect("exe")).is_safe());
        let system = system_dir().expect("system folder");
        assert!(app(system.join("cmd.exe")).is_safe());
        assert!(!app(system.join("no-such-app.exe")).is_safe());
    }

    #[test]
    fn a_running_program_is_open() {
        let exe = std::env::current_exe().expect("exe");
        let name = exe.file_name().and_then(OsStr::to_str).expect("name");
        let this = std::process::id();
        assert!(running(name).expect("processes").contains(&this));
        let shouted = running(&name.to_uppercase()).expect("processes");
        assert!(shouted.contains(&this));
        assert_eq!(
            running("no-such-app.exe").expect("processes"),
            [] as [u32; 0]
        );
        assert!(session_of(this).is_some());
        // Process ids are multiples of four, so nobody has this one.
        assert_eq!(session_of(u32::MAX), None);
    }

    #[test]
    fn the_uptime_grows() {
        let msi = Msi {
            default_app: PathBuf::new(),
        };
        let before = msi.uptime();
        assert!(before > Duration::ZERO);
        assert!(msi.uptime() >= before);
    }
}
