//! The control channel and the profile store on Windows
//! (`ROADMAP.md` T-20.4, `docs/desktop-service.md`).
//!
//! The channel is the named pipe [`defaults::PIPE_NAME`], below the prefix
//! where Windows lets only administrators create pipes. Its DACL
//! ([`access::pipe_sddl`]) gives SYSTEM and administrators full access and
//! the users named with `--allow-sid` read and write, but not the right to
//! create pipe instances, so no user can answer clients in the service's
//! place. Remote clients are refused. The service creates the first
//! instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`: if another program holds
//! the name, the service refuses to start instead of sharing it. It always
//! keeps one instance listening, so the name never becomes free while it
//! runs. When it stops, it disconnects its clients: otherwise one that stays
//! would keep the name from the next service.
//!
//! The profiles live in `%ProgramData%\ProtocolAlpha\profiles`; both
//! directories get the protected DACL [`access::STORE_DIR_SDDL`] (SYSTEM
//! and administrators only). A directory that exists already is taken over
//! only if SYSTEM or the administrators own it (or the account of the
//! service itself): a user could have created it in advance to read the
//! profiles later. A link in place of a directory is refused.
//!
//! The `unsafe` blocks here are Windows system calls (`CLAUDE.md` §6.3).

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientSessionId;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::access::{self, AllowedSid};
use super::defaults;
use super::msi::Msi;
use super::server::{serve_session, Service, TunnelRunner};
use super::store::ProfileStore;
use super::updates::{Installer, Source, Updates};

/// Pause after a failed accept, so a broken pipe cannot spin the loop.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Longest UTF-16 string read back from the system (a SID string or SDDL).
const MAX_WIDE_LEN: usize = 32 * 1024;

/// `text` as a NUL-terminated UTF-16 string. Refuses an interior NUL,
/// which would cut the name short.
pub(super) fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = text.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name holds a NUL character",
        ));
    }
    out.push(0);
    Ok(out)
}

/// Copies a NUL-terminated UTF-16 string returned by the system.
///
/// # Safety
///
/// `text` must point at a NUL-terminated UTF-16 string.
unsafe fn from_wide_ptr(text: *const u16) -> io::Result<String> {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL terminator, so every unit up to
    // and including it is readable; the loop stops at the NUL.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
        if len > MAX_WIDE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "system string too long",
            ));
        }
    }
    // SAFETY: `len` units starting at `text` were just read.
    let units = unsafe { std::slice::from_raw_parts(text, len) };
    String::from_utf16(units)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "system string is not UTF-16"))
}

/// Memory the system allocated for the caller with `LocalAlloc`; freed on
/// drop.
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a system call documented to
            // allocate with `LocalAlloc`, and it is freed only here, once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A security descriptor built from SDDL.
struct SecurityDescriptor(LocalMem);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl))?;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated and outlives the call; `sd` is a
        // valid out pointer; the size pointer may be null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(LocalMem(sd)))
    }

    /// Attributes for a create call; valid while `self` lives.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: 0,
        }
    }

    /// The DACL inside the descriptor; valid while `self` lives.
    fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives; the out
        // pointers are valid.
        let ok = unsafe {
            GetSecurityDescriptorDacl(self.0 .0, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("security descriptor without a DACL"));
        }
        Ok(dacl)
    }
}

/// Text form of a SID the system handed out.
fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points at a valid SID owned by the caller's buffer for
    // the duration of the call; `text` is a valid out pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text = LocalMem(text.cast());
    // SAFETY: on success the system returned a NUL-terminated string,
    // freed by `text` after the copy.
    unsafe { from_wide_ptr(text.0.cast()) }
}

/// Checks `text` as [`AllowedSid::parse`] does and asks Windows whether it
/// is a SID it can use.
pub fn check_sid(text: &str) -> io::Result<AllowedSid> {
    let sid = AllowedSid::parse(text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{text:?}: {e}")))?;
    let units = wide(OsStr::new(sid.as_str()))?;
    let mut raw: PSID = ptr::null_mut();
    // SAFETY: `units` is NUL-terminated and outlives the call; `raw` is a
    // valid out pointer.
    if unsafe { ConvertStringSidToSidW(units.as_ptr(), &mut raw) } == 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{text:?}: {err}"),
        ));
    }
    drop(LocalMem(raw));
    Ok(sid)
}

/// SID of the user this process runs as (`S-1-5-18` for the service).
pub fn current_user_sid() -> io::Result<String> {
    let mut raw = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle that needs no
    // closing; `raw` is a valid out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a token handle just opened for us; `OwnedHandle`
    // closes it once.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut len = 0u32;
    // SAFETY: a size query: no buffer, length 0, `len` a valid out pointer.
    // It fails with ERROR_INSUFFICIENT_BUFFER and sets `len`.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut len,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 units: aligned for TOKEN_USER and the SID behind it.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` has room for `len` bytes and lives past the call.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID
    // pointer points into the same buffer, which outlives this borrow.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

/// SID of the owner of the object behind `handle`, which must be open with
/// `READ_CONTROL`.
fn owner_sid(handle: RawHandle, kind: SE_OBJECT_TYPE) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open for the duration of the call; the out
    // pointers are valid or null where the information is not asked for.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            kind,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    // `owner` points into `sd`, freed after the copy below.
    let sd = LocalMem(sd);
    if owner.is_null() {
        return Err(io::Error::other("object without an owner"));
    }
    let text = sid_string(owner);
    drop(sd);
    text
}

/// SID of the owner of a pipe a client opened. A client checks it with
/// [`access::is_privileged_owner`] before it sends a profile: a pipe of
/// the same name that a user created while the service was stopped belongs
/// to that user.
pub fn pipe_owner(pipe: &impl AsRawHandle) -> io::Result<String> {
    owner_sid(pipe.as_raw_handle(), SE_KERNEL_OBJECT)
}

/// Creates the instances of the control pipe. Once it is dropped, the
/// service is about to end.
pub struct PipeListener {
    name: String,
    sddl: String,
    ended: Arc<AtomicBool>,
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Release);
    }
}

/// An instance of the pipe with its client.
struct ClientPipe {
    pipe: NamedPipeServer,
    /// [`PipeListener::ended`].
    ended: Arc<AtomicBool>,
}

impl Drop for ClientPipe {
    fn drop(&mut self) {
        // An instance exists for as long as either end is open, and with it
        // the name of the pipe. Only at the end of the service: whatever the
        // client has not read yet is lost.
        if self.ended.load(Ordering::Acquire) {
            let _ = self.pipe.disconnect();
        }
    }
}

impl AsyncRead for ClientPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl PipeListener {
    /// Creates the first instance of the pipe `name`, open to SYSTEM,
    /// administrators and `allowed`. Fails with `AddrInUse` if the pipe
    /// exists: another service runs, or another program took the name.
    /// Must run inside a tokio runtime.
    pub fn bind(name: &str, allowed: &[AllowedSid]) -> io::Result<(Self, NamedPipeServer)> {
        if allowed.len() > access::MAX_ALLOWED_SIDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("at most {} SIDs may be allowed", access::MAX_ALLOWED_SIDS),
            ));
        }
        Self::with_sddl(name, access::pipe_sddl(allowed))
    }

    fn with_sddl(name: &str, sddl: String) -> io::Result<(Self, NamedPipeServer)> {
        let listener = Self {
            name: name.to_owned(),
            sddl,
            ended: Arc::default(),
        };
        let first = listener.instance(true).map_err(|err| {
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "the pipe {name} exists already: another service runs, \
                         or another program took the name"
                    ),
                )
            } else {
                err
            }
        })?;
        Ok((listener, first))
    }

    /// Creates one more instance, the first one with
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE`.
    fn instance(&self, first: bool) -> io::Result<NamedPipeServer> {
        let sd = SecurityDescriptor::from_sddl(&self.sddl)?;
        let mut attrs = sd.attributes();
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte);
        // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES whose descriptor
        // `sd` lives until after the call, which copies what it needs.
        unsafe {
            options.create_with_security_attributes_raw(
                &self.name,
                ptr::from_mut(&mut attrs).cast::<c_void>(),
            )
        }
    }
}

/// The logon session of the client connected to `pipe`.
fn client_session(pipe: &impl AsRawHandle) -> Option<u32> {
    let mut session = 0;
    // SAFETY: the pipe is open and `session` is a valid out pointer.
    let known = unsafe { GetNamedPipeClientSessionId(pipe.as_raw_handle(), &mut session) } != 0;
    known.then_some(session)
}

/// Accepts clients until the task is dropped, always keeping one instance
/// of the pipe listening. `server` is the instance from
/// [`PipeListener::bind`].
pub async fn run<R: TunnelRunner>(
    service: Arc<Service<R>>,
    listener: PipeListener,
    mut server: NamedPipeServer,
) {
    loop {
        if let Err(err) = server.connect().await {
            debug!(%err, "control client left before it was served");
            let _ = server.disconnect();
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        }
        // The next instance first: the name must never be without one.
        match listener.instance(false) {
            Ok(next) => {
                let client = std::mem::replace(&mut server, next);
                debug!("control client connected");
                let session = client_session(&client);
                let client = ClientPipe {
                    pipe: client,
                    ended: Arc::clone(&listener.ended),
                };
                tokio::spawn(serve_session(Arc::clone(&service), client, session));
            }
            Err(err) => {
                warn!(%err, "cannot create another pipe instance; client dropped");
                let _ = server.disconnect();
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// Enables rules for the current Windows network unless the caller provided
/// a reader, restores the tunnel and serves clients until `stop` completes.
/// The service stops the tunnel before returning.
pub async fn serve_until<R, F>(
    service: Arc<Service<R>>,
    listener: PipeListener,
    server: NamedPipeServer,
    stop: F,
) where
    R: TunnelRunner,
    F: Future<Output = ()>,
{
    let service = service.with_networks(Box::new(network::current));
    let accept = tokio::spawn(run(Arc::clone(&service), listener, server));
    let resume = tokio::spawn(Arc::clone(&service).resume());
    stop.await;
    resume.abort();
    accept.abort();
    // The listener is gone before the clients are.
    let _ = accept.await;
    service.shutdown().await;
}

/// Runs the service until `stop`: opens the profile store, binds the pipe
/// for `allowed` and calls `ready` once clients can connect. Errors before
/// that end it. New versions of the client come from `source`.
pub async fn serve<R, F>(
    runner: R,
    allowed: &[AllowedSid],
    source: Source,
    ready: impl FnOnce(),
    stop: F,
) -> io::Result<()>
where
    R: TunnelRunner,
    F: Future<Output = ()>,
{
    let store = open_default_store()?;
    let (listener, server) = PipeListener::bind(defaults::PIPE_NAME, allowed)?;
    info!(
        pipe = defaults::PIPE_NAME,
        store = %store.dir().display(),
        allowed = allowed.len(),
        "alpha service is running"
    );
    if allowed.is_empty() {
        warn!("no --allow-sid: only elevated administrators can use the service");
    }
    let mut service = Service::new(runner, store);
    match updates_dir() {
        Ok(dir) => {
            let msi = Msi::of_this_service().map(|msi| Box::new(msi) as Box<dyn Installer>);
            service = service.with_updates(Updates::new(source, msi, dir));
        }
        // The tunnels work without it.
        Err(err) => warn!(%err, "no folder for updates: this service does not look for them"),
    }
    ready();
    serve_until(service, listener, server, stop).await;
    info!("alpha service stopped");
    Ok(())
}

/// True if `exe` lies in a folder that only administrators can change:
/// Program Files or the Windows folder. A service binary elsewhere (in
/// Downloads, say) could be replaced by the user and would then run as
/// SYSTEM.
#[must_use]
pub fn exe_in_protected_dir(exe: &Path) -> bool {
    let Some(exe) = exe.to_str() else {
        return false;
    };
    [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .filter_map(|dir| dir.into_string().ok())
    .any(|dir| access::is_inside(exe, &dir))
}

/// `%ProgramData%`, or `C:\ProgramData` if it is not set to an absolute
/// path.
#[must_use]
pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(defaults::WINDOWS_PROGRAM_DATA))
}

/// The directory of the service below `%ProgramData%`, secured as the
/// store; the log file lives there.
pub fn service_dir() -> io::Result<PathBuf> {
    secure_dirs(&program_data(), &defaults::WINDOWS_STORE_DIRS[..1])
}

/// Opens the profile store in `%ProgramData%\ProtocolAlpha\profiles`,
/// creating or securing its directories first.
pub fn open_default_store() -> io::Result<ProfileStore> {
    let dir = secure_dirs(&program_data(), &defaults::WINDOWS_STORE_DIRS)?;
    ProfileStore::open(dir)
}

/// The folder of downloaded updates, secured as the store: nobody but SYSTEM
/// and administrators can put a package there for the installer.
fn updates_dir() -> io::Result<PathBuf> {
    secure_dirs(&program_data(), &defaults::WINDOWS_UPDATES_DIRS)
}

/// Creates `base\parts[0]\parts[1]...` with the DACL
/// [`access::STORE_DIR_SDDL`], or takes over directories that exist if
/// SYSTEM, the administrators or this process's own account own them.
/// `base` must exist and is left alone.
pub fn secure_dirs(base: &Path, parts: &[&str]) -> io::Result<PathBuf> {
    let me = current_user_sid()?;
    secure_dirs_with(base, parts, |owner| {
        access::is_privileged_owner(owner) || owner == me
    })
}

/// [`secure_dirs`] with the test of a trusted owner given.
fn secure_dirs_with(
    base: &Path,
    parts: &[&str],
    trusted: impl Fn(&str) -> bool,
) -> io::Result<PathBuf> {
    let sd = SecurityDescriptor::from_sddl(access::STORE_DIR_SDDL)?;
    // Each directory stays open, without delete sharing, until all are
    // done: none can be renamed or replaced in between.
    let mut pinned = Vec::with_capacity(parts.len());
    let mut path = base.to_path_buf();
    for part in parts {
        let mut components = Path::new(part).components();
        if !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a store directory name is not a plain name",
            ));
        }
        path.push(part);
        pinned.push(secure_dir(&path, &sd, &trusted)?);
    }
    drop(pinned);
    Ok(path)
}

/// Creates `path` with the descriptor `sd`, or checks and re-secures it if
/// it exists. Returns the directory, open without delete sharing.
fn secure_dir(
    path: &Path,
    sd: &SecurityDescriptor,
    trusted: &impl Fn(&str) -> bool,
) -> io::Result<File> {
    let name = wide(path.as_os_str())?;
    let attrs = sd.attributes();
    // SAFETY: `name` is NUL-terminated and `attrs` points at the descriptor
    // `sd`; both outlive the call.
    let created = unsafe { CreateDirectoryW(name.as_ptr(), &attrs) } != 0;
    if !created {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(err);
        }
    }
    let dir = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let meta = dir.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is a link or not a directory", path.display()),
        ));
    }
    let owner = owner_sid(dir.as_raw_handle(), SE_FILE_OBJECT)?;
    if !trusted(&owner) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} belongs to {owner}, not to SYSTEM or the administrators; \
                 an administrator must remove it or take it over",
                path.display()
            ),
        ));
    }
    if !created {
        let dacl = sd.dacl()?;
        // SAFETY: `name` is NUL-terminated; `dacl` points into `sd`, which
        // outlives the call; owner, group and SACL are not changed (null).
        let err = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if err != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    Ok(dir)
}

mod network;

#[cfg(test)]
mod tests;
