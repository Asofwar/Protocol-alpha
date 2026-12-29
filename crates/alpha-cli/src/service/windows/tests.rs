//! Tests of the pipe and the store on Windows. They need no administrator
//! rights: the descriptors that matter are given without an
//! administrators entry, so they mean the same in an elevated test run.

use std::io::{BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;

use rand_core::{OsRng, RngCore};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
};
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use zeroize::Zeroizing;

use super::*;
use crate::client::{ClientError, Control};
use crate::journal::TunnelJournal;
use crate::service::serve_connection;

/// What the desktop app asks for when it opens the pipe.
const CLIENT_ACCESS: u32 = GENERIC_READ | FILE_WRITE_DATA;

struct NoTunnels;

impl TunnelRunner for NoTunnels {
    type Tunnel = Control;

    fn prepare(&self, _journal: TunnelJournal) -> Arc<Control> {
        Control::new()
    }

    fn run(&self, _profile: Zeroizing<Vec<u8>>, _tunnel: &Arc<Control>) -> Result<(), ClientError> {
        Err("no tunnels in this test".into())
    }
}

/// A pipe name no other test uses.
fn pipe_name() -> String {
    format!(r"\\.\pipe\ProtocolAlpha\test-{:016x}", OsRng.next_u64())
}

fn me() -> AllowedSid {
    check_sid(&current_user_sid().expect("own SID")).expect("own SID is valid")
}

/// Opens the pipe as a client with `access`, waiting while all instances
/// are busy.
fn open_client(name: &str, access: u32) -> io::Result<File> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::OpenOptions::new().access_mode(access).open(name) {
            Err(err)
                if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// Sends `hello` on a fresh connection and returns the answer line.
fn hello(name: &str) -> io::Result<String> {
    let file = open_client(name, CLIENT_ACCESS)?;
    (&file).write_all(b"{\"id\":1,\"method\":\"hello\"}\n")?;
    let mut line = String::new();
    BufReader::new(&file).read_line(&mut line)?;
    Ok(line)
}

/// The DACL of `path` in SDDL.
fn dacl_sddl(path: &Path) -> String {
    let name = wide(path.as_os_str()).expect("path");
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; only the descriptor is asked for.
    let err = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(err, ERROR_SUCCESS, "read the DACL of {}", path.display());
    let sd = LocalMem(sd);
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor; `text` a valid out pointer.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "descriptor to SDDL");
    let text = LocalMem(text.cast());
    // SAFETY: the system returned a NUL-terminated string.
    unsafe { from_wide_ptr(text.0.cast()) }.expect("SDDL text")
}

/// Checks that `path` has the store DACL: protected, and exactly the
/// entries of [`access::STORE_DIR_SDDL`]. Windows may add the `AI` flag
/// (auto-inherited) when it writes the DACL back.
fn assert_store_dacl(path: &Path) {
    let sddl = dacl_sddl(path);
    let split = |s: &str| -> (String, String) {
        let body = s.strip_prefix("D:").unwrap_or(s);
        let at = body.find('(').unwrap_or(body.len());
        (body[..at].replace("AI", ""), body[at..].to_owned())
    };
    assert_eq!(
        split(&sddl),
        split(access::STORE_DIR_SDDL),
        "{}: {sddl}",
        path.display()
    );
}

/// Gives the test's own account full access to `path` again, so that the
/// temporary directory can be removed without administrator rights.
fn allow_me(path: &Path, me: &str) {
    let Ok(sd) = SecurityDescriptor::from_sddl(&format!("D:(A;OICI;FA;;;{me})")) else {
        return;
    };
    let (Ok(name), Ok(dacl)) = (wide(path.as_os_str()), sd.dacl()) else {
        return;
    };
    // SAFETY: as in `secure_dir`.
    unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
}

/// Temporary directory; directories the tests secure are opened up again
/// before it is removed.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("alpha-win-{:016x}", OsRng.next_u64()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Ok(me) = current_user_sid() {
            for rel in [
                "ProtocolAlpha",
                r"ProtocolAlpha\profiles",
                "weak",
                "foreign",
                "target",
            ] {
                allow_me(&self.0.join(rel), &me);
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The accept loop needs FILE_CREATE_PIPE_INSTANCE on this test pipe.
fn service_pipe(name: &str) -> (PipeListener, NamedPipeServer) {
    let sddl = format!("{}(A;;GA;;;{})", access::pipe_sddl(&[]), me());
    PipeListener::with_sddl(name, sddl).expect("bind")
}

#[tokio::test]
async fn every_client_gets_an_instance_and_an_answer() {
    let name = pipe_name();
    let (listener, server) = service_pipe(&name);
    let dir = TempDir::new();
    let store = ProfileStore::open(dir.path().join("store")).expect("store");
    let accept = tokio::spawn(run(Service::new(NoTunnels, store), listener, server));
    for _ in 0..3 {
        let name = name.clone();
        let line = tokio::task::spawn_blocking(move || hello(&name))
            .await
            .expect("no panic")
            .expect("hello");
        assert!(
            line.starts_with("{\"id\":1,\"result\":{\"protocol\":1"),
            "{line}"
        );
    }
    accept.abort();
}

#[tokio::test]
async fn network_rules_are_available_on_the_windows_pipe() {
    let name = pipe_name();
    let (listener, server) = service_pipe(&name);
    let dir = TempDir::new();
    let store = ProfileStore::open(dir.path().join("store")).expect("store");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(serve_until(
        Service::new(NoTunnels, store),
        listener,
        server,
        async {
            let _ = stopped.await;
        },
    ));
    let enabled = tokio::task::spawn_blocking(move || {
        let pipe = open_client(&name, CLIENT_ACCESS)?;
        (&pipe).write_all(b"{\"id\":1,\"method\":\"auto_status\"}\n")?;
        let mut line = String::new();
        BufReader::new(&pipe).read_line(&mut line)?;
        let reply: serde_json::Value = serde_json::from_str(&line)?;
        io::Result::Ok(reply["result"]["auto"]["enabled"].as_bool())
    })
    .await
    .expect("no panic")
    .expect("status");
    stop.send(()).expect("running");
    service.await.expect("stopped");
    assert_eq!(enabled, Some(false));
}

#[tokio::test]
async fn allowed_user_may_talk_but_never_serve() {
    let me = me();
    // The real entry of an allowed user, and no administrators entry, so
    // the test means the same in an elevated run.
    let sddl = format!("D:P(A;;GA;;;SY)(A;;0x{:x};;;{me})", access::CLIENT_RIGHTS);
    let name = pipe_name();
    let (_listener, _server) = PipeListener::with_sddl(&name, sddl).expect("bind");

    // A second server instance needs FILE_CREATE_PIPE_INSTANCE.
    let err = ServerOptions::new()
        .create(&name)
        .expect_err("a user must not serve the pipe");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");

    // What the app asks for works, and the owner is one the app trusts.
    let n = name.clone();
    let client = tokio::task::spawn_blocking(move || open_client(&n, CLIENT_ACCESS))
        .await
        .expect("no panic")
        .expect("open as the app does");
    let owner = pipe_owner(&client).expect("owner");
    assert!(
        access::is_privileged_owner(&owner) || owner == me.as_str(),
        "owner {owner}"
    );
    let err = ServerOptions::new()
        .create(&name)
        .expect_err("a connected user must not serve the pipe either");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
}

#[tokio::test]
async fn generic_write_client_gets_in_but_cannot_serve() {
    let me = me();
    let sddl = format!("D:P(A;;GA;;;SY)(A;;0x{:x};;;{me})", access::CLIENT_RIGHTS);
    let name = pipe_name();
    let (_listener, _server) = PipeListener::with_sddl(&name, sddl).expect("bind");

    // GENERIC_WRITE includes FILE_APPEND_DATA, the bit that is
    // FILE_CREATE_PIPE_INSTANCE on a pipe and that the user lacks. Windows
    // drops it from a client's open and checks it only when a server
    // instance is created, so this client gets in (as `RandomAccessFile`
    // would) and the user still cannot serve the pipe.
    let n = name.clone();
    let _client =
        tokio::task::spawn_blocking(move || open_client(&n, GENERIC_READ | GENERIC_WRITE))
            .await
            .expect("no panic")
            .expect("a client open never needs FILE_CREATE_PIPE_INSTANCE");
    let err = ServerOptions::new()
        .create(&name)
        .expect_err("a user must not serve the pipe");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
}

#[tokio::test]
async fn real_descriptor_answers_its_first_client() {
    let name = pipe_name();
    let (_listener, server) = PipeListener::bind(&name, &[me()]).expect("bind");
    let n = name.clone();
    let client = tokio::task::spawn_blocking(move || open_client(&n, CLIENT_ACCESS));
    server.connect().await.expect("connect");
    let client = client.await.expect("no panic").expect("open");
    let dir = TempDir::new();
    let store = ProfileStore::open(dir.path().join("store")).expect("store");
    tokio::spawn(serve_connection(Service::new(NoTunnels, store), server));
    let line = tokio::task::spawn_blocking(move || {
        (&client).write_all(b"{\"id\":5,\"method\":\"hello\"}\n")?;
        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line)?;
        io::Result::Ok(line)
    })
    .await
    .expect("no panic")
    .expect("answer");
    assert!(line.starts_with("{\"id\":5,\"result\""), "{line}");
}

#[tokio::test]
async fn negative_second_service_cannot_take_the_name() {
    let name = pipe_name();
    let (_listener, _server) = PipeListener::bind(&name, &[]).expect("first");
    let err = PipeListener::bind(&name, &[me()])
        .err()
        .expect("the name is taken");
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
}

#[test]
fn a_client_that_stays_leaves_the_name_to_the_next_service() {
    let name = pipe_name();
    let dir = TempDir::new();
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    };
    let first = runtime();
    let client = first.block_on(async {
        let (listener, server) = service_pipe(&name);
        let store = ProfileStore::open(dir.path().join("store")).expect("store");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let service = tokio::spawn(serve_until(
            Service::new(NoTunnels, store),
            listener,
            server,
            async {
                let _ = stopped.await;
            },
        ));
        let n = name.clone();
        let client = tokio::task::spawn_blocking(move || {
            let client = open_client(&n, CLIENT_ACCESS)?;
            (&client).write_all(b"{\"id\":1,\"method\":\"hello\"}\n")?;
            let mut line = String::new();
            BufReader::new(&client).read_line(&mut line)?;
            assert!(line.starts_with("{\"id\":1,\"result\""), "{line}");
            io::Result::Ok(client)
        })
        .await
        .expect("no panic")
        .expect("answer");
        stop.send(()).expect("the service runs");
        service.await.expect("the service ends");
        client
    });
    drop(first);
    let next = runtime();
    let bound = next.block_on(async { PipeListener::bind(&name, &[]).map(drop) });
    bound.expect("the name is free");
    drop(client);
}

#[test]
fn own_sid_is_a_valid_sid() {
    let sid = current_user_sid().expect("own SID");
    assert!(sid.starts_with("S-1-"), "{sid}");
    assert_eq!(check_sid(&sid).expect("valid").as_str(), sid);
}

#[test]
fn negative_check_sid_refuses_bad_text() {
    for text in ["", "WD", "S-1-5-1)(A;;GA;;;WD", "S-1-1-0", "S-1-5-21-1 "] {
        let err = check_sid(text).expect_err(text);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{text:?}");
    }
}

/// The test account must be able to reopen directories and rename the
/// temporary profile until secure_dirs applies the service's own DACL.
fn create_test_store_dirs(base: &Path) -> PathBuf {
    let me = me();
    let sddl = format!("{}(A;OI;FA;;;{me})", access::STORE_DIR_SDDL);
    let sd = SecurityDescriptor::from_sddl(&sddl).expect("store descriptor");
    let trusted = |owner: &str| access::is_privileged_owner(owner) || owner == me.as_str();
    let mut path = base.to_path_buf();
    for part in defaults::WINDOWS_STORE_DIRS {
        path.push(part);
        secure_dir(&path, &sd, &trusted).expect("create store directory");
    }
    path
}

#[test]
fn store_dirs_get_the_protected_dacl() {
    let tmp = TempDir::new();
    create_test_store_dirs(tmp.path());
    let dir = secure_dirs(tmp.path(), &defaults::WINDOWS_STORE_DIRS).expect("secure");
    assert_eq!(dir, tmp.path().join("ProtocolAlpha").join("profiles"));
    let parent = dir.parent().expect("parent").to_path_buf();
    assert_store_dacl(&parent);
    assert_store_dacl(&dir);

    // A normal account can read the DACL as the owner but cannot reopen
    // a protected directory. Give it access again and verify that securing
    // the same directories a second time removes the temporary grant.
    let sid = me();
    allow_me(&parent, sid.as_str());
    allow_me(&dir, sid.as_str());
    secure_dirs(tmp.path(), &defaults::WINDOWS_STORE_DIRS).expect("again");
    assert_store_dacl(&parent);
    assert_store_dacl(&dir);
}

#[test]
fn stored_profile_inherits_only_system_and_administrators() {
    let tmp = TempDir::new();
    let dir = create_test_store_dirs(tmp.path());
    let store = ProfileStore::open(&dir).expect("store");
    store.put("p", b"test only").expect("put");
    secure_dirs(tmp.path(), &defaults::WINDOWS_STORE_DIRS).expect("secure");
    let file = dacl_sddl(&dir.join("p.profile"));
    assert_eq!(file.matches("(A;").count(), 2, "{file}");
    assert!(file.contains(";;;SY)") && file.contains(";;;BA)"), "{file}");
}

#[test]
fn own_directory_with_a_weak_dacl_is_secured() {
    let tmp = TempDir::new();
    let weak = tmp.path().join("weak");
    // Inherits the DACL of the temp directory: the user has full access.
    std::fs::create_dir(&weak).expect("mkdir");
    assert_ne!(dacl_sddl(&weak), access::STORE_DIR_SDDL);
    secure_dirs(tmp.path(), &["weak"]).expect("own directory");
    assert_store_dacl(&weak);
}

#[test]
fn negative_foreign_owner_is_refused() {
    let tmp = TempDir::new();
    let foreign = tmp.path().join("foreign");
    std::fs::create_dir(&foreign).expect("mkdir");
    let before = dacl_sddl(&foreign);
    // Created by the test's account, so foreign to a rule that trusts
    // SYSTEM alone.
    let err = secure_dirs_with(tmp.path(), &["foreign"], |owner| {
        owner == access::SID_SYSTEM
    })
    .expect_err("a directory of another account must be refused");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    assert!(err.to_string().contains("belongs to"), "{err}");
    assert_eq!(dacl_sddl(&foreign), before, "left untouched");
}

#[test]
fn negative_link_in_place_of_a_directory_is_refused() {
    let tmp = TempDir::new();
    let target = tmp.path().join("target");
    std::fs::create_dir(&target).expect("mkdir");
    let link = tmp.path().join("link");
    // A junction needs no privilege, unlike a symbolic link.
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&target)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run mklink");
    assert!(status.success(), "mklink /J");
    let before = dacl_sddl(&target);
    let err = secure_dirs(tmp.path(), &["link"]).expect_err("a junction must be refused");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    assert_eq!(dacl_sddl(&target), before, "the target is left untouched");
}

#[test]
fn negative_store_dir_names_must_be_plain() {
    let tmp = TempDir::new();
    for part in ["", ".", "..", r"a\b", "a/b", "C:", r"\\server\share"] {
        let err = secure_dirs(tmp.path(), &[part]).expect_err(part);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{part:?}");
    }
    assert_eq!(
        std::fs::read_dir(tmp.path()).expect("list").count(),
        0,
        "nothing created"
    );
}

#[test]
fn service_binary_location() {
    let program_files = std::env::var("ProgramFiles").expect("ProgramFiles is set");
    assert!(exe_in_protected_dir(
        &Path::new(&program_files).join(r"Protocol Alpha\alpha.exe")
    ));
    assert!(!exe_in_protected_dir(Path::new(
        r"C:\Users\Public\Downloads\alpha.exe"
    )));
    assert!(!exe_in_protected_dir(
        &Path::new(&program_files).join(r"..\Users\alpha.exe")
    ));
}
