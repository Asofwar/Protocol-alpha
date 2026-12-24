//! JNI functions of `io.github.asofwar.protocolalpha.tunnel.NativeBridge`
//! (`apps/tunnel`, `ROADMAP.md` T-16).
//!
//! The Kotlin side declares them in an `object` as `@JvmStatic external fun`,
//! so each receives the class as its second argument. Keys cross the
//! boundary only as `byte[]`, which both sides wipe after use: the X25519
//! private key, the PSK and the 64-byte ML-KEM-768 seed. The rest of a
//! profile, the server's public keys included, crosses as JSON
//! ([`ProfileView`]).
//!
//! Errors become Java exceptions: a rejected profile, key or descriptor
//! throws `IllegalArgumentException` with a message that names the field and
//! never a key (`CLAUDE.md` §6.6), a tunnel that cannot be set up throws
//! `java.io.IOException`, `startTunnel` off Android throws
//! `UnsupportedOperationException`, a JNI failure or a panic throws
//! `RuntimeException`. No panic unwinds into the JVM: `with_env` catches it.
//!
//! The tunnel functions block (`startTunnel` may resolve the HTTPS server
//! name, `stopTunnel` waits for the tunnel thread, `nextEvent` waits for an
//! event), and so do the ones for updates: the app calls them from background
//! threads.

use std::path::Path;
use std::time::Duration;

use jni::errors::ErrorPolicy;
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::refs::Reference;
use jni::strings::JNIString;
use jni::sys::{jint, jlong};
use jni::{jni_str, Env, EnvUnowned};
use zeroize::Zeroizing;

use crate::journal;
use crate::profile::{
    generate_pq_private_key, generate_private_key, pq_public_key_of, public_key_of, Profile,
    ProfileError, ProfileView,
};
use crate::tunnel::{self, StartError};
use crate::update;

/// Failure of a bridge call, turned into a Java exception by [`ThrowToJava`].
#[derive(Debug)]
enum BridgeError {
    /// The app passed a profile or key the core rejects.
    Profile(ProfileError),
    /// A tunnel did not start for another reason than its profile.
    Start(StartError),
    /// A JNI call failed (out of memory, wrong type, pending exception).
    Jni(jni::errors::Error),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile(err) => err.fmt(f),
            Self::Start(err) => err.fmt(f),
            Self::Jni(err) => write!(f, "JNI error: {err}"),
        }
    }
}

impl From<ProfileError> for BridgeError {
    fn from(err: ProfileError) -> Self {
        Self::Profile(err)
    }
}

impl From<StartError> for BridgeError {
    fn from(err: StartError) -> Self {
        match err {
            StartError::Profile(err) => Self::Profile(err),
            other => Self::Start(other),
        }
    }
}

impl From<jni::errors::Error> for BridgeError {
    fn from(err: jni::errors::Error) -> Self {
        Self::Jni(err)
    }
}

/// Throws the matching Java exception and returns the type's null or zero.
struct ThrowToJava;

impl<T: Default> ErrorPolicy<T, BridgeError> for ThrowToJava {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        err: BridgeError,
    ) -> jni::errors::Result<T> {
        if !env.exception_check() {
            let thrown = match &err {
                BridgeError::Profile(_) | BridgeError::Start(StartError::InvalidFd) => env
                    .throw_new(
                        jni_str!("java/lang/IllegalArgumentException"),
                        JNIString::new(err.to_string()),
                    ),
                BridgeError::Start(StartError::Unsupported) => env.throw_new(
                    jni_str!("java/lang/UnsupportedOperationException"),
                    JNIString::new(err.to_string()),
                ),
                BridgeError::Start(_) => env.throw_new(
                    jni_str!("java/io/IOException"),
                    JNIString::new(err.to_string()),
                ),
                BridgeError::Jni(_) => env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::new(format!("alpha-android: {err}")),
                ),
            };
            // A failed throw leaves the JVM's own exception (usually an
            // OutOfMemoryError) pending, which is what the caller then sees.
            let _ = thrown;
        }
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        // The payload is not forwarded: a panic message is not checked for
        // secrets the way error messages are.
        if !env.exception_check() {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                jni_str!("alpha-android: internal error"),
            );
        }
        Ok(T::default())
    }
}

/// Copies a Java `byte[]` into a buffer that is wiped on drop.
fn read_secret(env: &Env<'_>, array: &JByteArray<'_>) -> Result<Zeroizing<Vec<u8>>, BridgeError> {
    Ok(Zeroizing::new(env.convert_byte_array(array)?))
}

/// [`read_secret`] for a nullable `byte[]`: `None` for `null`.
fn read_optional_secret(
    env: &Env<'_>,
    array: &JByteArray<'_>,
) -> Result<Option<Zeroizing<Vec<u8>>>, BridgeError> {
    if array.is_null() {
        Ok(None)
    } else {
        read_secret(env, array).map(Some)
    }
}

/// Copies a Java `String` that may hold a key (a profile) into a buffer that
/// is wiped on drop.
fn read_secret_string(env: &Env<'_>, s: &JString<'_>) -> Result<Zeroizing<String>, BridgeError> {
    Ok(Zeroizing::new(s.try_to_string(env)?))
}

/// Builds a profile from the JSON view and the key arrays the app passes.
fn profile_from_parts(
    env: &Env<'_>,
    json: &JString<'_>,
    private_key: &JByteArray<'_>,
    psk: &JByteArray<'_>,
    pq_private_key: &JByteArray<'_>,
) -> Result<Profile, BridgeError> {
    let view = ProfileView::from_json(&json.try_to_string(env)?)?;
    let private_key = read_secret(env, private_key)?;
    let psk = read_optional_secret(env, psk)?;
    let pq_private_key = read_optional_secret(env, pq_private_key)?;
    Ok(Profile::new(
        view,
        &private_key,
        psk.as_deref().map(|k| &k[..]),
        pq_private_key.as_deref().map(|k| &k[..]),
    )?)
}

/// `NativeBridge.generatePrivateKey(): ByteArray`: a fresh X25519 private key
/// from the system CSPRNG.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_generatePrivateKey<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JByteArray<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let key = generate_private_key();
            Ok(env.byte_array_from_slice(&key[..])?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.publicKeyOf(privateKey: ByteArray): String`: the base64
/// public key; throws `IllegalArgumentException` unless the key is 32 bytes.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_publicKeyOf<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    private_key: JByteArray<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let key = read_secret(env, &private_key)?;
            let public = public_key_of(&key)?;
            Ok(JString::from_str(env, public)?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.generatePqPrivateKey(): ByteArray`: the 64-byte seed of a
/// fresh ML-KEM-768 key from the system CSPRNG (`SPEC.md` §3).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_generatePqPrivateKey<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JByteArray<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let seed = generate_pq_private_key();
            Ok(env.byte_array_from_slice(seed.as_bytes())?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.pqPublicKeyOf(pqPrivateKey: ByteArray): String`: the base64
/// ML-KEM-768 public key (1184 bytes) for the server's config, as
/// `alpha pqpubkey` prints it; throws `IllegalArgumentException` unless the
/// seed is 64 bytes.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_pqPublicKeyOf<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    pq_private_key: JByteArray<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let seed = read_secret(env, &pq_private_key)?;
            let public = pq_public_key_of(&seed)?;
            Ok(JString::from_str(env, public)?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.parseProfile(toml: String): Array<Any?>`: checks a profile
/// and returns `[json: String, privateKey: ByteArray, psk: ByteArray?,
/// pqPrivateKey: ByteArray?]`; `pqPrivateKey` is the 64-byte ML-KEM-768
/// seed, `null` when the profile has none.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_parseProfile<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    toml: JString<'local>,
) -> JObjectArray<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let text = read_secret_string(env, &toml)?;
            let profile = Profile::from_toml(&text)?;
            let json = profile.view().to_json()?;
            let out = JObjectArray::<JObject>::new(env, 4, JObject::null())?;
            let json = JString::from_str(env, json)?;
            out.set_element(env, 0, &json)?;
            let private_key = env.byte_array_from_slice(profile.private_key_bytes())?;
            out.set_element(env, 1, &private_key)?;
            if let Some(psk) = profile.psk_bytes() {
                let psk = env.byte_array_from_slice(psk)?;
                out.set_element(env, 2, &psk)?;
            }
            if let Some(seed) = profile.pq_private_key_bytes() {
                let seed = env.byte_array_from_slice(seed)?;
                out.set_element(env, 3, &seed)?;
            }
            Ok(out)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.toToml(json: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?): String`:
/// checks the profile and writes it in the import format, keys included.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_toToml<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    json: JString<'local>,
    private_key: JByteArray<'local>,
    psk: JByteArray<'local>,
    pq_private_key: JByteArray<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let profile = profile_from_parts(env, &json, &private_key, &psk, &pq_private_key)?;
            let text = profile.to_toml()?;
            Ok(JString::from_str(env, text.as_str())?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.startTunnel(fd: Int, name: String, profileJson: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?): Long`:
/// starts a tunnel on the TUN descriptor and returns its handle (1 and up).
/// `name` is the profile's name for the connection journal.
/// With `pqPrivateKey` and the server's `pq_public_key` in the profile the
/// handshake is the post-quantum v0.2 (`SPEC.md` §4.7.4).
///
/// Takes ownership of `fd` (`ParcelFileDescriptor.detachFd()`) whatever
/// happens: it is closed if the call throws and when the tunnel ends.
/// Blocks while the HTTPS server name resolves.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_startTunnel<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    fd: jint,
    name: JString<'local>,
    profile_json: JString<'local>,
    private_key: JByteArray<'local>,
    psk: JByteArray<'local>,
    pq_private_key: JByteArray<'local>,
) -> jlong {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let keys = (&private_key, &psk, &pq_private_key);
            start_tunnel(env, fd, &name, &profile_json, keys)
        })
        .resolve::<ThrowToJava>()
}

/// The private key, the PSK and the ML-KEM seed of a profile.
type Keys<'a, 'local> = (
    &'a JByteArray<'local>,
    &'a JByteArray<'local>,
    &'a JByteArray<'local>,
);

#[cfg(unix)]
fn start_tunnel(
    env: &Env<'_>,
    fd: jint,
    name: &JString<'_>,
    profile_json: &JString<'_>,
    (private_key, psk, pq_private_key): Keys<'_, '_>,
) -> Result<jlong, BridgeError> {
    use std::os::fd::{FromRawFd, OwnedFd};

    // Owned before anything else can fail, so every error below closes it.
    if fd < 0 {
        return Err(StartError::InvalidFd.into());
    }
    // SAFETY: the `startTunnel` contract (`docs/android.md`): `fd` is an open
    // descriptor that the caller detached from its `ParcelFileDescriptor`
    // and no longer uses or closes, so this `OwnedFd` is its only owner.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let name = name.try_to_string(env)?;
    let json = profile_json.try_to_string(env)?;
    let private_key = read_secret(env, private_key)?;
    let psk = read_optional_secret(env, psk)?;
    let pq_private_key = read_optional_secret(env, pq_private_key)?;
    Ok(tunnel::start_tunnel_from_parts(
        fd,
        &json,
        &private_key,
        psk.as_deref().map(|k| &k[..]),
        pq_private_key.as_deref().map(|k| &k[..]),
        journal::of_tunnel(&name),
    )?)
}

#[cfg(not(unix))]
fn start_tunnel(
    _env: &Env<'_>,
    _fd: jint,
    _name: &JString<'_>,
    _profile_json: &JString<'_>,
    _keys: Keys<'_, '_>,
) -> Result<jlong, BridgeError> {
    // Only Unix targets hand over a descriptor; nothing is owned here.
    Err(StartError::Unsupported.into())
}

/// `NativeBridge.stopTunnel(handle: Long)`: stops the tunnel and waits until
/// its thread has ended and its descriptor is closed; does nothing for an
/// unknown handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_stopTunnel<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    unowned
        .with_env(|_env| -> Result<_, BridgeError> {
            tunnel::stop_tunnel(handle);
            Ok(())
        })
        .resolve::<ThrowToJava>();
}

/// `NativeBridge.tunnelStats(handle: Long): String?`: the counters as JSON
/// (`docs/android.md`), `null` for an unknown handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_tunnelStats<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            match tunnel::tunnel_stats(handle) {
                Some(json) => Ok(JString::from_str(env, json)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowToJava>()
}

#[cfg(unix)]
fn exit_v6(family: jint) -> Option<bool> {
    match family {
        4 => Some(false),
        6 => Some(true),
        _ => None,
    }
}

#[cfg(unix)]
#[test]
fn exit_rejects_unknown_families_without_falling_back() {
    assert_eq!(exit_v6(4), Some(false));
    assert_eq!(exit_v6(6), Some(true));
    for family in [i32::MIN, -1, 0, 12, i32::MAX] {
        assert_eq!(exit_v6(family), None);
    }
}

/// `NativeBridge.checkExit(handle: Long, family: Int): String?` runs an explicit
/// exit check on a worker, never on the event or control thread. No IP fallback.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_checkExit<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    family: jint,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let Some(v6) = exit_v6(family) else {
                return Ok(JString::default());
            };
            match tunnel::check_exit(handle, v6) {
                Some(json) => Ok(JString::from_str(env, json)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.nextEvent(handle: Long, timeoutMs: Long): String?`: waits
/// up to `timeoutMs` for the next event and returns it as JSON
/// (`docs/android.md`); `null` on timeout, for an unknown handle and after
/// the final `stopped`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_nextEvent<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    timeout_ms: jlong,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            // A negative timeout means no wait.
            let timeout = Duration::from_millis(u64::try_from(timeout_ms).unwrap_or(0));
            match tunnel::next_event(handle, timeout) {
                Some(json) => Ok(JString::from_str(env, json)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.checkUpdate(): String`: asks for the newest version of the
/// app and blocks until there is an answer (`docs/android.md`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_checkUpdate<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> { Ok(JString::from_str(env, update::check())?) })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.downloadUpdate(path: String): String`: downloads the APK of
/// the newest version to `path` and blocks until it is there and checked
/// (`docs/android.md`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_downloadUpdate<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let path = path.try_to_string(env)?;
            Ok(JString::from_str(env, update::download(Path::new(&path)))?)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.openJournal(path: String)`: opens the connection journal
/// kept in the file `path` in the app's private storage (`docs/android.md`).
/// Only the first call of the process counts. Reads the file: call it from a
/// background thread.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_openJournal<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
) {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            journal::open(path.try_to_string(env)?);
            Ok(())
        })
        .resolve::<ThrowToJava>();
}

/// `NativeBridge.noteJournal(tunnel: String?, event: String)`: adds an event
/// of the app, a JSON object with a `code`; one the journal does not know is
/// left out.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_noteJournal<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    tunnel: JString<'local>,
    event: JString<'local>,
) {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let tunnel = if tunnel.is_null() {
                None
            } else {
                Some(tunnel.try_to_string(env)?)
            };
            journal::note(tunnel.as_deref(), &event.try_to_string(env)?);
            Ok(())
        })
        .resolve::<ThrowToJava>();
}

/// `NativeBridge.readJournal(after: Long): String?`: the entries that
/// changed after `after` (0, or `next` of the page before) as JSON; `null`
/// before `openJournal`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_readJournal<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    after: jlong,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            match journal::read(u64::try_from(after).unwrap_or(0)) {
                Some(json) => Ok(JString::from_str(env, json)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.clearJournal()`: forgets every entry.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_clearJournal<
    'local,
>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    unowned
        .with_env(|_env| -> Result<_, BridgeError> {
            journal::clear();
            Ok(())
        })
        .resolve::<ThrowToJava>();
}
