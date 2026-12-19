//! JNI functions of `io.github.asofwar.protocolalpha.tunnel.NativeBridge`
//! (`apps/tunnel`, `ROADMAP.md` T-16).
//!
//! The Kotlin side declares them in an `object` as `@JvmStatic external fun`,
//! so each receives the class as its second argument. Keys cross the
//! boundary only as `byte[]`, which both sides wipe after use; the rest of a
//! profile crosses as JSON ([`ProfileView`]).
//!
//! Errors become Java exceptions: a rejected profile or key throws
//! `IllegalArgumentException` with a message that names the field and never
//! a key (`CLAUDE.md` §6.6), a JNI failure or a panic throws
//! `RuntimeException`. No panic unwinds into the JVM: `with_env` catches it.

use jni::errors::ErrorPolicy;
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::refs::Reference;
use jni::strings::JNIString;
use jni::{jni_str, Env, EnvUnowned};
use zeroize::Zeroizing;

use crate::profile::{generate_private_key, public_key_of, Profile, ProfileError, ProfileView};

/// Failure of a bridge call, turned into a Java exception by [`ThrowToJava`].
#[derive(Debug)]
enum BridgeError {
    /// The app passed a profile or key the core rejects.
    Profile(ProfileError),
    /// A JNI call failed (out of memory, wrong type, pending exception).
    Jni(jni::errors::Error),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile(err) => err.fmt(f),
            Self::Jni(err) => write!(f, "JNI error: {err}"),
        }
    }
}

impl From<ProfileError> for BridgeError {
    fn from(err: ProfileError) -> Self {
        Self::Profile(err)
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
                BridgeError::Profile(_) => env.throw_new(
                    jni_str!("java/lang/IllegalArgumentException"),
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
) -> Result<Profile, BridgeError> {
    let view = ProfileView::from_json(&json.try_to_string(env)?)?;
    let private_key = read_secret(env, private_key)?;
    let psk = read_optional_secret(env, psk)?;
    Ok(Profile::new(
        view,
        &private_key,
        psk.as_deref().map(|k| &k[..]),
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

/// `NativeBridge.parseProfile(toml: String): Array<Any?>`: checks a profile
/// and returns `[json: String, privateKey: ByteArray, psk: ByteArray?]`.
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
            let out = JObjectArray::<JObject>::new(env, 3, JObject::null())?;
            let json = JString::from_str(env, json)?;
            out.set_element(env, 0, &json)?;
            let private_key = env.byte_array_from_slice(profile.private_key_bytes())?;
            out.set_element(env, 1, &private_key)?;
            if let Some(psk) = profile.psk_bytes() {
                let psk = env.byte_array_from_slice(psk)?;
                out.set_element(env, 2, &psk)?;
            }
            Ok(out)
        })
        .resolve::<ThrowToJava>()
}

/// `NativeBridge.toToml(json: String, privateKey: ByteArray, psk: ByteArray?): String`:
/// checks the profile and writes it in the import format, keys included.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_asofwar_protocolalpha_tunnel_NativeBridge_toToml<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    json: JString<'local>,
    private_key: JByteArray<'local>,
    psk: JByteArray<'local>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> Result<_, BridgeError> {
            let profile = profile_from_parts(env, &json, &private_key, &psk)?;
            let text = profile.to_toml()?;
            Ok(JString::from_str(env, text.as_str())?)
        })
        .resolve::<ThrowToJava>()
}
