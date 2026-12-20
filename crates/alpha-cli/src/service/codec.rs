//! Keys and profiles for the desktop GUI (`ROADMAP.md` T-20.5).
//!
//! The Android app reaches the Rust profile rules through its JNI bridge
//! (`alpha-android`, `jni_api.rs`); the desktop GUI runs on a plain JVM
//! without Rust code, so the service answers the same calls over its channel:
//! key generation, public keys, parsing and writing a profile. A profile then
//! follows the rules of `alpha check-config` in every app.
//!
//! Every key arrives and leaves in a zeroized buffer, as base64 in the line
//! ([`super::protocol`]). Error messages come from [`crate::profile`], which
//! names fields and never keys (`CLAUDE.md` §6.6). Nothing here keeps state
//! or touches the profile store.

use std::fmt;

use serde::Serialize;
use zeroize::Zeroizing;

use super::protocol::{encode_b64, error_line, ok_line, CodecRequest, MAX_PROFILE_LEN};
use crate::profile::{
    generate_pq_private_key, generate_private_key, pq_public_key_of, public_key_of, Profile,
    ProfileError, ProfileView,
};

/// Runs one key or profile call and builds its answer line.
#[must_use]
pub fn answer(id: u64, request: CodecRequest) -> Zeroizing<Vec<u8>> {
    match run(id, request) {
        Ok(line) => line,
        Err(err) => error_line(Some(id), &err.to_string()),
    }
}

/// Why a call was refused; safe to send back.
enum Refused {
    /// The profile rules rejected a key or the profile.
    Profile(ProfileError),
    /// One of the fixed texts of this module.
    Fixed(&'static str),
}

impl From<ProfileError> for Refused {
    fn from(err: ProfileError) -> Self {
        Self::Profile(err)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(err) => err.fmt(f),
            Self::Fixed(text) => f.write_str(text),
        }
    }
}

fn run(id: u64, request: CodecRequest) -> Result<Zeroizing<Vec<u8>>, Refused> {
    match request {
        CodecRequest::KeyGenerate => {
            #[derive(Serialize)]
            struct KeyPair<'a> {
                private_key_b64: &'a str,
                public_key: &'a str,
            }
            let key = generate_private_key();
            let public_key = public_key_of(&key[..])?;
            let private_key_b64 = encode_b64(&key[..]);
            Ok(ok_line(
                id,
                &KeyPair {
                    private_key_b64: &private_key_b64,
                    public_key: &public_key,
                },
            ))
        }
        CodecRequest::KeyPublic { private_key } => {
            #[derive(Serialize)]
            struct Public {
                public_key: String,
            }
            let public_key = public_key_of(&private_key)?;
            Ok(ok_line(id, &Public { public_key }))
        }
        CodecRequest::PqKeyGenerate => {
            #[derive(Serialize)]
            struct PqKeyPair<'a> {
                pq_private_key_b64: &'a str,
                pq_public_key: &'a str,
            }
            let seed = generate_pq_private_key();
            let pq_public_key = pq_public_key_of(seed.as_bytes())?;
            let pq_private_key_b64 = encode_b64(seed.as_bytes());
            Ok(ok_line(
                id,
                &PqKeyPair {
                    pq_private_key_b64: &pq_private_key_b64,
                    pq_public_key: &pq_public_key,
                },
            ))
        }
        CodecRequest::PqKeyPublic { pq_private_key } => {
            #[derive(Serialize)]
            struct PqPublic {
                pq_public_key: String,
            }
            let pq_public_key = pq_public_key_of(&pq_private_key)?;
            Ok(ok_line(id, &PqPublic { pq_public_key }))
        }
        CodecRequest::ProfileParse { profile } => {
            #[derive(Serialize)]
            struct Parsed<'a> {
                view: &'a ProfileView,
                private_key_b64: &'a str,
                psk_b64: Option<&'a str>,
                pq_private_key_b64: Option<&'a str>,
            }
            let text = std::str::from_utf8(&profile)
                .map_err(|_| Refused::Fixed("the profile is not UTF-8 text"))?;
            let profile = Profile::from_toml(text)?;
            let private_key_b64 = encode_b64(profile.private_key_bytes());
            let psk_b64 = profile.psk_bytes().map(|k| encode_b64(k));
            let pq_private_key_b64 = profile.pq_private_key_bytes().map(|k| encode_b64(k));
            Ok(ok_line(
                id,
                &Parsed {
                    view: profile.view(),
                    private_key_b64: &private_key_b64,
                    psk_b64: psk_b64.as_ref().map(|k| k.as_str()),
                    pq_private_key_b64: pq_private_key_b64.as_ref().map(|k| k.as_str()),
                },
            ))
        }
        CodecRequest::ProfileBuild {
            view,
            private_key,
            psk,
            pq_private_key,
        } => {
            #[derive(Serialize)]
            struct Built<'a> {
                profile_b64: &'a str,
            }
            let view = ProfileView::from_json(&view)?;
            let profile = Profile::new(
                view,
                &private_key,
                psk.as_deref().map(|k| &k[..]),
                pq_private_key.as_deref().map(|k| &k[..]),
            )?;
            let text = profile.to_toml()?;
            // What `profile_parse`, `up` and `store_put` would refuse is
            // refused here already.
            if text.len() > MAX_PROFILE_LEN {
                return Err(Refused::Fixed("profile too large"));
            }
            let profile_b64 = encode_b64(text.as_bytes());
            Ok(ok_line(
                id,
                &Built {
                    profile_b64: &profile_b64,
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests;
