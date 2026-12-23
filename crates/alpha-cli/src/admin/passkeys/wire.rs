//! Bounded WebAuthn browser response envelopes. The WebAuthn library
//! verifies the original clientDataJSON bytes, RP ID, challenge and proof.

use super::{PublicKeyCredential, RegisterPublicKeyCredential};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

const LIMIT: usize = 32 * 1024;

pub(super) fn valid_name(name: &str) -> bool {
    name.trim() == name
        && (1..=48).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " .-_".contains(c))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Client {
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}

fn valid(kind: &str, id: &str, raw: &[u8], client: &[u8], address: &str) -> bool {
    kind == "public-key"
        && (1..=1023).contains(&raw.len())
        && id == URL_SAFE_NO_PAD.encode(raw)
        && serde_json::from_slice::<Client>(client).is_ok_and(|c| {
            !c.cross_origin
                && c.origin.strip_suffix('/').unwrap_or(&c.origin) == format!("https://{address}")
        })
}

pub(super) fn registration(body: &[u8], address: &str) -> Option<RegisterPublicKeyCredential> {
    if body.len() > LIMIT {
        return None;
    }
    let c: RegisterPublicKeyCredential = serde_json::from_slice(body).ok()?;
    valid(
        &c.type_,
        &c.id,
        &c.raw_id,
        &c.response.client_data_json,
        address,
    )
    .then_some(c)
}

pub(super) fn assertion(body: &[u8], address: &str, user: &[u8]) -> Option<PublicKeyCredential> {
    if body.len() > LIMIT {
        return None;
    }
    let c: PublicKeyCredential = serde_json::from_slice(body).ok()?;
    if c.get_user_unique_id()
        .is_some_and(|provided| provided != user)
    {
        return None;
    }
    valid(
        &c.type_,
        &c.id,
        &c.raw_id,
        &c.response.client_data_json,
        address,
    )
    .then_some(c)
}
