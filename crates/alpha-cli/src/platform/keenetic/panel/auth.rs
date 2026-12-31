//! No cookies, query credentials or cross-origin requests. Keep the reusable
//! token private on the router and require it for every administrative call.

use std::{fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::{header, Request, StatusCode};
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{super::store::check_private, Result};

pub(super) struct Access {
    host: String,
    origin: String,
    token: Zeroizing<String>,
}

impl Access {
    pub fn open(root: &Path, host: String, tls: bool) -> Result<Self> {
        let path = root.join("admin.key");
        if !path.try_exists()? {
            let mut raw = Zeroizing::new([0_u8; 32]);
            OsRng
                .try_fill_bytes(&mut *raw)
                .map_err(|_| "system randomness unavailable")?;
            let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
            alpha_cli::keys::write_secret_file(&path, &token)?;
        }
        check_private(&path, false)?;
        let mut token = Zeroizing::new(fs::read_to_string(&path)?);
        if token.ends_with('\n') {
            token.pop();
        }
        if token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid admin.key".into());
        }
        let scheme = if tls { "https" } else { "http" };
        let origin = format!("{scheme}://{host}");
        Ok(Self {
            host,
            origin,
            token,
        })
    }

    pub fn check<B>(&self, req: &Request<B>, private: bool) -> std::result::Result<(), StatusCode> {
        let h = req.headers();
        if req.uri().authority().is_some()
            || req.uri().query().is_some()
            || h.get_all(header::HOST).iter().count() != 1
            || h[header::HOST] != self.host.as_str()
        {
            return Err(StatusCode::MISDIRECTED_REQUEST);
        }
        if h.get_all(header::ORIGIN).iter().count() > 1
            || h.get(header::ORIGIN)
                .is_some_and(|v| v != self.origin.as_str())
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if private {
            if h.get_all(header::AUTHORIZATION).iter().count() != 1 {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let provided = h[header::AUTHORIZATION]
                .as_bytes()
                .strip_prefix(b"Bearer ")
                .ok_or(StatusCode::UNAUTHORIZED)?;
            if !bool::from(self.token.as_bytes().ct_eq(provided)) {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        Ok(())
    }
}
