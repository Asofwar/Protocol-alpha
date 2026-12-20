//! Who may open the control channel on Windows and who may read the
//! profiles (`ROADMAP.md` T-20.4, `docs/desktop-service.md`): user SIDs and
//! the security descriptors of the pipe and the store, in SDDL.
//!
//! Pure text, built on Windows and in tests everywhere; the system calls
//! that apply it are in `windows.rs`. A SID reaches the SDDL only as an
//! [`AllowedSid`], whose syntax is checked strictly, so nothing can be
//! smuggled into the descriptor (`CLAUDE.md` §6.7).

use std::fmt;

/// `NT AUTHORITY\SYSTEM`, the account of the service.
pub const SID_SYSTEM: &str = "S-1-5-18";

/// `BUILTIN\Administrators`.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// Rights of an allowed user on the pipe: `FILE_GENERIC_READ` and
/// `FILE_GENERIC_WRITE` without `FILE_APPEND_DATA`. On a pipe that bit is
/// `FILE_CREATE_PIPE_INSTANCE`; with it a user could create instances of
/// the service's pipe and answer other clients in its place. Windows
/// checks that bit only when a server instance is created and drops it
/// from a client's open, so a client that asks for `GENERIC_WRITE` still
/// gets in; the app asks for `GENERIC_READ | FILE_WRITE_DATA` all the same.
pub const CLIENT_RIGHTS: u32 = 0x0012_019b;

/// DACL of a profile directory: full access for SYSTEM and administrators
/// only, inherited by files and subdirectories, nothing inherited from
/// above (`P`). Windows writes it back in this very form.
pub const STORE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Longest SID text accepted: `S-1-`, a 48-bit authority and 15
/// sub-authorities of 32 bits.
const MAX_SID_LEN: usize = 4 + 15 + 15 * 11;

/// Most sub-authorities in a SID (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// Largest identifier authority: 48 bits.
const MAX_AUTHORITY: u64 = (1 << 48) - 1;

/// Most SIDs given to the service.
pub const MAX_ALLOWED_SIDS: usize = 64;

/// SIDs that would let anyone in, refused even when asked for.
const REFUSED: [(&str, &str); 5] = [
    ("S-1-0-0", "the NULL SID"),
    ("S-1-1-0", "Everyone"),
    ("S-1-5-2", "NETWORK"),
    ("S-1-5-7", "ANONYMOUS LOGON"),
    ("S-1-5-32-546", "Guests"),
];

/// Groups that every user of the computer, or every user who logs on in
/// some way, belongs to. Allowed, since an administrator may mean it, but
/// warned about: each member gets every profile of the service.
const BROAD: [(&str, &str); 10] = [
    ("S-1-2-0", "LOCAL"),
    ("S-1-2-1", "CONSOLE LOGON"),
    ("S-1-5-4", "INTERACTIVE"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-13", "Terminal Server Users"),
    ("S-1-5-14", "Remote Interactive Logon"),
    ("S-1-5-32-545", "Users"),
    ("S-1-5-32-547", "Power Users"),
    ("S-1-5-32-555", "Remote Desktop Users"),
    ("S-1-5-6", "SERVICE"),
];

/// A user or group SID that passed [`AllowedSid::parse`]: `S-1-`, a
/// decimal authority and 1 to 15 decimal sub-authorities, nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSid(String);

/// Why a SID was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidError {
    /// Not a SID in the form `S-1-5-21-...`.
    Syntax,
    /// A SID that would open the service to everyone.
    TooBroad(&'static str),
}

impl fmt::Display for SidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str("not a SID of the form S-1-5-21-..."),
            Self::TooBroad(name) => write!(f, "{name} may not use the service"),
        }
    }
}

impl std::error::Error for SidError {}

impl AllowedSid {
    /// Checks the syntax of `text`. Accepts the canonical form only: no
    /// spaces, no hex, no leading zeros, no SDDL aliases such as `BA`.
    pub fn parse(text: &str) -> Result<Self, SidError> {
        if text.len() > MAX_SID_LEN {
            return Err(SidError::Syntax);
        }
        let rest = text.strip_prefix("S-1-").ok_or(SidError::Syntax)?;
        let mut parts = rest.split('-');
        let authority = parts.next().and_then(decimal).ok_or(SidError::Syntax)?;
        if authority > MAX_AUTHORITY {
            return Err(SidError::Syntax);
        }
        let mut subs = 0usize;
        for part in parts {
            let sub = decimal(part).ok_or(SidError::Syntax)?;
            if u32::try_from(sub).is_err() {
                return Err(SidError::Syntax);
            }
            subs += 1;
        }
        if subs == 0 || subs > MAX_SUB_AUTHORITIES {
            return Err(SidError::Syntax);
        }
        if let Some((_, name)) = REFUSED.iter().find(|(sid, _)| *sid == text) {
            return Err(SidError::TooBroad(name));
        }
        Ok(Self(text.to_owned()))
    }

    /// The SID text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of a group most users of the computer belong to, such as
    /// Users or Authenticated Users, `None` for anything narrower.
    #[must_use]
    pub fn broad_group(&self) -> Option<&'static str> {
        BROAD
            .iter()
            .find(|(sid, _)| *sid == self.0)
            .map(|(_, name)| *name)
    }
}

impl fmt::Display for AllowedSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A decimal number of at most 15 digits without sign or leading zero.
fn decimal(part: &str) -> Option<u64> {
    let canonical = !part.is_empty()
        && part.len() <= 15
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'));
    canonical.then(|| part.parse().ok()).flatten()
}

/// DACL of the control pipe: full access for SYSTEM and administrators,
/// [`CLIENT_RIGHTS`] for each of `allowed`, nothing inherited. Duplicates
/// are written once. The owner is the service account (SYSTEM), which a
/// client checks with [`is_privileged_owner`] before it trusts the pipe.
#[must_use]
pub fn pipe_sddl(allowed: &[AllowedSid]) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    let mut seen: Vec<&str> = Vec::new();
    for sid in allowed {
        if seen.contains(&sid.as_str()) {
            continue;
        }
        seen.push(sid.as_str());
        sddl.push_str(&format!("(A;;0x{CLIENT_RIGHTS:x};;;{sid})"));
    }
    sddl
}

/// True for an owner that only an administrator can set: SYSTEM or the
/// administrators. Anything else may have been created by a user, for
/// example a pipe of the same name created while the service was stopped.
#[must_use]
pub fn is_privileged_owner(sid: &str) -> bool {
    sid == SID_SYSTEM || sid == SID_ADMINISTRATORS
}

/// Arguments of the service process as the service manager starts it:
/// `service run` and one `--allow-sid` per allowed SID.
#[must_use]
pub fn service_launch_args(allowed: &[AllowedSid]) -> Vec<String> {
    let mut args = vec!["service".to_owned(), "run".to_owned()];
    for sid in allowed {
        args.push("--allow-sid".to_owned());
        args.push(sid.as_str().to_owned());
    }
    args
}

/// True if the Windows path `path` lies below the directory `dir`,
/// compared without regard to ASCII case, as NTFS compares names. A path
/// with a `..` component is never inside.
#[must_use]
pub fn is_inside(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches(['\\', '/']);
    if dir.is_empty() || path.split(['\\', '/']).any(|c| c == "..") {
        return false;
    }
    let (Some(head), Some(rest)) = (path.get(..dir.len()), path.get(dir.len()..)) else {
        return false;
    };
    head.eq_ignore_ascii_case(dir)
        && rest.len() > 1
        && (rest.starts_with('\\') || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";

    fn sid(text: &str) -> AllowedSid {
        AllowedSid::parse(text).expect("valid SID")
    }

    #[test]
    fn valid_sids() {
        for text in [
            USER,
            "S-1-5-18",
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-0-1",
            "S-1-281474976710655-4294967295",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15",
        ] {
            assert_eq!(sid(text).as_str(), text);
        }
    }

    #[test]
    fn broad_groups_are_named() {
        assert_eq!(sid("S-1-5-11").broad_group(), Some("Authenticated Users"));
        assert_eq!(sid("S-1-5-32-545").broad_group(), Some("Users"));
        assert_eq!(sid("S-1-5-4").broad_group(), Some("INTERACTIVE"));
        assert_eq!(sid(USER).broad_group(), None);
        assert_eq!(sid("S-1-5-18").broad_group(), None);
        // Every entry is a valid SID and none is refused outright.
        for (text, _) in BROAD {
            assert!(sid(text).broad_group().is_some(), "{text}");
        }
    }

    #[test]
    fn negative_malformed_sids() {
        let long = format!("S-1-5{}", "-4294967295".repeat(16));
        for text in [
            "",
            "S",
            "S-1",
            "S-1-",
            "S-1-5",
            "S-1-5-",
            "s-1-5-18",
            "S-2-5-18",
            "S-1-5--18",
            "S-1-5-018",
            "S-1-05-18",
            "S-1-5-4294967296",
            "S-1-281474976710656-1",
            "S-1-0x5-18",
            "S-1-5-+18",
            "S-1-5- 18",
            " S-1-5-18",
            "S-1-5-18 ",
            "S-1-5-18\n",
            "S-1-5-18\0",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "S-1-5-١٨",
            "BA",
            "WD",
            "SY",
            &long,
        ] {
            assert_eq!(
                AllowedSid::parse(text),
                Err(SidError::Syntax),
                "accepted {text:?}"
            );
        }
    }

    #[test]
    fn negative_sddl_injection_is_refused() {
        for text in [
            "S-1-5-1)(A;;GA;;;WD",
            "S-1-5-21-1;;;WD)(A;;GA;;;WD",
            "S-1-5-21-1)",
            "S-1-5-21-1(A;;GA;;;WD)",
            "S-1-5-21-1;GA",
            "S-1-5-21-1\u{0}(A;;GA;;;WD)",
        ] {
            assert_eq!(AllowedSid::parse(text), Err(SidError::Syntax), "{text:?}");
        }
    }

    #[test]
    fn negative_everyone_and_friends_are_refused() {
        for text in ["S-1-1-0", "S-1-5-7", "S-1-5-2", "S-1-0-0", "S-1-5-32-546"] {
            assert!(
                matches!(AllowedSid::parse(text), Err(SidError::TooBroad(_))),
                "{text}"
            );
        }
        assert_eq!(
            AllowedSid::parse("S-1-1-0").unwrap_err().to_string(),
            "Everyone may not use the service"
        );
    }

    #[test]
    fn pipe_descriptor() {
        assert_eq!(pipe_sddl(&[]), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        assert_eq!(
            pipe_sddl(&[sid(USER), sid("S-1-5-32-545"), sid(USER)]),
            format!(
                "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;{USER})(A;;0x12019b;;;S-1-5-32-545)"
            )
        );
    }

    #[test]
    fn client_rights_never_include_pipe_creation() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x4;
        const FILE_READ_DATA: u32 = 0x1;
        const FILE_WRITE_DATA: u32 = 0x2;
        const SYNCHRONIZE: u32 = 0x10_0000;
        assert_eq!(CLIENT_RIGHTS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(
            CLIENT_RIGHTS & (FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE),
            FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE
        );
        // FILE_GENERIC_READ | FILE_GENERIC_WRITE minus that one bit.
        assert_eq!(CLIENT_RIGHTS, (0x0012_0089 | 0x0012_0116) & !0x4);
    }

    #[test]
    fn store_descriptor_is_admin_only() {
        assert!(STORE_DIR_SDDL.starts_with("D:P"), "protected");
        assert_eq!(STORE_DIR_SDDL.matches("(A;").count(), 2);
        assert!(STORE_DIR_SDDL.contains("(A;OICI;FA;;;SY)"));
        assert!(STORE_DIR_SDDL.contains("(A;OICI;FA;;;BA)"));
    }

    #[test]
    fn privileged_owners() {
        assert!(is_privileged_owner(SID_SYSTEM));
        assert!(is_privileged_owner(SID_ADMINISTRATORS));
        assert!(!is_privileged_owner(USER));
        assert!(!is_privileged_owner("S-1-5-32-545"));
        assert!(!is_privileged_owner(""));
    }

    #[test]
    fn inside_a_directory() {
        let pf = r"C:\Program Files";
        assert!(is_inside(r"C:\Program Files\Protocol Alpha\alpha.exe", pf));
        assert!(is_inside(r"c:\program files\Alpha\alpha.exe", pf));
        assert!(is_inside(
            r"C:\Program Files\alpha.exe",
            r"C:\Program Files\"
        ));
        assert!(is_inside(r"C:\Windows\System32\alpha.exe", r"C:\Windows"));
    }

    #[test]
    fn negative_not_inside_a_directory() {
        let pf = r"C:\Program Files";
        for path in [
            r"C:\Program Files",
            r"C:\Program Files\",
            r"C:\Program Files (x86)\alpha.exe",
            r"C:\Program FilesX\alpha.exe",
            r"C:\Users\me\Downloads\alpha.exe",
            r"C:\Program Files\..\Users\me\alpha.exe",
            r"D:\Program Files\alpha.exe",
            "",
            "Ü",
        ] {
            assert!(!is_inside(path, pf), "{path:?}");
        }
        assert!(!is_inside(r"C:\anything", ""));
        assert!(!is_inside(r"C:\anything", r"\"));
    }

    #[test]
    fn launch_args_carry_each_sid() {
        assert_eq!(service_launch_args(&[]), ["service", "run"]);
        assert_eq!(
            service_launch_args(&[sid(USER), sid("S-1-5-32-545")]),
            [
                "service",
                "run",
                "--allow-sid",
                USER,
                "--allow-sid",
                "S-1-5-32-545"
            ]
        );
    }
}
