//! The entire command vocabulary accepted by both the HTTP service and
//! the privileged Unix socket. No paths, commands or caller-chosen keys.
use serde::{Deserialize, Serialize};

/// Limit each command before attempting JSON decoding.
pub const LIMIT: usize = 1024;

/// Secondary authentication is local to the web process. Borrowed fields
/// stay in the bounded request body and cannot be forwarded to the agent.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Security<'a> {
    Begin { key: &'a str },
    Confirm { code: &'a str },
    Disable { key: &'a str, code: &'a str },
}

pub fn security(input: &[u8]) -> Option<Security<'_>> {
    if input.len() > LIMIT {
        return None;
    }
    serde_json::from_slice(input).ok()
}

/// A legacy token can have a trailing newline. A second line supplies TOTP.
pub fn login(text: &str) -> (&str, &str) {
    let text = text.trim();
    text.split_once('\n').unwrap_or((text, ""))
}

/// Session commands never enter the privileged socket.
pub fn session_target(input: &[u8]) -> Option<&str> {
    if input.len() > LIMIT {
        return None;
    }
    let id: &str = serde_json::from_slice(input).ok()?;
    (id == "others"
        || (id.len() == 43
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))))
    .then_some(id)
}

/// Upper bound for a single administrative grant, 100 TiB.
pub const MAX_MIB: u32 = 104_857_600;

/// Upper bound per direction in decimal megabits per second.
pub const MAX_RATE: u16 = 10000;

/// Operator policy for a preconfigured pair of exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    /// Stay on the normal chain.
    Primary,
    /// Pin the independent backup server.
    Reserve,
    /// Respect the controller's failure and recovery windows.
    Auto,
}

/// Override only non-direct destinations on a configured entry.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// Follow the gateway, including automatic changes.
    #[default]
    Default,
    /// Require the ordinary downstream tunnel.
    Primary,
    /// Require the independent backup tunnel.
    Reserve,
    /// Use this gateway for all permitted destinations.
    Local,
}

/// Router platform recorded by the operator, independent of tunnel settings.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Platform {
    /// Unclassified or created before platforms were recorded.
    #[default]
    Unknown,
    /// OpenWrt router.
    OpenWrt,
    /// Keenetic router.
    Keenetic,
    /// MikroTik RouterOS router.
    RouterOs,
}

// Serde's default enum decoder also accepts objects such as {"openwrt":null}.
impl TryFrom<String> for Platform {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "unknown" => Ok(Self::Unknown),
            "openwrt" => Ok(Self::OpenWrt),
            "keenetic" => Ok(Self::Keenetic),
            "routeros" => Ok(Self::RouterOs),
            _ => Err("invalid platform"),
        }
    }
}

/// Subscription changes are relative to the server clock or a later deadline.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Term {
    /// Do not change the existing deadline.
    Keep,
    /// No automatic expiration.
    #[default]
    Unlimited,
    /// Extend service by 24 hours.
    Day,
    /// Extend service by 30 days.
    Month,
}

/// Validate the optional display group in commands and saved registries.
pub fn valid_group(group: &str) -> bool {
    group.chars().count() <= 32 && !group.chars().any(invisible)
}

fn invisible(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Mutations carry the generation the operator saw to prevent stale edits.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum Request {
    /// List clients and current counters.
    Snapshot {},
    /// Daily byte counts for one existing client, identified independently of its IP.
    History { id: u64 },
    /// Read only the numeric monitoring series.
    Metrics {},
    /// Read the installed version of one delegated primary node.
    ReleaseStatus { hop: u8 },
    /// Queue a local package already approved by root on the panel node.
    ApplyPrepared { id: String },
    /// Internal RPC after a delivery code is checked by the web service.
    TakeInvite { hop: u8 },
    /// A name stored on this entry only. Empty clears the previous name.
    LabelNode {
        hop: u8,
        name: String,
        expected: String,
    },
    /// Change the default path if the displayed mode is still current.
    SelectExit { mode: Choice, expected: Choice },
    /// Switch the outgoing link of the selected node.
    Transport { hop: u8, tcp: bool },
    /// Measure a primary leg by source index, or 9 for the reserve.
    Speedtest { hop: u8 },
    /// Measure the entire primary route with a known number of segments.
    SpeedtestChain { hops: u8 },
    /// Allocate an address and issue new keys.
    Create {
        revision: u64,
        name: String,
        #[serde(default)]
        group: String,
        #[serde(default)]
        term: Term,
    },
    /// Set a separate ceiling per direction. Zero removes a ceiling.
    Rate {
        revision: u64,
        id: u64,
        up_mbps: u16,
        down_mbps: u16,
    },
    /// Allocate a fresh allowance. Zero disables the quota.
    Quota { revision: u64, id: u64, mib: u32 },
    /// Pin one profile to a route configured on this entry.
    ClientPath {
        revision: u64,
        id: u64,
        route: Route,
    },
    /// Change a group and subscription without rotating the peer keys.
    Terms {
        revision: u64,
        id: u64,
        group: String,
        term: Term,
    },
    /// Change the descriptive label only.
    Rename {
        revision: u64,
        id: u64,
        name: String,
    },
    /// Change only the router platform displayed for an existing profile.
    ClientPlatform {
        revision: u64,
        id: u64,
        platform: Platform,
    },
    /// Allow or suspend a peer without rotating keys.
    Access {
        revision: u64,
        id: u64,
        enabled: bool,
    },
    /// Authorize or cancel a single future delivery without rotating a key.
    Offer {
        revision: u64,
        id: u64,
        enable: bool,
    },
    /// Internal RPC after consuming a valid client delivery code.
    Claim { id: u64, grant: u64 },
    /// Revoke a credential and issue its replacement.
    Reissue { revision: u64, id: u64 },
    /// Remove the peer and free the address.
    Delete { revision: u64, id: u64 },
}

/// Only relays before the last possible hop have enrolment material.
pub fn valid_target(here: u8, target: u8) -> bool {
    here <= target && target < 8
}

/// A fixed operation and an absolute hop. No opaque payload or routing input.
#[derive(Debug, PartialEq)]
pub enum LinkOp {
    /// Fetch a one-time invitation, forwarding toward the target if needed.
    Take(u8),
    /// Ask a downstream controller to start its own two-party switch.
    Switch { target: u8, tcp: bool },
    /// Run one bounded measurement at a downstream relay.
    Speedtest(u8),
    /// Read installation metadata from a delegated primary node.
    Release(u8),
    /// Try the other transport on the directly attached upstream only.
    Prepare { tcp: bool },
    /// Commit only once the new tunnel itself carries this request.
    Confirm { tcp: bool },
}

/// Only a direct neighbour can change the transport of its own link.
pub fn decode_link(here: u8, frame: &[u8]) -> Option<LinkOp> {
    if !(1..=8).contains(&here) {
        return None;
    }
    match frame {
        [1, target] if valid_target(here, *target) => Some(LinkOp::Take(*target)),
        [RELEASE_OP, target] if (here..=8).contains(target) => Some(LinkOp::Release(*target)),
        [8, target] if valid_target(here, *target) => Some(LinkOp::Speedtest(*target)),
        [code @ 6..=7, target] if valid_target(here, *target) => Some(LinkOp::Switch {
            target: *target,
            tcp: *code == 6,
        }),
        [code @ 2..=3, target] if *target == here => Some(LinkOp::Prepare { tcp: *code == 2 }),
        [code @ 4..=5, target] if *target == here => Some(LinkOp::Confirm { tcp: *code == 4 }),
        _ => None,
    }
}

/// Read-only operation on the existing delegated link.
pub const RELEASE_OP: u8 = 10;
/// Compact response with one target digit, version 999.999.999 and two SHAs.
pub const RELEASE_LIMIT: usize = 174;

/// A read-only report tied to the node selected by the caller.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReply {
    pub(super) target: u8,
    pub(super) release: Release,
}

/// Program version and installation metadata, without paths or credentials.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    pub(super) version: String,
    pub(super) revision: Option<String>,
    pub(super) rollback: Rollback,
    pub(super) previous: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Rollback {
    None,
    Copy,
    Pending,
    Unknown,
}

pub(super) fn valid_revision(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn valid_package_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every relay accepts only the canonical representation. In particular,
/// optional keys must be present and enum variants must be plain strings.
pub fn release_reply(bytes: &[u8], target: u8) -> Option<ReleaseReply> {
    if bytes.len() > RELEASE_LIMIT || !(1..=8).contains(&target) {
        return None;
    }
    let reply: ReleaseReply = serde_json::from_slice(bytes).ok()?;
    let info = &reply.release;
    info.version
        .parse::<alpha_cli::update::manifest::Version>()
        .ok()?;
    (reply.target == target
        && info.revision.as_deref().is_none_or(valid_revision)
        && info.previous.as_deref().is_none_or(valid_revision)
        && matches!(info.rollback, Rollback::Copy) == info.previous.is_some()
        && serde_json::to_vec(&reply).ok()? == bytes)
        .then_some(reply)
}

/// The original empty request means the first server.
pub fn delivery_hop(input: &[u8]) -> Option<u8> {
    match input {
        b"{}" => Some(0),
        b"9" => Some(9),
        [n @ b'0'..=b'7'] => Some(n - b'0'),
        _ => None,
    }
}

/// Parse before privilege crossing, and again on the receiving end.
pub fn parse(input: &[u8]) -> Option<Request> {
    if input.len() > LIMIT {
        return None;
    }
    let mut cmd = serde_json::from_slice(input).ok()?;
    if matches!(&cmd, Request::ApplyPrepared { id } if !valid_package_id(id)) {
        return None;
    }
    if matches!(cmd, Request::Rate {up_mbps,down_mbps,..} if up_mbps.max(down_mbps)>MAX_RATE) {
        return None;
    }
    if matches!(cmd, Request::Quota {mib,..} if mib > MAX_MIB) {
        return None;
    }
    if matches!(cmd,Request::Speedtest { hop } if hop>=8 && hop!=9) {
        return None;
    }
    if matches!(cmd, Request::SpeedtestChain { hops: 0 | 9.. }) {
        return None;
    }
    if matches!(cmd, Request::ReleaseStatus { hop: 0 | 9.. }) {
        return None;
    }
    if matches!(cmd, Request::Transport { hop: 8.., .. }) {
        return None;
    }
    if matches!(
        cmd,
        Request::Create {
            term: Term::Keep,
            ..
        }
    ) {
        return None;
    }
    if let Request::Create { group, .. } | Request::Terms { group, .. } = &mut cmd {
        if !valid_group(group) {
            return None;
        }
        *group = group.trim().to_owned();
    }
    let label = matches!(cmd, Request::LabelNode { .. });
    if let Request::LabelNode { hop, expected, .. } = &cmd {
        if *hop > 9 || expected.chars().count() > 48 {
            return None;
        }
    }
    if let Request::Create { name, .. }
    | Request::Rename { name, .. }
    | Request::LabelNode { name, .. } = &mut cmd
    {
        if name.chars().any(invisible) {
            return None;
        }
        *name = name.trim().to_owned();
        if (!label && name.is_empty()) || name.chars().count() > 48 {
            return None;
        }
    }
    Some(cmd)
}

#[test]
fn session_targets_are_explicit_and_bounded() {
    assert_eq!(session_target(br#""others""#), Some("others"));
    assert_eq!(
        session_target(format!("\"{}\"", "X".repeat(43)).as_bytes())
            .unwrap()
            .len(),
        43
    );
    for bad in [
        br#""all""#.as_slice(),
        b"{}",
        b"others",
        br#""others"0"#,
        &[b'a'; LIMIT + 1],
    ] {
        assert!(session_target(bad).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_are_bounded_integer_mbps() {
        let r = |up, down| {
            format!(r#"{{"action":"rate","id":2,"revision":5,"up_mbps":{up},"down_mbps":{down}}}"#)
        };
        assert!(matches!(
            parse(r("0", "10000").as_bytes()),
            Some(Request::Rate { .. })
        ));
        for n in ["-1", "10001", "1.5", "true"] {
            assert!(parse(r(n, "10").as_bytes()).is_none());
            assert!(parse(r("10", n).as_bytes()).is_none());
        }
    }

    #[test]
    fn quota_commands_reject_fractions_and_unbounded_limits() {
        let q = |n| format!(r#"{{"action":"quota","id":2,"revision":5,"mib":{n}}}"#);
        for n in ["0", "1", "102400", "104857600"] {
            assert!(matches!(
                parse(q(n).as_bytes()),
                Some(Request::Quota { .. })
            ));
        }
        for n in ["-1", "0.5", "104857601", "null", "true", r#""1""#] {
            assert!(parse(q(n).as_bytes()).is_none());
        }
    }

    #[test]
    fn paths_require_a_fixed_exit_name() {
        let request =
            |route| format!(r#"{{"action":"client_path","revision":1,"id":2,"route":"{route}"}}"#);
        for route in ["default", "primary", "local", "reserve"] {
            assert!(matches!(
                parse(request(route).as_bytes()),
                Some(Request::ClientPath { id: 2, .. })
            ));
        }
        for route in ["", "pa-users", "auto", "10.0.0.1", "wan"] {
            assert!(parse(request(route).as_bytes()).is_none());
        }
    }

    #[test]
    fn client_platform_requires_an_explicit_known_string() {
        use serde_json::json;
        let command =
            |platform| json!({"action":"client_platform","id":2,"revision":5,"platform":platform});
        for platform in ["unknown", "openwrt", "keenetic", "routeros"] {
            let body = command(json!(platform));
            let parsed = parse(body.to_string().as_bytes()).unwrap();
            let wire = serde_json::to_vec(&parsed).unwrap();
            assert_eq!(json!(parse(&wire).unwrap()), body);
        }
        for invalid in [
            json!(""),
            json!("OpenWrt"),
            json!("routeros "),
            json!("linux"),
            json!(null),
            json!(0),
            json!({"openwrt":null}),
        ] {
            assert!(parse(command(invalid).to_string().as_bytes()).is_none());
        }
        for missing in ["revision", "id", "platform"] {
            let mut body = command(json!("openwrt"));
            body.as_object_mut().unwrap().remove(missing);
            assert!(parse(body.to_string().as_bytes()).is_none());
        }
        let mut mixed = command(json!("openwrt"));
        mixed["group"] = "Home".into();
        assert!(parse(mixed.to_string().as_bytes()).is_none());
    }

    #[test]
    fn history_requires_one_numeric_client_id() {
        assert!(matches!(
            parse(br#"{"action":"history","id":1}"#),
            Some(Request::History { id: 1 })
        ));
        assert!(parse(br#"{"action":"history"}"#).is_none());
        assert!(parse(br#"{"action":"history","id":1,"file":"other"}"#).is_none());
    }

    #[test]
    fn terms_allow_legacy_create_and_reject_custom_deadlines() {
        assert!(
            matches!(parse(br#"{"action":"create","revision":1,"name":"old"}"#),Some(Request::Create{term:Term::Unlimited,group,..}) if group.is_empty())
        );
        assert!(
            matches!(parse(br#"{"action":"terms","revision":1,"id":2,"group":"  Test  ","term":"day"}"#),Some(Request::Terms{term:Term::Day,group,..}) if group=="Test")
        );
        for raw in [
            br#"{"action":"create","revision":1,"name":"test","term":"keep"}"#.as_slice(),
            br#"{"action":"create","revision":1,"name":"test","term":"week"}"#,
            br#"{"action":"terms","revision":1,"id":2,"group":"a\nb","term":"keep"}"#,
            br#"{"action":"terms","revision":1,"id":2,"group":"a","term":"day","expires":55}"#,
            br#"{"action":"terms","revision":1,"id":2,"group":"123456789012345678901234567890123","term":"keep"}"#,
        ]{assert!(parse(raw).is_none());}
    }

    #[test]
    fn labels_may_be_cleared_but_never_escape_the_node_list() {
        assert!(
            parse(br#"{"action":"label_node","hop":9,"name":"","expected":"backup"}"#).is_some()
        );
        assert!(
            parse(br#"{"action":"label_node","hop":10,"name":"test","expected":""}"#).is_none()
        );
        assert!(
            parse(br#"{"action":"label_node","hop":0,"name":"a\u202eb","expected":""}"#).is_none()
        );
    }
    #[test]
    fn speedtest_chain_requires_only_a_primary_hop_count() {
        for hops in 0..=10 {
            let body = format!(r#"{{"action":"speedtest_chain","hops":{hops}}}"#);
            assert_eq!(parse(body.as_bytes()).is_some(), (1..=8).contains(&hops));
        }
        for invalid in [
            r#"{"action":"speedtest_chain"}"#,
            r#"{"action":"speedtest_chain","hop":2}"#,
            r#"{"action":"speedtest_chain","hops":"2"}"#,
            r#"{"action":"speedtest_chain","hops":2,"host":"example.org"}"#,
            r#"{"action":"speedtest_chain","hops":2,"port":80}"#,
            r#"{"action":"speedtest_chain","hops":2,"bytes":65536}"#,
        ] {
            assert!(parse(invalid.as_bytes()).is_none());
        }
    }

    #[test]
    fn apply_prepared_accepts_only_one_canonical_package_id() {
        let id = "0123456789abcdef".repeat(4);
        let cmd = format!(r#"{{"action":"apply_prepared","id":"{id}"}}"#);
        assert!(parse(cmd.as_bytes()).is_some());
        for wrong in [
            "a".repeat(63),
            "a".repeat(65),
            id.to_uppercase(),
            "g".repeat(64),
            "/".repeat(64),
            String::new(),
        ] {
            assert!(parse(cmd.replace(&id, &wrong).as_bytes()).is_none());
        }
        for field in [
            "role", "path", "host", "hop", "command", "args", "url", "id",
        ] {
            let extra = format!(r#","{field}":"{id}"}}"#);
            assert!(parse(cmd.replace('}', &extra).as_bytes()).is_none());
        }
        for invalid in [
            r#"{"action":"apply_prepared"}"#,
            r#"{"action":"apply_prepared","id":2}"#,
        ] {
            assert!(parse(invalid.as_bytes()).is_none());
        }
    }

    #[test]
    fn release_status_is_a_read_of_one_remote_primary_hop() {
        for hop in 0..=9 {
            let action = format!(r#"{{"action":"release_status","hop":{hop}}}"#);
            assert_eq!(parse(action.as_bytes()).is_some(), (1..=8).contains(&hop));
        }
        for invalid in [
            r#"{"action":"release_status"}"#,
            r#"{"action":"release_status","hop":"2"}"#,
            r#"{"action":"release_status","hop":1,"target":8}"#,
            r#"{"action":"release_status","hop":1,"command":"update"}"#,
        ] {
            assert!(parse(invalid.as_bytes()).is_none());
        }
    }

    #[test]
    fn release_requests_can_only_advance_to_a_primary_node() {
        for here in 0..=9 {
            for target in 0..=9 {
                assert_eq!(
                    decode_link(here, &[10, target]).is_some(),
                    (1..=8).contains(&here) && (here..=8).contains(&target)
                );
            }
        }
        for invalid in [&[10][..], &[10, 1, 0], &[10, 255]] {
            assert!(decode_link(1, invalid).is_none());
        }
        assert!(parse(br#"{"action":"release","hop":1}"#).is_none());
    }

    #[test]
    fn release_replies_are_bounded_and_bound_to_the_requested_node() {
        let sha = "a".repeat(40);
        let report = format!(
            r#"{{"target":8,"release":{{"version":"999.999.999","revision":"{sha}","rollback":"copy","previous":"{sha}"}}}}"#
        );
        assert_eq!(report.len(), RELEASE_LIMIT);
        assert!(release_reply(report.as_bytes(), 8).is_some());
        assert!(release_reply(report.as_bytes(), 7).is_none());
        assert!(release_reply(b"", 8).is_none());
        let minimal = r#"{"target":1,"release":{"version":"0.1.6","revision":null,"rollback":"none","previous":null}}"#;
        for state in ["none", "pending", "unknown"] {
            assert!(release_reply(minimal.replace("none", state).as_bytes(), 1).is_some());
        }
        for bad in [
            minimal.replace("none", "copy"),
            minimal.replace("none", "ready"),
            minimal.replace(r#""none""#, r#"{"none":null}"#),
            minimal.replace("0.1.6", "00.1.6"),
            minimal.replace("0.1.6", "0.1.6-beta"),
            minimal.replace("0.1.6", "<b>"),
            minimal.replace("0.1.6", "1000.1.6"),
            minimal.replace("null", r#""invalid""#),
            minimal.replace(r#","previous":null"#, ""),
            minimal.replace(r#""release":"#, r#""extra":1,"release":"#),
            minimal.replace(r#""version":"#, r#""path":"x","version":"#),
            format!("{minimal}\n"),
            format!("{minimal}{minimal}"),
            report
                .replace("copy", "none")
                .replace("999.999.999", "0.1.6"),
            report.replace(&sha, &"A".repeat(40)),
            report.replace(&sha, &"a".repeat(39)),
            format!("{report} "),
        ] {
            assert!(release_reply(bad.as_bytes(), 1).is_none());
            assert!(release_reply(bad.as_bytes(), 8).is_none());
        }
        for target in [0, 9] {
            let bad = minimal.replace("target\":1", &format!("target\":{target}"));
            assert!(release_reply(bad.as_bytes(), target).is_none());
        }
    }

    #[test]
    fn cannot_turn_around_or_request_arbitrary_frames() {
        assert_eq!(
            decode_link(1, &[6, 7]),
            Some(LinkOp::Switch {
                target: 7,
                tcp: true
            })
        );
        assert!(decode_link(2, &[6, 1]).is_none());
        assert!(decode_link(2, &[7, 8]).is_none());
        for bad in [
            br#"{"action":"transport","hop":8,"tcp":true}"#.as_slice(),
            br#"{"action":"transport","hop":0,"tcp":true,"endpoint":"127.0.0.1"}"#,
            br#"{"action":"transport","hop":1,"tcp":1}"#,
        ] {
            assert!(parse(bad).is_none());
        }
        for target in 0..=10 {
            let cmd = format!(r#"{{"action":"speedtest","hop":{target}}}"#);
            assert_eq!(parse(cmd.as_bytes()).is_some(), target < 8 || target == 9);
            assert_eq!(
                decode_link(2, &[8, target]).is_some(),
                (2..8).contains(&target)
            );
        }
        assert!(parse(br#"{"action":"speedtest","hop":0,"host":"localhost"}"#).is_none());
        assert_eq!(decode_link(1, &[1, 7]), Some(LinkOp::Take(7)));
        for here in 1..=8 {
            assert_eq!(
                decode_link(here, &[2, here]),
                Some(LinkOp::Prepare { tcp: true })
            );
            assert_eq!(
                decode_link(here, &[5, here]),
                Some(LinkOp::Confirm { tcp: false })
            );
            for op in 2..=5 {
                assert!(decode_link(here, &[op, here + 1]).is_none());
                assert!(decode_link(here, &[op, here - 1]).is_none());
            }
        }
        assert!(decode_link(9, &[2, 9]).is_none());
        for bad in [&[][..], &[1], &[1, 1], &[1, 8], &[9, 2], &[1, 2, 0]] {
            assert!(decode_link(2, bad).is_none());
        }
        assert!(decode_link(0, &[1, 7]).is_none());
        assert_eq!(delivery_hop(b"9"), Some(9));
        assert!(parse(br#"{"action":"select_exit","mode":"auto","expected":"primary"}"#).is_some());
        assert!(parse(br#"{"action":"select_exit","mode":"all","expected":"primary"}"#).is_none());
        assert!(parse(br#"{"action":"select_exit","mode":"auto"}"#).is_none());
        assert_eq!(delivery_hop(b"{}"), Some(0));
        assert_eq!(delivery_hop(b"2"), Some(2));
        for bad in [b"8".as_slice(), b"00", b"-1", b"", b"1\n"] {
            assert!(delivery_hop(bad).is_none());
        }
    }

    #[test]
    fn only_bounded_typed_actions() {
        for input in [
            r#"{"action":"exec"}"#,
            r#"{"action":"delete","id":1}"#,
            r#"{"action":"create","revision":1,"name":"  "}"#,
            r#"{"action":"rename","revision":1,"id":1,"name":"a\nb"}"#,
            r#"{"action":"snapshot","file":"x"}"#,
            r#"{"action":"access","revision":0,"id":1,"enabled":"0"}"#,
            r#"{"action":"create","revision":0,"name":"test","id":1}"#,
        ] {
            assert!(parse(input.as_bytes()).is_none());
        }
        assert!(parse(&[b'x'; LIMIT + 1]).is_none());
        assert!(
            matches!(parse(r#"{"action":"create","revision":0,"name":"  Телефон Ани "}"#.as_bytes()),
            Some(Request::Create { ref name, .. }) if name == "Телефон Ани")
        );
    }
}
