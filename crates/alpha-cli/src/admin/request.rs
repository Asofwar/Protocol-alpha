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
