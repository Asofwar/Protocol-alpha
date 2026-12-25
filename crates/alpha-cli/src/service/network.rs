//! The network that Linux uses, for the rules of [`super::rules`]
//! (`ROADMAP.md` T-28.2).
//!
//! The interface of the default route comes from `/proc/net`, its kind from
//! `/sys/class/net`, and the name of the Wi-Fi from the kernel itself
//! (nl80211): no NetworkManager or `iw` is needed. Nothing is changed.

use std::fs;
use std::io;
use std::path::Path;

use super::rules::Network;

/// Where the kernel lists the interfaces.
const SYS_NET: &str = "/sys/class/net";

/// `RTF_REJECT`: a route that refuses traffic.
const RTF_REJECT: u32 = 0x200;

/// `ARPHRD_ETHER`: also Wi-Fi and most modems.
const ETHER: &str = "1";

/// `ARPHRD_NONE`: WireGuard and other tunnels.
const NONE: &str = "65534";

/// The network of the default route, `None` without one. Tunnels are looked
/// through: what counts is the network under them.
pub fn current() -> io::Result<Option<Network>> {
    let v4 = fs::read_to_string("/proc/net/route")?;
    // Missing in a kernel without IPv6.
    let v6 = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    for name in default_interfaces(&v4, &v6) {
        let dir = Path::new(SYS_NET).join(&name);
        match kind(&dir) {
            Kind::Tunnel => {}
            Kind::Wired => return Ok(Some(Network::Ethernet)),
            Kind::Unknown => {
                return Ok(Some(Network::Wifi {
                    ssid: None,
                    bssid: None,
                }))
            }
            Kind::Wifi => {
                let (ssid, bssid) = match wifi_of(&dir) {
                    Ok(found) => found,
                    Err(err) => {
                        // Without a name the network is not trusted.
                        tracing::debug!(%err, "cannot read the name of the Wi-Fi");
                        (None, None)
                    }
                };
                return Ok(Some(Network::Wifi { ssid, bssid }));
            }
        }
    }
    Ok(None)
}

/// Interfaces with a default route: IPv4 before IPv6, then by metric.
fn default_interfaces(v4: &str, v6: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in v4.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let [name, "00000000", _, flags, _, _, metric, "00000000", ..] = f[..] {
            if usable(flags) {
                found.push((false, metric.parse().unwrap_or(u32::MAX), name.to_owned()));
            }
        }
    }
    for line in v6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let [dest, "00", _, _, _, metric, _, _, flags, name] = f[..] {
            if dest.bytes().all(|b| b == b'0') && usable(flags) {
                let metric = u32::from_str_radix(metric, 16).unwrap_or(u32::MAX);
                found.push((true, metric, name.to_owned()));
            }
        }
    }
    found.sort_by_key(|(v6, metric, _)| (*v6, *metric));
    found.into_iter().map(|(_, _, name)| name).collect()
}

fn usable(flags: &str) -> bool {
    u32::from_str_radix(flags, 16).is_ok_and(|f| f & RTF_REJECT == 0)
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Wired,
    Wifi,
    Tunnel,
    /// A modem and the like: treated as Wi-Fi without a name, never trusted.
    Unknown,
}

fn kind(dir: &Path) -> Kind {
    let read = |file: &str| fs::read_to_string(dir.join(file)).unwrap_or_default();
    let link = read("type");
    if dir.join("phy80211").exists() {
        Kind::Wifi
    } else if dir.join("tun_flags").exists() || link.trim() == NONE {
        Kind::Tunnel
    } else if link.trim() == ETHER && !read("uevent").contains("DEVTYPE=wwan") {
        Kind::Wired
    } else {
        Kind::Unknown
    }
}

/// Name and access point address of the Wi-Fi on the interface in `dir`.
fn wifi_of(dir: &Path) -> io::Result<(Option<String>, Option<String>)> {
    let index: u32 = fs::read_to_string(dir.join("ifindex"))?
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    let mut nl = netlink::Generic::open("nl80211")?;
    let ifindex = (netlink::ATTR_IFINDEX, &index.to_ne_bytes()[..]);
    let ssid = nl
        .request(netlink::CMD_GET_INTERFACE, false, &[ifindex])?
        .iter()
        .find_map(|m| netlink::attr(m, netlink::ATTR_SSID).and_then(ssid_text));
    // The only station of a client is its access point.
    let bssid = nl
        .request(netlink::CMD_GET_STATION, true, &[ifindex])?
        .iter()
        .find_map(|m| netlink::attr(m, netlink::ATTR_MAC).and_then(mac_text));
    Ok((ssid, bssid))
}

/// A name that is not UTF-8 cannot be in the settings: unknown.
fn ssid_text(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    (!text.is_empty()).then(|| text.to_owned())
}

fn mac_text(raw: &[u8]) -> Option<String> {
    let raw: [u8; 6] = raw.try_into().ok()?;
    Some(raw.map(|b| format!("{b:02x}")).join(":"))
}

/// The little of generic netlink that nl80211 needs (`linux/netlink.h`,
/// `linux/genetlink.h`, `linux/nl80211.h`).
mod netlink {
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};

    use nix::sys::socket::{
        bind, recv, send, setsockopt, socket, sockopt, AddressFamily, MsgFlags, NetlinkAddr,
        SockFlag, SockProtocol, SockType,
    };
    use nix::sys::time::TimeVal;

    pub(super) const CMD_GET_INTERFACE: u8 = 5;
    pub(super) const CMD_GET_STATION: u8 = 17;
    pub(super) const ATTR_IFINDEX: u16 = 3;
    pub(super) const ATTR_MAC: u16 = 6;
    pub(super) const ATTR_SSID: u16 = 52;

    /// `GENL_ID_CTRL` with its `CTRL_CMD_GETFAMILY` and attributes.
    const CTRL: u16 = 0x10;
    const CTRL_GET_FAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;

    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_MULTI: u16 = 2;
    const NLM_F_DUMP: u16 = 0x300;

    /// `nlmsghdr` and `genlmsghdr`.
    const HEADER: usize = 16;
    const GENERIC_HEADER: usize = 4;

    /// Larger than any message of the kernel.
    const BUFFER: usize = 32 * 1024;

    /// A socket to one family of the kernel.
    pub(super) struct Generic {
        fd: OwnedFd,
        family: u16,
        seq: u32,
    }

    impl Generic {
        pub(super) fn open(name: &str) -> io::Result<Self> {
            let fd = socket(
                AddressFamily::Netlink,
                SockType::Raw,
                SockFlag::SOCK_CLOEXEC,
                SockProtocol::NetlinkGeneric,
            )?;
            bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
            // The kernel answers at once; never hang on it.
            setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(1, 0))?;
            let mut this = Self {
                fd,
                family: CTRL,
                seq: 0,
            };
            let name = [name.as_bytes(), &[0]].concat();
            let answer = this.request(CTRL_GET_FAMILY, false, &[(CTRL_ATTR_FAMILY_NAME, &name)])?;
            this.family = answer
                .iter()
                .find_map(|m| attr(m, CTRL_ATTR_FAMILY_ID)?.try_into().ok())
                .map(u16::from_ne_bytes)
                .ok_or(io::ErrorKind::NotFound)?;
            Ok(this)
        }

        /// The attributes of every message of the answer.
        pub(super) fn request(
            &mut self,
            command: u8,
            dump: bool,
            attrs: &[(u16, &[u8])],
        ) -> io::Result<Vec<Vec<u8>>> {
            self.seq = self.seq.wrapping_add(1);
            let flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { 0 };
            let message = encode(self.family, flags, self.seq, command, attrs);
            send(self.fd.as_raw_fd(), &message, MsgFlags::empty())?;
            let mut buf = vec![0u8; BUFFER];
            let mut out = Vec::new();
            loop {
                let n = recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty())?;
                if decode(buf.get(..n).unwrap_or_default(), self.seq, &mut out)? {
                    return Ok(out);
                }
            }
        }
    }

    pub(super) fn encode(
        family: u16,
        flags: u16,
        seq: u32,
        command: u8,
        attrs: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 4];
        out.extend(family.to_ne_bytes());
        out.extend(flags.to_ne_bytes());
        out.extend(seq.to_ne_bytes());
        out.extend([0; 4]); // The kernel fills in our port.
        out.extend([command, 1, 0, 0]);
        for (kind, data) in attrs {
            // Ours are a few bytes long.
            let len = u16::try_from(data.len() + 4).unwrap_or(u16::MAX);
            out.extend(len.to_ne_bytes());
            out.extend(kind.to_ne_bytes());
            out.extend(*data);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        let len = u32::try_from(out.len()).unwrap_or(u32::MAX);
        out.splice(..4, len.to_ne_bytes());
        out
    }

    /// Adds the attributes of the messages in `data` to `out`; true once the
    /// answer to `seq` is complete.
    pub(super) fn decode(mut data: &[u8], seq: u32, out: &mut Vec<Vec<u8>>) -> io::Result<bool> {
        while !data.is_empty() {
            let bad = || io::Error::from(io::ErrorKind::InvalidData);
            let len = u32_at(data, 0).ok_or_else(bad)? as usize;
            let message = data.get(..len).filter(|m| m.len() >= HEADER);
            let message = message.ok_or_else(bad)?;
            data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
            if u32_at(message, 8) != Some(seq) {
                continue;
            }
            let body = message.get(HEADER..).unwrap_or_default();
            match u16_at(message, 4) {
                Some(NLMSG_DONE) => return Ok(true),
                Some(NLMSG_ERROR) => {
                    let code = u32_at(body, 0).ok_or_else(bad)?.cast_signed();
                    return if code == 0 {
                        Ok(true)
                    } else {
                        Err(io::Error::from_raw_os_error(code.saturating_neg()))
                    };
                }
                _ => out.push(body.get(GENERIC_HEADER..).unwrap_or_default().to_vec()),
            }
            if u16_at(message, 6).is_some_and(|f| f & NLM_F_MULTI == 0) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The attribute `kind` of a message.
    pub(super) fn attr(mut data: &[u8], kind: u16) -> Option<&[u8]> {
        loop {
            let len = usize::from(u16_at(data, 0)?);
            // The two highest bits are flags.
            let found = u16_at(data, 2)? & 0x3fff;
            let value = data.get(4..len)?;
            if found == kind {
                return Some(value);
            }
            data = data.get(len.next_multiple_of(4)..)?;
        }
    }

    fn u16_at(data: &[u8], at: usize) -> Option<u16> {
        let raw = data.get(at..at.checked_add(2)?)?;
        raw.try_into().ok().map(u16::from_ne_bytes)
    }

    fn u32_at(data: &[u8], at: usize) -> Option<u32> {
        let raw = data.get(at..at.checked_add(4)?)?;
        raw.try_into().ok().map(u32::from_ne_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::netlink::{attr, decode, encode, ATTR_IFINDEX, ATTR_SSID};
    use super::*;

    const V4: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
alpha-gui\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
    const V6: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003    wwan0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";

    #[test]
    fn the_default_route_with_the_lowest_metric_comes_first() {
        assert_eq!(default_interfaces(V4, V6), ["eth0", "wlan0", "wwan0"]);
        assert!(default_interfaces("", "garbage\n\n00").is_empty());
    }

    #[test]
    fn interfaces_are_told_apart() {
        let root = std::env::temp_dir().join(format!("alpha-net-{}", std::process::id()));
        let make = |name: &str, link: &str, extra: &str, text: &str| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).expect("dir");
            fs::write(dir.join("type"), format!("{link}\n")).expect("type");
            fs::write(dir.join(extra), text).expect("file");
            kind(&dir)
        };
        assert_eq!(make("eth0", "1", "uevent", "INTERFACE=eth0\n"), Kind::Wired);
        assert_eq!(make("wlan0", "1", "phy80211", ""), Kind::Wifi);
        assert_eq!(make("tap0", "1", "tun_flags", "0x1002\n"), Kind::Tunnel);
        assert_eq!(make("wg0", "65534", "uevent", ""), Kind::Tunnel);
        assert_eq!(
            make("wwan0", "1", "uevent", "DEVTYPE=wwan\n"),
            Kind::Unknown
        );
        assert_eq!(make("ppp0", "512", "uevent", ""), Kind::Unknown);
        fs::remove_dir_all(&root).expect("clean up");
    }

    #[test]
    fn names_and_addresses() {
        assert_eq!(ssid_text("Кафе".as_bytes()).as_deref(), Some("Кафе"));
        assert_eq!(ssid_text(b""), None);
        assert_eq!(ssid_text(&[0xff, 0xfe]), None);
        let mac = mac_text(&[0xaa, 0, 1, 2, 3, 0xff]);
        assert_eq!(mac.as_deref(), Some("aa:00:01:02:03:ff"));
        assert_eq!(mac_text(&[1, 2]), None);
    }

    /// The layout of requests and answers is the same.
    #[test]
    fn messages_of_the_kernel() {
        let seven = 7u32.to_ne_bytes();
        let one = encode(
            0x1c,
            0,
            5,
            7,
            &[(ATTR_IFINDEX, &seven), (ATTR_SSID, b"Home!")],
        );
        let mut out = Vec::new();
        assert!(decode(&one, 5, &mut out).expect("valid"));
        assert_eq!(attr(&out[0], ATTR_SSID), Some(&b"Home!"[..]));
        assert_eq!(attr(&out[0], ATTR_IFINDEX), Some(&seven[..]));
        assert_eq!(attr(&out[0], 99), None);
        // A late answer to an earlier request does not count.
        out.clear();
        assert!(!decode(&one, 6, &mut out).expect("valid"));
        assert!(out.is_empty());
        // A dump goes on until its end.
        let part = encode(0x1c, 2, 5, 7, &[]);
        assert!(!decode(&part, 5, &mut out).expect("valid"));
        let end = encode(3, 2, 5, 0, &[]);
        assert!(decode(&[part, end].concat(), 5, &mut out).expect("valid"));
        // ENODEV instead of an answer.
        let mut refusal = encode(2, 0, 5, 0, &[]);
        refusal.splice(16..20, (-19i32).to_ne_bytes());
        let err = decode(&refusal, 5, &mut out).expect_err("refused");
        assert_eq!(err.raw_os_error(), Some(19));
    }

    #[test]
    fn negative_cut_messages() {
        let whole = encode(0x1c, 0, 5, 7, &[(ATTR_SSID, b"Home")]);
        for len in 1..whole.len() {
            let cut = &whole[..len];
            assert!(decode(cut, 5, &mut Vec::new()).is_err(), "{len}");
        }
        for len in 0..12 {
            assert_eq!(attr(&whole[20..20 + len.min(7)], ATTR_SSID), None);
        }
        // Lengths that lead nowhere must not loop or panic.
        assert!(decode(&[0; 64], 0, &mut Vec::new()).is_err());
        assert_eq!(attr(&[0; 64], ATTR_SSID), None);
    }

    /// Whatever this computer has, reading it works.
    #[test]
    fn the_real_network_can_be_read() {
        current().expect("network");
    }
}
