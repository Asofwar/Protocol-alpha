//! Identify the default network behind a tunnel for the desktop rules (T-28.2).

use std::{io, ptr};
use windows::core::GUID;
use windows::Networking::Connectivity::{
    ConnectionProfile, INetworkInformationStatics, NetworkConnectivityLevel, NetworkInformation,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2Ex, GetIpForwardTable2, GetIpInterfaceEntry,
    MibIfEntryNormalWithoutStatistics, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, NdisMediumIP, NdisMediumTunnel, NdisPhysicalMediumNative802_11,
    NdisPhysicalMediumWirelessLan, NdisPhysicalMediumWirelessWan, TUNNEL_TYPE_NONE,
};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};

use crate::service::rules::Network;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Ethernet,
    Wifi(GUID),
    Unknown,
}

impl Link {
    fn network(self, read_ssid: impl FnOnce(GUID) -> Option<String>) -> Network {
        let ssid = match self {
            Link::Ethernet => return Network::Ethernet,
            Link::Wifi(id) => read_ssid(id),
            Link::Unknown => None,
        };
        Network::Wifi { ssid, bssid: None }
    }
}

/// Like the Linux reader: prefer IPv4, look through the tunnel, never
/// trust a wireless network whose name is unavailable. A failing OS
/// query must not trigger the rule for losing connectivity.
pub(super) fn current() -> io::Result<Option<Network>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: table is a writable out pointer, owned by us on success.
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    let Some(table) = ptr::NonNull::new(table) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let raw = table.as_ptr();
    // SAFETY: IP Helper allocated NumEntries consecutive route rows.
    // Table is a C flexible array. Don't borrow its one-element binding.
    let routes = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*raw).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*raw).NumEntries as usize,
        )
    };
    let best = choose(routes, interface);
    // SAFETY: no row escapes choose, and the table is freed once even on error.
    unsafe { FreeMibTable(raw.cast()) };
    Ok(best?.map(|link| link.network(connected_ssid)))
}

fn choose(
    routes: &[MIB_IPFORWARD_ROW2],
    mut lookup: impl FnMut(&MIB_IPFORWARD_ROW2, ADDRESS_FAMILY) -> io::Result<Option<(Link, u32)>>,
) -> io::Result<Option<Link>> {
    let mut best = None;
    for row in routes {
        if row.DestinationPrefix.PrefixLength != 0
            || row.Loopback
            || (!row.Immortal && row.ValidLifetime == 0)
        {
            continue;
        }
        // SAFETY: si_family is the common first field of SOCKADDR_INET.
        let family = unsafe { row.DestinationPrefix.Prefix.si_family };
        if !matches!(family, AF_INET | AF_INET6) {
            continue;
        }
        let Some((link, metric)) = lookup(row, family)? else {
            continue;
        };
        // MIB_IPFORWARD_ROW2.Metric is an offset, not the full metric.
        let rank = (
            family == AF_INET6,
            u64::from(metric) + u64::from(row.Metric),
        );
        match best {
            Some((old, id, _)) if rank == old && id != row.InterfaceIndex => {
                best = Some((rank, id, Link::Unknown));
            }
            Some((old, ..)) if rank >= old => {}
            _ => best = Some((rank, row.InterfaceIndex, link)),
        }
    }
    Ok(best.map(|(_, _, link)| link))
}

fn interface(row: &MIB_IPFORWARD_ROW2, family: ADDRESS_FAMILY) -> io::Result<Option<(Link, u32)>> {
    let mut nic = MIB_IF_ROW2 {
        InterfaceLuid: row.InterfaceLuid,
        ..Default::default()
    };
    // SAFETY: the LUID comes from this route and nic is writable.
    let status = unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut nic) };
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    let Some(link) = kind(&nic) else {
        return Ok(None);
    };
    let mut ip = MIB_IPINTERFACE_ROW {
        InterfaceLuid: row.InterfaceLuid,
        Family: family,
        ..Default::default()
    };
    // SAFETY: initialized with the route's address family and interface LUID.
    let status = unsafe { GetIpInterfaceEntry(&mut ip) };
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    Ok(ip.Connected.then_some((link, ip.Metric)))
}

fn kind(nic: &MIB_IF_ROW2) -> Option<Link> {
    if nic.OperStatus != IfOperStatusUp
        || matches!(nic.Type, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
        || nic.TunnelType != TUNNEL_TYPE_NONE
        || nic.MediaType == NdisMediumIP
        || nic.MediaType == NdisMediumTunnel
    {
        return None;
    }
    let medium = nic.PhysicalMediumType;
    if nic.Type == IF_TYPE_IEEE80211
        || medium == NdisPhysicalMediumWirelessLan
        || medium == NdisPhysicalMediumNative802_11
    {
        return Some(Link::Wifi(nic.InterfaceGuid));
    }
    // The SDK's first bit is HardwareInterface. A software adapter or
    // a mobile modem reporting an Ethernet frame type is not a cable.
    let hardware = nic.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
    if hardware && nic.Type == IF_TYPE_ETHERNET_CSMACD && medium != NdisPhysicalMediumWirelessWan {
        return Some(Link::Ethernet);
    }
    Some(Link::Unknown)
}

fn text(raw: &[u16]) -> Option<String> {
    let name = String::from_utf16(raw).ok()?;
    (!name.is_empty() && !name.contains(['\0', '\u{fffd}'])).then_some(name)
}

/// A blocking worker can be the last thread in the COM apartment.
/// GetConnectionProfiles on the projected class caches its factory
/// for the process, even across RoUninitialize. Keep this one local.
fn profiles() -> windows::core::Result<windows_collections::IVectorView<ConnectionProfile>> {
    use windows::core::{factory, Interface, Type};
    let api = factory::<NetworkInformation, INetworkInformationStatics>()?;
    let mut raw = ptr::null_mut();
    // SAFETY: WinRT returns an owned IVectorView<ConnectionProfile> on
    // success. Transfer it once, while the factory and apartment are live.
    unsafe {
        (api.vtable().GetConnectionProfiles)(api.as_raw(), &mut raw).ok()?;
        Type::from_abi(raw)
    }
}

/// GetConnectedSsid is the Windows API for the name alone. Don't scan
/// for access points or ask for a BSSID (requires precise location).
fn connected_ssid(id: GUID) -> Option<String> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: balance a successful RoInitialize on this thread,
            // including S_FALSE, after the WinRT objects have been released.
            unsafe { RoUninitialize() };
        }
    }
    // SAFETY: synchronous call on the service's blocking worker thread.
    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.ok()?;
    let _apartment = Apartment;
    let profiles = profiles().ok()?;
    let mut name = None;
    for i in 0..profiles.Size().ok()? {
        let profile = profiles.GetAt(i).ok()?;
        if !profile.IsWlanConnectionProfile().ok()?
            || profile.GetNetworkConnectivityLevel().ok()? == NetworkConnectivityLevel::None
            || profile.NetworkAdapter().ok()?.NetworkAdapterId().ok()? != id
        {
            continue;
        }
        if name.is_some() {
            return None;
        }
        let details = profile.WlanConnectionProfileDetails().ok()?;
        name = Some(text(&details.GetConnectedSsid().ok()?)?);
    }
    name
}

#[cfg(test)]
mod tests;
