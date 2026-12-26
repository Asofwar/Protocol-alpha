use super::*;
use windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX;
use windows::Win32::Networking::WinSock::SOCKADDR_INET;

fn route(index: u32, metric: u32) -> MIB_IPFORWARD_ROW2 {
    MIB_IPFORWARD_ROW2 {
        InterfaceIndex: index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: SOCKADDR_INET { si_family: AF_INET },
            PrefixLength: 0,
        },
        Metric: metric,
        ValidLifetime: u32::MAX,
        ..Default::default()
    }
}

#[test]
fn combine_metrics_per_family_then_fall_back_to_ipv6() {
    let mut v6 = route(3, 0);
    v6.DestinationPrefix.Prefix.si_family = AF_INET6;
    let wireless = Link::Wifi(GUID::from_u128(1));
    let entries = [route(1, 5), route(2, 12), v6];
    let details = |r: &MIB_IPFORWARD_ROW2, _| {
        Ok(Some(match r.InterfaceIndex {
            1 => (Link::Ethernet, 32),
            2 => (wireless, 1),
            _ => (Link::Ethernet, 0),
        }))
    };
    assert_eq!(choose(&entries, details).unwrap(), Some(wireless));
    assert_eq!(choose(&[v6], details).unwrap(), Some(Link::Ethernet));
}

#[test]
fn ignore_non_defaults_expired_routes_and_tunnels() {
    let mut specific = route(1, 0);
    specific.DestinationPrefix.PrefixLength = 1;
    let mut expired = route(2, 0);
    expired.ValidLifetime = 0;
    let mut local = route(3, 0);
    local.Loopback = true;
    let routes = [specific, expired, local, route(4, 0)];
    assert_eq!(
        choose(&routes, |route, _| {
            assert_eq!(route.InterfaceIndex, 4);
            Ok(None)
        })
        .unwrap(),
        None
    );
    assert_eq!(
        choose(&[route(1, 0), route(2, 3)], |row, _| Ok((row
            .InterfaceIndex
            == 2)
            .then_some((Link::Ethernet, 1))))
        .unwrap(),
        Some(Link::Ethernet)
    );
}

#[test]
fn ambiguous_best_route_never_selects_a_trusted_network() {
    let details = |_: &MIB_IPFORWARD_ROW2, _| Ok(Some((Link::Ethernet, 2)));
    let a = route(1, u32::MAX);
    let b = route(2, u32::MAX);
    assert_eq!(choose(&[a, b], details).unwrap(), Some(Link::Unknown));
    assert_eq!(choose(&[a, a], details).unwrap(), Some(Link::Ethernet));
    assert_eq!(
        choose(&[a, b, route(3, 3)], details).unwrap(),
        Some(Link::Ethernet)
    );
}

#[test]
fn immortal_routes_are_not_expired() {
    let mut persistent = route(1, 2);
    persistent.ValidLifetime = 0;
    persistent.Immortal = true;
    assert_eq!(
        choose(&[persistent], |_, _| Ok(Some((Link::Ethernet, 0)))).unwrap(),
        Some(Link::Ethernet)
    );
}

#[test]
fn failed_lookup_is_not_a_disconnection() {
    let err = choose(&[route(1, 0)], |_, _| Err(io::ErrorKind::NotFound.into()));
    assert_eq!(err.unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn only_a_live_wired_adapter_counts_as_ethernet() {
    let mut nic = MIB_IF_ROW2 {
        OperStatus: IfOperStatusUp,
        Type: IF_TYPE_ETHERNET_CSMACD,
        InterfaceGuid: GUID::from_u128(35),
        ..Default::default()
    };
    nic.InterfaceAndOperStatusFlags._bitfield = 1;
    assert_eq!(kind(&nic), Some(Link::Ethernet));
    nic.PhysicalMediumType = NdisPhysicalMediumWirelessWan;
    assert_eq!(kind(&nic), Some(Link::Unknown));
    nic.PhysicalMediumType = NdisPhysicalMediumNative802_11;
    assert_eq!(kind(&nic), Some(Link::Wifi(nic.InterfaceGuid)));
    nic.MediaType = NdisMediumIP;
    assert_eq!(kind(&nic), None);
    nic.MediaType = Default::default();
    nic.Type = IF_TYPE_TUNNEL;
    assert_eq!(kind(&nic), None);
    nic.Type = IF_TYPE_IEEE80211;
    nic.OperStatus = Default::default();
    assert_eq!(kind(&nic), None);
}

#[test]
fn unavailable_name_never_reuses_another_connection() {
    let id = GUID::from_u128(7);
    let wifi = Link::Wifi(id);
    let unknown = Network::Wifi {
        ssid: None,
        bssid: None,
    };
    assert_eq!(wifi.network(|_| None), unknown);
    assert_eq!(Link::Unknown.network(|_| panic!("not wireless")), unknown);
    assert_eq!(
        Link::Ethernet.network(|_| panic!("not wireless")),
        Network::Ethernet
    );
    assert_eq!(
        wifi.network(|selected| {
            assert_eq!(selected, id);
            Some(" Café ".into())
        }),
        Network::Wifi {
            ssid: Some(" Café ".into()),
            bssid: None
        }
    );
}

#[test]
fn keep_exact_names_and_reject_malformed_ones() {
    let name = " Дом 📶 ";
    assert_eq!(
        text(&name.encode_utf16().collect::<Vec<_>>()).as_deref(),
        Some(name)
    );
    for name in [&[][..], &[0], &[0xd800], &[0xfffd], &[65, 0, 66]] {
        assert!(text(name).is_none());
    }
}

// An earlier implementation kept the WinRT factory after the last
// blocking worker exited. On the next poll that could crash the service.
#[test]
fn wlan_reader_survives_worker_replacement() {
    for _ in 0..3 {
        let name = std::thread::spawn(|| connected_ssid(GUID::from_u128(u128::MAX)))
            .join()
            .unwrap();
        assert!(name.is_none());
    }
}
