#![no_main]

use libfuzzer_sys::fuzz_target;

#[cfg(unix)]
use alpha_android::egress::is_reply;

fuzz_target!(|packet: &[u8]| {
    #[cfg(unix)]
    {
        let local = std::net::Ipv4Addr::new(10, 0, 0, 2).into();
        let local6 = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).into();
        let a = is_reply(packet, local, 17332);
        let b = is_reply(packet, local6, 17332);
        assert!(!a || !b);
        assert!(!a || !is_reply(packet, local, 17333));
        assert!(!b || !is_reply(packet, local6, 17333));
    }
});
