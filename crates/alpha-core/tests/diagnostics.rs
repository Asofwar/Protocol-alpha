//! Formatting public events must not copy packet bytes into diagnostics.

use std::fmt::Debug;
use std::time::Duration;

use alpha_core::constants::{INIT2_CHUNK_LEN, INIT_LEN, RESP2_CHUNK_LEN, RESP_LEN};
use alpha_core::{Action, PeerAddr, PeerId, UnwrappedHandshake};

fn check_hidden<T: Debug>(variant: &str, make: impl Fn(u8) -> T) {
    let a = make(13);
    let b = make(241);
    for (left, right) in [
        (format!("{a:?}"), format!("{b:?}")),
        (format!("{a:#?}"), format!("{b:#?}")),
    ] {
        assert!(left.starts_with(variant));
        assert!(left == right, "{variant} exposed packet contents");
    }
}

#[test]
fn diagnostics_hide_packet_bytes() {
    check_hidden("DeliverIpPacket", |byte| Action::DeliverIpPacket {
        peer_id: PeerId(2),
        bytes: vec![byte; 128],
    });
    check_hidden("SendDatagram", |byte| Action::SendDatagram {
        addr: PeerAddr::Udp(([192, 0, 2, 1], 443).into()),
        bytes: vec![byte; 64],
    });
    let tick = Action::ScheduleTick {
        at: Duration::from_secs(1),
    };
    assert!(format!("{tick:?}").contains("1s"));
}

#[test]
fn diagnostics_hide_handshake_bytes() {
    check_hidden("Init", |byte| {
        UnwrappedHandshake::Init(Box::new([byte; INIT_LEN]))
    });
    check_hidden("Resp", |byte| {
        UnwrappedHandshake::Resp(Box::new([byte; RESP_LEN]))
    });
    for second in [false, true] {
        check_hidden("Init2Part", |byte| UnwrappedHandshake::Init2Part {
            msg_id: 1,
            second,
            chunk: Box::new([byte; INIT2_CHUNK_LEN]),
        });
        check_hidden("Resp2Part", |byte| UnwrappedHandshake::Resp2Part {
            msg_id: 1,
            second,
            chunk: Box::new([byte; RESP2_CHUNK_LEN]),
        });
    }
}
