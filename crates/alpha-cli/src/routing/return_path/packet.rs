//! Only unfragmented IPv4 TCP/UDP with an ordinary IP header can switch.
//! DNS, local networks and unsupported traffic stay on the primary route.

use super::{Ipv4Addr, Route};

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub(super) struct Flow {
    // The fifth component, the router address, is fixed for the entire table.
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    pub(super) tcp: bool,
}

pub(super) struct Sample {
    pub(super) flow: Flow,
    pub(super) syn: bool,
    pub(super) reset: bool,
    seq: u32,
    ack: Option<u32>,
    next: u32,
}

impl Sample {
    pub(super) fn parse(packet: &[u8], remote: Ipv4Addr, reply: bool) -> Option<Self> {
        let (ip, body) = packet.split_first_chunk::<20>()?;
        if !public(remote)
            || ip[0] != 0x45
            || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != packet.len()
            || !matches!(ip[6], 0 | 0x40)
            || ip[7] != 0
            || ip[8] <= 1
        {
            return None;
        }
        let [a, b, c, d] = *body.first_chunk::<4>()?;
        let (src, dst) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
        if matches!(src, 0 | 53 | 853) || matches!(dst, 0 | 53 | 853) {
            return None;
        }
        let sum: u32 = ip
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&word| u32::from(u16::from_be_bytes(word)))
            .sum();
        if !sum.is_multiple_of(0xffff) {
            return None;
        }

        let (local_port, remote_port) = if reply { (dst, src) } else { (src, dst) };
        let mut sample = Self {
            flow: Flow {
                remote,
                local_port,
                remote_port,
                tcp: ip[9] == 6,
            },
            syn: false,
            reset: false,
            seq: 0,
            ack: None,
            next: 0,
        };
        match ip[9] {
            17 => {
                let udp = body.first_chunk::<8>()?;
                if usize::from(u16::from_be_bytes([udp[4], udp[5]])) != body.len() {
                    return None;
                }
            }
            6 => {
                let tcp = body.first_chunk::<20>()?;
                let offset = usize::from(tcp[12] >> 4) * 4;
                if !(20..=body.len()).contains(&offset) {
                    return None;
                }
                let fin = tcp[13] & 1 != 0;
                sample.syn = tcp[13] & 2 != 0;
                sample.reset = tcp[13] & 4 != 0;
                let ack = tcp[13] & 16 != 0;
                if (sample.syn && (fin || sample.reset || ack != reply))
                    || (fin && sample.reset)
                    || (!sample.syn && !sample.reset && !ack)
                {
                    return None;
                }
                sample.seq = u32::from_be_bytes(tcp[4..8].try_into().ok()?);
                if ack {
                    sample.ack = Some(u32::from_be_bytes(tcp[8..12].try_into().ok()?));
                }
                // RFC 9293 §3.4: sequence numbers wrap; SYN and FIN each
                // consume one position in addition to the payload.
                sample.next = sample
                    .seq
                    .wrapping_add(u32::try_from(body.len() - offset).ok()?)
                    .wrapping_add(u32::from(sample.syn || fin));
            }
            _ => return None,
        }
        Some(sample)
    }

    pub(super) fn pending(&self) -> Route {
        if self.syn {
            // Fast Open: the remote may acknowledge just the SYN or also
            // the data it carried. The next SYN always resets both values.
            Route::Syn {
                bare: self.seq.wrapping_add(1),
                full: self.next,
            }
        } else if let Some(seq) = self.ack {
            Route::Resume {
                seq,
                ack: self.next,
            }
        } else {
            Route::Datagram
        }
    }

    pub(super) fn matches(&self, route: Route) -> bool {
        match route {
            Route::Datagram => !self.flow.tcp,
            Route::Syn { bare, full } => {
                (self.syn || self.reset) && (self.ack == Some(bare) || self.ack == Some(full))
            }
            Route::Resume { seq, ack } => !self.syn && (self.seq == seq || self.ack == Some(ack)),
            Route::Approved(_) => !self.syn,
        }
    }
}

// IPv4 special-purpose blocks, multicast and reserved address space.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [192, 175, 48, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
