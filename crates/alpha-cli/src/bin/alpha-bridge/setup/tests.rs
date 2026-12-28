use super::*;
use alpha_core::{PeerId, PqStaticKeyPair, StaticKeyPair};
use rand_core::OsRng;

fn leg() -> Leg {
    Leg {
        endpoint: EndpointConfig::new(EndpointRole::Responder, StaticKeyPair::generate(&mut OsRng)),
        peer: PeerConfig {
            public_key: StaticKeyPair::generate(&mut OsRng).public_bytes(),
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        },
        peer_pq: None,
    }
}

#[test]
fn key_separation_checks_values_across_files_and_roles() {
    let (a, mut b) = (leg(), leg());
    assert!(separate(&a, &b));
    b.peer.public_key = a.endpoint.local_static.public_bytes();
    assert!(!separate(&a, &b));
    b.peer.public_key = a.peer.public_key;
    assert!(!separate(&a, &b));
    let (mut a, mut b) = (leg(), leg());
    let (local, seed) = PqStaticKeyPair::generate(&mut OsRng);
    a.endpoint.local_pq = Some(local);
    b.endpoint.local_pq = Some(PqStaticKeyPair::from_seed(&seed));
    assert!(!separate(&a, &b));
}

#[test]
fn responder_retains_pq_requirement_and_starts_without_a_destination() {
    let mut entry = leg();
    let (local, _) = PqStaticKeyPair::generate(&mut OsRng);
    let (remote, _) = PqStaticKeyPair::generate(&mut OsRng);
    entry.endpoint.local_pq = Some(local);
    entry.peer_pq = Some(remote.public_key().clone());
    let responder = entry.into_endpoint();
    assert_eq!(responder.peer_count(), 1);
    assert_eq!(responder.peer_addr(PeerId(0)), None);
    assert_eq!(responder.peer_is_post_quantum(PeerId(0)), Some(true));
}
