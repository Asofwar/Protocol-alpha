//! From a profile to a tunnel setup, for the runner of the service
//! (`ROADMAP.md` T-20.4).
//!
//! The runner itself creates the TUN device and routes, so it lives in the
//! `alpha` binary next to `alpha up`; this part needs no privileges and is
//! tested here.

use std::net::IpAddr;

use zeroize::Zeroizing;

use crate::client::{ClientError, TunnelSetup};
use crate::config::Config;
use crate::profile::Profile;

/// Name of the tunnel interface of the service (the Wintun adapter on
/// Windows; on macOS it only names the tunnel in logs, the kernel picks the
/// utun unit). Differs from the `alpha0` of `alpha up`, so both can run.
pub const INTERFACE_NAME: &str = "alpha-gui";

/// A parsed profile, ready for the platform runner.
pub struct LoadedProfile {
    /// The profile as a client config: addresses and routes. Its key file
    /// paths are placeholders; the keys are in `setup` already.
    pub config: Config,
    /// Keys, peers and the resolved HTTPS server for the client loop.
    pub setup: TunnelSetup,
    /// DNS servers for the tunnel interface.
    pub dns: Vec<IpAddr>,
}

/// Parses a profile (TOML with inline keys, `crate::profile`) and builds
/// its tunnel setup. Resolves the HTTPS server name, so it may block.
///
/// The text is not copied: the keys go from `profile` straight into
/// zeroizing buffers. Errors name fields, never keys (`CLAUDE.md` §6.6).
pub fn load_profile(profile: &Zeroizing<Vec<u8>>) -> Result<LoadedProfile, ClientError> {
    let text = std::str::from_utf8(profile).map_err(|_| "the profile is not UTF-8 text")?;
    let profile = Profile::from_toml(text)?;
    let config = profile.to_config()?;
    // With ML-KEM keys in the profile the handshake is v0.2, without them
    // v0.1 (`SPEC.md` §4.7).
    let setup = TunnelSetup::from_config_with_pq(
        &config,
        profile.static_key(),
        profile.pq_static_key(),
        vec![profile.psk()],
    )?;
    Ok(LoadedProfile {
        config,
        setup,
        dns: profile.view().dns.clone(),
    })
}

#[cfg(test)]
mod tests {
    use alpha_core::endpoint::EndpointRole;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    use super::*;
    use crate::profile::public_key_of;

    /// Test-only keys (`CLAUDE.md` §6.11).
    const DEVICE_KEY: [u8; 32] = [0x41; 32];
    const SERVER_KEY: [u8; 32] = [0x42; 32];
    const TEST_PSK: [u8; 32] = [0x43; 32];

    fn profile(extra_interface: &str) -> Zeroizing<Vec<u8>> {
        let text = format!(
            "[interface]\nprivate_key = \"{}\"\naddress = [\"10.77.0.2/32\"]\n{extra_interface}\n\
             [[peer]]\npublic_key = \"{}\"\npsk = \"{}\"\nendpoint = \"203.0.113.10:51820\"\n\
             allowed_ips = [\"0.0.0.0/0\"]\n",
            STANDARD.encode(DEVICE_KEY),
            public_key_of(&SERVER_KEY).expect("key"),
            STANDARD.encode(TEST_PSK),
        );
        Zeroizing::new(text.into_bytes())
    }

    #[test]
    fn profile_becomes_a_client_setup_with_its_dns() {
        let loaded = load_profile(&profile("dns = [\"1.1.1.1\", \"2606:4700:4700::1111\"]"))
            .expect("valid profile");
        assert_eq!(loaded.setup.role(), EndpointRole::Initiator);
        assert_eq!(
            loaded.setup.server_addrs(),
            ["203.0.113.10".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(loaded.config.interface.address.len(), 1);
        assert_eq!(
            loaded.dns,
            [
                "1.1.1.1".parse::<IpAddr>().expect("ip"),
                "2606:4700:4700::1111".parse().expect("ip"),
            ]
        );
    }

    #[test]
    fn profile_with_ml_kem_keys_sets_up_the_post_quantum_handshake() {
        // Test-only ML-KEM seeds (`CLAUDE.md` §6.11).
        let device_pq = [0x44u8; 64];
        let server_pq = [0x45u8; 64];
        let text = format!(
            "[interface]\nprivate_key = \"{}\"\npq_private_key = \"{}\"\n\
             address = [\"10.77.0.2/32\"]\n\
             [[peer]]\npublic_key = \"{}\"\npq_public_key = \"{}\"\n\
             endpoint = \"203.0.113.10:51820\"\nallowed_ips = [\"0.0.0.0/0\"]\n",
            STANDARD.encode(DEVICE_KEY),
            STANDARD.encode(device_pq),
            public_key_of(&SERVER_KEY).expect("key"),
            crate::profile::pq_public_key_of(&server_pq).expect("pq key"),
        );
        let loaded = load_profile(&Zeroizing::new(text.into_bytes())).expect("valid PQ profile");
        assert_eq!(loaded.setup.role(), EndpointRole::Initiator);
    }

    #[test]
    fn profile_without_dns_has_none() {
        let loaded = load_profile(&profile("")).expect("valid profile");
        assert!(loaded.dns.is_empty());
    }

    #[test]
    fn negative_bad_profiles_fail_without_showing_keys() {
        let key = STANDARD.encode(DEVICE_KEY);
        let not_utf8 = Zeroizing::new(vec![0xff, 0xfe, 0x00]);
        let garbage = Zeroizing::new(b"not a profile".to_vec());
        // The key in a field that does not exist: the parser error must not
        // quote it back.
        let misplaced = profile(&format!("secret = \"{key}\""));
        for bad in [not_utf8, garbage, misplaced] {
            let Err(err) = load_profile(&bad) else {
                panic!("accepted a bad profile");
            };
            assert!(!err.to_string().contains(&key), "{err}");
        }
    }
}
