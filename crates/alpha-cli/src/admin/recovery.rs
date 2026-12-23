//! Offline validation of the installer's own configuration. Reject paths
//! outside the snapshot before asking the normal key and TLS loaders to read.
use super::{
    agent, certificate, directory,
    node::{self, Node, Role},
    observation::RESERVE,
    read_json, Result, ROOT,
};
use alpha_cli::{config, keys};
use std::{fs, path::Path};
use zeroize::Zeroizing;

fn require(ok: bool) -> Result<()> {
    if !ok {
        return Err("inconsistent archive".into());
    }
    Ok(())
}

fn tunnel(
    dir: &Path,
    file: &str,
    stem: &str,
    port: Option<u16>,
    node: &Node,
    hop: u8,
) -> Result<()> {
    let local = if dir.ends_with("reserve") {
        Path::new(ROOT).join("reserve")
    } else {
        Path::new(ROOT).to_owned()
    };
    let mut cfg = config::parse_and_validate_config(&fs::read_to_string(dir.join(file))?)?;
    let key = format!("{stem}.key");
    let pq = format!("{stem}.pq");
    require(
        cfg.interface.private_key_file == local.join(&key)
            && cfg.interface.pq_private_key_file == Some(local.join(&pq))
            && cfg.interface.listen_port == port,
    )?;
    cfg.interface.private_key_file = dir.join(key);
    cfg.interface.pq_private_key_file = Some(dir.join(pq));
    if stem != "pa-users" {
        require(cfg.peers.len() == 1)?;
        let peer = &cfg.peers[0];
        let (address, routes) = if stem == "pa-down" {
            require(peer.endpoint.is_none() && peer.https_endpoint.is_none())?;
            (
                format!("10.253.{hop}.1/30"),
                vec![String::from("0.0.0.0/0"), String::from("::/0")],
            )
        } else {
            require(peer.endpoint.is_some() != peer.https_endpoint.is_some())?;
            (
                format!("10.253.{hop}.2/32"),
                vec![
                    node.pool.to_string(),
                    node.subnet6(),
                    format!("10.253.{hop}.1/32"),
                ],
            )
        };
        require(
            cfg.interface.address.len() == 1
                && cfg.interface.address[0].to_string() == address
                && peer.allowed_ips.iter().map(ToString::to_string).eq(routes),
        )?;
    }
    for peer in &mut cfg.peers {
        require(peer.psk_file.is_none())?;
        if let Some(ca) = &mut peer.https_ca_file {
            require(stem == "pa-up" && *ca == local.join("upstream.pem"))?;
            *ca = dir.join("upstream.pem");
        }
        if let Some(ep) = &peer.https_endpoint {
            require(
                stem == "pa-up"
                    && peer.https_ca_file.is_some()
                    && ep.host.parse::<std::net::IpAddr>().is_ok(),
            )?;
        }
    }
    if stem == "pa-users" {
        // Settings are compared with the generated ones. The certificate is
        // not in the copy, the node gets a new one.
        cfg.https = None;
    }
    if let Some(tls) = &mut cfg.https {
        require(
            stem == "pa-down"
                && tls.site_dir.is_none()
                && tls.cert_file == local.join("link.pem")
                && tls.key_file == local.join("link.key")
                && tls.listen.map(|v| v.port()) == port,
        )?;
        tls.cert_file = dir.join("link.pem");
        tls.key_file = dir.join("link.key");
    }
    config::check_config_files(&cfg)?;
    Ok(())
}

// Only the exact two generated sets can be interpolated into nft input.
// No rule, expression, arbitrary directive or include is accepted.
fn direct(text: &str) -> Result<()> {
    let mut networks = String::new();
    for line in text.lines().filter_map(|l| l.strip_prefix("elements = { ")) {
        let body = line.strip_suffix(" }").ok_or("invalid set")?;
        networks.push_str(&body.replace(", ", "\n"));
        networks.push('\n');
    }
    let expected = if networks.is_empty() {
        node::sets(&[], &[])
    } else {
        node::prefixes(networks.as_bytes())?
    };
    require(expected == text)
}

pub(super) fn check(dir: &Path) -> Result<()> {
    let node: Node = read_json(&dir.join("node.json"))?;
    let text = |name: &str| fs::read_to_string(dir.join(name));
    let exists = |name: &str| dir.join(name).is_file();
    let version = text("version")?;
    require(version.trim().len() == 40 && version.trim().bytes().all(|b| b.is_ascii_hexdigit()))?;
    require(
        node::valid_pool(node.pool)
            && node::valid_address(&node.domain)
            && node.role.users() == node.endpoint.is_some()
            && node.role.downstream() == node.next.is_some()
            && node
                .endpoint
                .into_iter()
                .chain(node.next)
                .all(node::endpoint_ok),
    )?;
    let network = text("network")?;
    let fields = network.split_whitespace().collect::<Vec<_>>();
    let [role, pool, v6, index, udp, tcp] = fields.as_slice() else {
        return Err("invalid network".into());
    };
    let prev: u8 = index.parse()?;
    let mode = match node.role {
        Role::Server => "server",
        Role::Entry => "entry",
        Role::Exit => "exit",
        Role::Relay => "relay",
    };
    let port = node.next.map_or(0, |n| n.port());
    let (udp, tcp) = (udp.parse::<u16>()?, tcp.parse::<u16>()?);
    require(
        *role == mode
            && *pool == node.pool.to_string()
            && *v6 == node.subnet6()
            && prev <= RESERVE
            && (prev == 0) == node.role.users()
            && (prev < 8 || node.role == Role::Exit)
            && if exists("link.pem") {
                port != 0 && ((udp == port && tcp == 0) || (udp == 0 && tcp == port))
            } else {
                udp == 0 && tcp == 0
            },
    )?;
    // Shell arithmetic must only receive canonical decimal values.
    require(
        network
            == format!(
                "{mode} {} {} {prev} {udp} {tcp}\n",
                node.pool,
                node.subnet6()
            ),
    )?;
    direct(&text("direct.nft")?)?;
    let probe = text("probe")?;
    if probe.trim() != "off" {
        let (family, host) = probe.trim().split_once(' ').ok_or("probe")?;
        require(
            matches!(family, "v4" | "v6" | "both") && !host.is_empty() && node::valid_domain(host),
        )?;
    }
    let mut services = vec!["alpha-network"];
    require(
        exists("pa-down.toml") == node.next.is_some()
            && exists("pa-up.toml") == (prev > 0)
            && exists("pa-users.toml") == node.role.users()
            && exists("clients.json") == node.role.users()
            && exists("domain") == node.role.users()
            && exists("Caddyfile") != node.domain.is_empty()
            && node.server.is_some() == node.role.users(),
    )?;
    if node.next.is_some() {
        tunnel(dir, "pa-down.toml", "pa-down", Some(port), &node, prev + 1)?;
        services.extend(["alpha-managed@pa-down", "alpha-echo"]);
    }
    let reserve = exists("reserve/port");
    if reserve {
        let data = text("reserve/port")?;
        let backup = data.trim().parse::<u16>()?;
        require(
            node.role == Role::Entry
                && backup >= 1024
                && backup != port
                && data == format!("{backup}\n"),
        )?;
        tunnel(
            &dir.join("reserve"),
            "pa-down.toml",
            "pa-down",
            Some(backup),
            &node,
            RESERVE,
        )?;
        services.push("alpha-managed@pa-spare");
    }
    if exists("exit") {
        require(reserve && matches!(text("exit")?.trim(), "auto" | "reserve" | "primary"))?;
    }
    if prev > 0 {
        tunnel(dir, "pa-up.toml", "pa-up", None, &node, prev)?;
        for file in ["pa-up-tcp.toml", "pa-up-udp.toml"] {
            if exists(file) {
                tunnel(dir, file, "pa-up", None, &node, prev)?;
            }
        }
        services.push("alpha-managed@pa-up");
    }
    if let Some(ep) = node.endpoint {
        let public = node.server.as_ref().ok_or("missing server key")?;
        let key = Zeroizing::new(text("pa-users.key")?);
        let pq = Zeroizing::new(text("pa-users.pq")?);
        require(
            keys::derive_public_key_b64(key.trim())? == public.key
                && keys::derive_pq_public_key_b64(pq.trim())? == public.pq
                && text("domain")? == node.domain,
        )?;
        super::metrics::check(dir)?;
        agent::check_registry(dir, &node)?;
        tunnel(dir, "pa-users.toml", "pa-users", Some(ep.port()), &node, 0)?;
        directory::read(dir)?;
        if node::split_address(&node.domain).1.is_some() {
            services.push(certificate::SERVICE);
        }
        services.extend(["alpha-managed@pa-users", "alpha-agent", "alpha-web"]);
    }
    if !node.domain.is_empty() {
        require(node.role.users() && text("Caddyfile")? == node::caddyfile(&node.domain))?;
        services.push("alpha-tls");
    }
    if exists("delegated") {
        require(prev > 0 && prev < RESERVE)?;
        services.push("alpha-links");
    }
    services.push("alpha-observer");
    if reserve {
        services.push("alpha-exit");
    }
    require(text("services")? == format!("{}\n", services.join("\n")))?;
    Ok(())
}

/// Exchange whole directories. A reset between stop and start must always
/// leave exactly one bootable configuration in the live path.
#[cfg(target_env = "gnu")]
pub(super) fn swap(live: &Path, staged: &Path) -> Result<()> {
    use nix::fcntl::{renameat2, RenameFlags};
    let parent = live.parent().ok_or("missing parent")?;
    let dir = staged.parent().ok_or("missing stage")?;
    require(
        dir.parent() == Some(parent)
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with(".alpha-restore."))
            && staged.ends_with("copy")
            && [dir, live, staged]
                .iter()
                .all(|p| p.is_dir() && !p.is_symlink()),
    )?;
    // The caller deletes the old tree after this. Without a sync a power cut
    // could leave the new one with empty files.
    sync_tree(staged)?;
    let root = fs::File::open(parent)?;
    let work = fs::File::open(dir)?;
    renameat2(
        &root,
        live.file_name().ok_or("missing live root")?,
        &work,
        "copy",
        RenameFlags::RENAME_EXCHANGE,
    )?;
    root.sync_all()?;
    work.sync_all()?;
    Ok(())
}

/// Writes a tree of files and directories through to the disk.
#[cfg(target_env = "gnu")]
fn sync_tree(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            fs::File::open(entry.path())?.sync_all()?;
        }
    }
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_recovers_server_but_not_changed_registry_or_units() {
        let tmp = super::super::tests::Temp::new();
        let dir = &tmp.0;
        node::create(dir, node::sample(Role::Server), &[][..]).unwrap();
        let users = dir.join("pa-users.toml");
        let expected = fs::read_to_string(&users)
            .unwrap()
            .replace(&dir.display().to_string(), ROOT);
        fs::write(&users, &expected).unwrap();
        fs::write(dir.join("version"), "1".repeat(40)).unwrap();
        let services =
            "alpha-network\nalpha-managed@pa-users\nalpha-agent\nalpha-web\nalpha-observer\n";
        fs::write(dir.join("services"), services).unwrap();
        check(dir).unwrap();
        for (name, bytes) in [
            ("services", format!("{services}ssh\n")),
            (
                "network",
                "server 10.84.0.0/24 fd84::/64 0 0 0\n".to_string(),
            ),
            ("pa-users.toml", expected.replace("1380", "1300")),
            ("pa-users.key", keys::generate_private_key_b64().to_string()),
            ("clients.json", "{}".into()),
        ] {
            let path = dir.join(name);
            let saved = fs::read(&path).unwrap();
            fs::write(&path, bytes).unwrap();
            assert!(check(dir).is_err(), "accepted altered {name}");
            fs::write(&path, saved).unwrap();
        }
        check(dir).unwrap();
    }

    #[test]
    fn archive_recovers_a_node_with_the_panel_on_its_own_port() {
        let tmp = super::super::tests::Temp::new();
        let dir = &tmp.0;
        let mut opts = node::sample(Role::Server);
        opts.domain = "panel.example.org".into();
        node::create(dir, opts, &[][..]).unwrap();
        fs::write(dir.join("version"), "1".repeat(40)).unwrap();
        fs::write(
            dir.join("services"),
            "alpha-network\nalpha-managed@pa-users\nalpha-agent\nalpha-web\nalpha-tls\nalpha-observer\n",
        )
        .unwrap();
        let live = || {
            let users = dir.join("pa-users.toml");
            let text = fs::read_to_string(&users).unwrap();
            fs::write(&users, text.replace(&dir.display().to_string(), ROOT)).unwrap();
        };
        live();
        check(dir).unwrap();
        // The certificate is not in the copy: Caddy gets a new one.
        node::move_panel(dir, Some(8443)).unwrap();
        live();
        check(dir).unwrap();
        for (name, from, to) in [
            ("pa-users.toml", "[::]:443", "[::]:444"),
            ("pa-users.toml", "site.pem", "other.pem"),
            ("Caddyfile", "https_port 8443", "https_port 8444"),
            ("domain", ":8443", ""),
            ("services", "alpha-certificate\n", ""),
        ] {
            let path = dir.join(name);
            let saved = fs::read_to_string(&path).unwrap();
            assert!(saved.contains(from));
            fs::write(&path, saved.replace(from, to)).unwrap();
            assert!(check(dir).is_err(), "accepted altered {name}");
            fs::write(&path, saved).unwrap();
        }
        check(dir).unwrap();
    }

    #[test]
    #[cfg(target_env = "gnu")]
    fn swap_is_reversible_and_scoped() {
        let tmp = super::super::tests::Temp::new();
        let live = tmp.0.join("alpha-console");
        let copy = tmp.0.join(".alpha-restore.test/copy");
        fs::create_dir(&live).unwrap();
        fs::create_dir_all(&copy).unwrap();
        fs::write(live.join("original"), "old").unwrap();
        fs::write(copy.join("replacement"), "new").unwrap();
        assert!(swap(&live, &tmp.0).is_err());
        swap(&live, &copy).unwrap();
        assert!(live.join("replacement").exists() && copy.join("original").exists());
        swap(&live, &copy).unwrap();
        assert!(live.join("original").exists() && copy.join("replacement").exists());
    }

    #[test]
    fn only_the_generated_prefix_sets_are_restorable() {
        let text = node::prefixes(&b"192.0.2.0/24\n2001:db8::/48\n"[..]).unwrap();
        direct(&text).unwrap();
        assert!(direct(&(text.clone() + "# extra input\n")).is_err());
        assert!(direct(&text.replace("direct4", "other")).is_err());
        assert!(direct(&text.replace("192.0.2.0/24", "0.0.0.0/0")).is_err());
        direct(&node::sets(&[], &[])).unwrap();
    }
}
