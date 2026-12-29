"""Manage one Linux Alpha return path. No command text is read from state."""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path("/run/alpha-transit-41086")
STATE = ROOT / "state.json"
TABLE = "41086"
MARK = "0x10000000/0x10000000"


class Plan(NamedTuple):
    server: str
    client: str
    fast: str
    rp: Path
    steps: dict


def require(condition, reason):
    if not condition:
        raise SystemExit(f"alpha-transit: {reason}")


def run(command, text=None):
    return subprocess.run(command.split(), input=text, text=True, check=True, stdout=subprocess.PIPE).stdout


def ip(query):
    return json.loads(run(f"ip -4 -N -j {query}"))


def reserved():
    rules = [
        r for r in ip("rule show") if r.get("priority") in (11885, 11886) or str(r.get("table")) == TABLE
    ]
    routes = [r for r in ip("route show table all") if str(r.get("table")) == TABLE]
    return rules, routes


def nft_table():
    tables = json.loads(run("nft -j -a list tables"))["nftables"]
    return next(
        (
            t["table"]
            for t in tables
            if t.get("table", {}).get("family") == "inet" and t["table"]["name"] == "alpha_transit"
        ),
        None,
    )


def fingerprint():
    data = json.loads(run("nft -n -j -s -a list table inet alpha_transit"))["nftables"]
    for item in data:
        if item.get("set", {}).get("name") == "ready4":
            item["set"].pop("elem", None)
    body = [obj for obj in data if "metainfo" not in obj]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def save(state):
    tmp = ROOT / "pending"
    try:
        with tmp.open("x") as out:
            json.dump(state, out)
        tmp.replace(STATE)
    finally:
        tmp.unlink(missing_ok=True)


def lock():
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(fd)
    require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "unsafe state directory")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def object_at(name, client):
    rules, routes = reserved()
    if name.startswith("rule"):
        return [r for r in rules if r.get("priority") == int(name[4:])]
    return [
        r for r in routes if r.get("metric") == int(name[5:]) and r.get("dst", "").split("/")[0] == client
    ]


def undo(command):
    run(command.replace(" add ", " del ", 1))


def rollback(plan, state):
    # Reject foreign changes before removing anything. Pass full selectors on delete.
    _, client, fast, rp, steps = plan
    owned = state["installed"]
    table = nft_table()
    if table and table.get("comment") == state["owner"]:
        require("nft" in owned and "digest" in state, "incomplete nft snapshot; state retained")
    if "nft" in owned and table:
        require(
            table == owned["nft"]
            and table.get("comment") == state["owner"]
            and fingerprint() == state["digest"],
            "nft table changed; state retained",
        )
    require(state["previous"] in ("0", "1", "2"), "invalid saved rp_filter")
    present = set()
    for name in owned.keys() & steps.keys():
        current = object_at(name, client)
        if current:
            require(
                current == owned[name] and str(current[0].get("protocol")) == "246",
                f"{name} changed; state retained",
            )
            present.add(name)
    for name in reversed(owned):
        if name in present:
            undo(steps[name])
        elif name == "rp" and rp.exists():
            if socket.if_nametoindex(fast) == state["index"] and rp.read_text().strip() == "2":
                rp.write_text(state["previous"] + "\n")
        elif name == "nft" and table:
            require(nft_table() == table and fingerprint() == state["digest"], "nft table changed")
            run(f"nft delete table inet handle {int(table['handle'])}")
    STATE.unlink(missing_ok=True)
    ROOT.rmdir()


def install(plan, state, nft, template):
    server, client, fast, rp, steps = plan
    # A signal may arrive after netlink committed an add but before waitpid returns.
    # Let that operation finish and record its identity before rolling it back.
    stopped = set()
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda number, _frame: stopped.add(number))
    ROOT.mkdir(mode=0o700)
    fd = lock()
    try:
        save(state)
        owned = state["installed"]
        run(nft, template)
        table = nft_table()
        require(table and table.get("comment") == state["owner"], "missing nft owner tag")
        owned["nft"] = table
        state["digest"] = fingerprint()
        save(state)
        require(socket.if_nametoindex(fast) == state["index"], "fast interface changed")
        owned["rp"] = True
        save(state)
        rp.write_text("2\n")
        for name, command in steps.items():
            require(not stopped, "installation interrupted")
            run(command)
            try:
                current = object_at(name, client)
                require(
                    len(current) == 1 and str(current[0].get("protocol")) == "246", f"unexpected {name}"
                )
            except BaseException:
                # The add succeeded. Undo its full selector if readback failed.
                undo(command)
                raise
            owned[name] = current
            save(state)
        lookup = f"route get {client} from {server} ipproto udp sport 25689 dport 25687 mark 0x10000000"
        require(ip(lookup)[0]["dev"] == fast, "marked path unavailable")
        require(not stopped, "installation interrupted")
    except BaseException:
        rollback(plan, state)
        raise
    finally:
        os.close(fd)


def main():
    require(
        os.geteuid() == 0 and len(sys.argv) == 7,
        "root: overlay.sh check|apply|remove SERVER CLIENT PRIMARY FAST WAN",
    )
    action, server, client, primary, fast, wan = sys.argv[1:]
    require(action in ("check", "apply", "remove"), "invalid action")
    s, c = map(ipaddress.IPv4Address, (server, client))
    require(
        s.is_global
        and not s.is_multicast
        and any(
            c in ipaddress.IPv4Network(prefix)
            for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ),
        "invalid IPv4 pair",
    )
    devices = (primary, fast, wan)
    require(
        len(set(devices)) == 3
        and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", d) for d in devices),
        "invalid interface names",
    )
    rp = Path("/proc/sys/net/ipv4/conf") / fast / "rp_filter"
    steps = {
        "route32767": f"ip -4 route add unreachable {client}/32 table {TABLE} metric 32767 proto 246",
        "route200": f"ip -4 route add {client}/32 dev {primary} table {TABLE} metric 200 proto 246",
        "route100": f"ip -4 route add {client}/32 dev {fast} table {TABLE} metric 100 proto 246",
        "rule11885": f"ip -4 rule add pref 11885 iif lo from {server}/32 to {client}/32 ipproto udp sport 25689 dport 25687 fwmark {MARK} lookup {TABLE} protocol 246",
        "rule11886": f"ip -4 rule add pref 11886 iif {wan} to {client}/32 fwmark {MARK} lookup {TABLE} protocol 246",
    }
    plan = Plan(server, client, fast, rp, steps)
    identity = [os.readlink("/proc/self/ns/net"), *sys.argv[2:]]
    if action == "remove":
        fd = lock()
        try:
            info = STATE.lstat()
            require(
                info.st_uid == 0 and info.st_mode == stat.S_IFREG | 0o600 and info.st_nlink == 1,
                "unsafe ownership file",
            )
            state = json.loads(STATE.read_text())
            require(state["identity"] == identity, "different namespace or arguments")
            recorded = list(state["installed"])
            require(
                recorded and recorded == ["nft", "rp", *steps][: len(recorded)],
                "incomplete or invalid journal",
            )
            rollback(plan, state)
        finally:
            os.close(fd)
        return
    require(not os.path.lexists(ROOT), "state already exists")
    require(not nft_table() and not any(reserved()), "nft table, priorities or routing table in use")
    links = {d: ip(f"link show dev {d}")[0] for d in devices}
    require(all("UP" in link["flags"] for link in links.values()), "interface down")
    require(
        any(a["local"] == server for entry in ip(f"addr show dev {wan}") for a in entry["addr_info"]),
        "server IPv4 missing on WAN",
    )
    require(ip(f"route get {client}")[0]["dev"] == primary, "primary route missing")
    state = {
        "identity": identity,
        "index": links[fast]["ifindex"],
        "previous": rp.read_text().strip(),
        "owner": "alpha-" + secrets.token_hex(16),
        "installed": {},
    }
    nft = (
        f'nft -D server={server} -D client={client} -D primary="{primary}" '
        f'-D fast="{fast}" -D wan="{wan}" -D client_port=25687 -D server_port=25689 -f -'
    )
    template = 'create table inet alpha_transit { comment "' + state["owner"] + '"; }\n'
    template += Path(__file__).with_name("alpha-transit.nft").read_text()
    run(nft.replace("nft ", "nft --check "), template)
    if action == "apply":
        install(plan, state, nft, template)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"alpha-transit: {exc}")
