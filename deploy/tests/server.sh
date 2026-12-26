#!/usr/bin/env bash
# A real server from the package: the installer, systemd, Caddy, clients over
# UDP and HTTPS, the switch of the panel's port, a backup and the removal.
# It changes the system and its default route, so it only runs on a machine
# made for the test: sudo DISPOSABLE=1 bash deploy/tests/server.sh PACKAGE
#
# Nothing leaves the machine. `cli` is a client's network, `far` stands for
# the internet, with a web server and a certificate authority at the address
# that Caddy knows as Let's Encrypt.
set -euo pipefail
umask 022
[[ ${DISPOSABLE:-} == 1 && $EUID == 0 ]] || { echo 'Only as root on a disposable machine, with DISPOSABLE=1.' >&2; exit 1; }
bundle=$(realpath "$1")
domain=panel.lab.test
lab=$(mktemp -d /srv/alpha-lab.XXXXXXXXXX)
ca=$lab/ca.pem
bin=/usr/local/lib/alpha-console/alpha
routes=()
step() { echo "== $*"; }
# The lab CA listens on 443 in far. Only sockets in the host namespace
# can block setup. Keep diagnostics separate from the installer's checks.
port_443() {
    local listeners
    listeners=$(ss -H -lntup "$@" 'sport = :443') || listeners='ss failed'
    printf '%s\n' "${listeners:-none}"
}
finish() {
    local status=$?
    set +e
    if ((status)); then
        if [[ -f $lab/setup.log ]] && grep -Fxq 'Порт 443 уже занят.' "$lab/setup.log"; then
            printf 'TCP/UDP 443 on host before network setup\n%s\n' "$initial_443"
            printf 'TCP/UDP 443 on host before install\n%s\n' "$preflight_443"
            echo 'TCP/UDP 443 on host after setup failure'
            port_443
            echo 'TCP/UDP 443 in far (lab CA)'
            port_443 -N far
        fi
        journalctl -b --no-pager -o short-monotonic -u 'alpha-*' | tail -60 | cut -c1-300
        tail -n 20 "$lab"/*.log | cut -c1-300
    fi
    kill "$(cat "$lab/ca.pid" 2>/dev/null)" 2>/dev/null || :
    # The machine gets its own way to the internet back.
    if ((${#routes[@]})); then
        ip route del default 2>/dev/null || :
        # shellcheck disable=SC2086 # a route is several words
        for route in "${routes[@]}"; do ip route add $route || :; done
    fi
    exit "$status"
}
trap finish EXIT

step 'network'
initial_443=$(port_443)
# Docker, if present, drops forwarded packets by policy.
if command -v iptables >/dev/null; then iptables -P FORWARD ACCEPT; fi
cat >"$lab/apt.conf" <<APT
Dir::Etc::sourcelist "$lab/repo.list";
Dir::Etc::sourceparts "/dev/null";
APT
mkdir -m 755 "$lab/repo"
chmod 755 "$lab"
echo "deb [trusted=yes] file:$lab/repo ./" >"$lab/repo.list"
(
    cd "$lab/repo"
    apt-get download caddy
    package=(caddy_*.deb)
    dpkg-deb -x "${package[0]}" "$lab/caddy"
    dpkg-deb -f "${package[0]}" >Packages
    printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n' "${package[0]}" "$(stat -c %s "${package[0]}")" "$(sha256sum "${package[0]}" | cut -d' ' -f1)" >>Packages
)
for name in cli far; do
    ip netns add "$name"
    ip -n "$name" link set lo up
done
ip link add wan type veth peer name eth0 netns cli
ip link add up0 type veth peer name eth0 netns far
ip address add 198.51.100.1/24 dev wan
ip address add 198.51.101.1/24 dev up0
ip link set wan up
ip link set up0 up
ip -n cli address add 198.51.100.2/24 dev eth0
ip -n far address add 198.51.101.2/24 dev eth0
ip -n far address add 192.0.2.80/32 dev lo
ip -n cli link set eth0 up
ip -n far link set eth0 up
ip -n far route add default via 198.51.101.1
mapfile -t routes < <(ip route show default)
# shellcheck disable=SC2086 # a route is several words
for route in "${routes[@]}"; do ip route del $route; done
ip route add default via 198.51.101.2
printf '%s\n' "198.51.100.1 $domain" '192.0.2.80 acme-v02.api.letsencrypt.org' >>/etc/hosts

cat >"$lab/authority" <<'CA'
{
	admin off
	skip_install_trust
}
acme-v02.api.letsencrypt.org {
	tls internal
	rewrite /directory /acme/local/directory
	acme_server
}
CA
HOME=$lab XDG_DATA_HOME=$lab ip netns exec far "$lab/caddy/usr/bin/caddy" run --adapter caddyfile --config "$lab/authority" >"$lab/ca.log" 2>&1 &
echo $! >"$lab/ca.pid"
root=$lab/caddy/pki/authorities/local/root.crt
for _ in {1..30}; do if [[ -s $root ]]; then break; fi; sleep 1; done
install -m 644 "$root" "$ca"
# Caddy on the server trusts the authority as one of the system's.
install -m 644 "$root" /etc/ssl/certs/alpha-lab.pem

# get URL...: status, title and redirect as the client's network sees them
get() { ip netns exec cli curl -sS --max-time 10 --cacert "$ca" -o "$lab/page" -w '%{http_code} %{redirect_url}' "$1"; grep -o '<title>[^<]*' "$lab/page" || :; }
expect() {
    local url=$1 want=$2 got=
    for _ in {1..45}; do
        got=$(get "$url" 2>"$lab/curl.log" | tr '\n' ' ') || :
        # shellcheck disable=SC2053 # the expected answer is a pattern
        if [[ $got == $want ]]; then echo "$url: $got"; return; fi
        sleep 2
    done
    echo "$url: $got instead of $want" >&2
    return 1
}
running() {
    local unit
    for unit in $(</etc/alpha-console/services); do systemctl is-active --quiet "$unit" || { echo "$unit is down" >&2; return 1; }; done
}
profile() { python3 "$lab/panel.py" "$1" "$lab"; }
# client NAME TRANSPORT: the profile reaches the internet that way
client() {
    local pid used
    ip netns exec cli "$bin" up "$lab/$1.toml" --interface t0 >"$lab/$1.log" 2>&1 &
    pid=$!
    # Without the interface ping fails at once, so the pause makes up the time.
    for _ in {1..40}; do
        if ip netns exec cli ping -c1 -W1 192.0.2.80 >/dev/null; then break; fi
        sleep 0.1
    done
    ip netns exec cli ping -c20 -i0.05 -s1200 -q 192.0.2.80 | grep ' 0% packet loss'
    kill -INT "$pid"
    wait "$pid" || :
    # A profile without HTTPS never names its transport.
    used=$(sed 's/\x1b\[[0-9;]*m//g' "$lab/$1.log" | grep -o 'tunnel transport addr=[a-z]*' | tail -1) || :
    used=${used##*=}
    echo "$1: ${used:-udp}"
    [[ ${used:-udp} == "$2" ]]
}
udp() {
    if [[ $1 == off ]]; then
        ip netns exec cli nft 'add table inet cut; add chain inet cut o { type filter hook output priority 0; }; add rule inet cut o udp dport 51830 drop'
    else
        ip netns exec cli nft delete table inet cut
    fi
}
# The commands ask for a confirmation on the terminal.
confirm() { printf 'да\n' | script -qec "$*" /dev/null | tr -d '\r' | tail -4; }

cat >"$lab/panel.py" <<'PANEL'
# panel.py NAME DIR: gives a client access and writes a profile with key files
import http.client, json, os, re, sys

name, out = sys.argv[1:]
host = open("/etc/alpha-console/domain").read().strip()
headers = {"Host": host, "Origin": "https://" + host, "X-Forwarded-Proto": "https"}


def call(method, path, body=None, kind="application/json"):
    panel = http.client.HTTPConnection("127.0.0.1", 8787, timeout=30)
    panel.request(method, path, body, {**headers, "Content-Type": kind})
    reply = panel.getresponse()
    data = reply.read()
    if reply.status != 200:
        sys.exit(f"{path}: {reply.status}")
    if cookie := reply.getheader("set-cookie"):
        headers["Cookie"] = cookie.split(";")[0]
    return json.loads(data)


call("POST", "/login", open("/etc/alpha-console/admin.token").read(), "text/plain")
state = call("GET", "/api")
made = call("POST", "/api", json.dumps({"action": "create", "revision": state["revision"], "name": name}))
os.umask(0o077)


def to_file(found):
    path = f"{out}/{name}.{found[1]}"
    with open(path, "w") as key:
        key.write(found[2] + "\n")
    return f'{found[1]}_file = "{path}"'


text = re.sub(r"(?m)^dns.*\n", "", made["profile"])
text = re.sub(r'(?m)^(private_key|pq_private_key|psk) *= *"([^"]*)"$', to_file, text)
text = re.sub(r"(?m)^allowed_ips.*", 'allowed_ips = ["10.84.0.0/24", "192.0.2.0/24"]', text)
if "https_endpoint" in text:
    text += f'\nhttps_ca_file = "{out}/ca.pem"\n'
with open(f"{out}/{name}.toml", "w") as config:
    config.write(text)
PANEL

step 'install with the panel on port 443, as before HTTPS for clients'
preflight_443=$(port_443)
APT_CONFIG=$lab/apt.conf bash "$bundle/setup.sh" --role server --endpoint 198.51.100.1:51830 --pool 10.84.0.0/24 --dns 1.1.1.1 --domain "$domain" --panel-port 443 >"$lab/setup.log" 2>&1
running
expect "https://$domain/" '200 *Protocol Alpha*'
profile old
if grep -q https "$lab/old.toml"; then echo 'An HTTPS address without HTTPS' >&2; exit 1; fi
client old udp

step 'https on, then the backup that it made before the switch'
confirm alphactl https on
running
archives=(/var/backups/alpha-console-*.age)
confirm alphactl restore "${archives[0]}"
running
expect "https://$domain:8443/" '200 *Protocol Alpha*'
expect "https://$domain/" '200 *Welcome*'
expect "https://$domain/login" '404 *'
expect "http://$domain/" "308 https://$domain/*"
if curl -qsS --noproxy '*' --resolve "$domain:80:198.51.100.1" -D - -o /dev/null "http://$domain/" | grep -i '^server'; then exit 1; fi
if get "https://$domain/" | grep -i alpha || grep -i alpha "$lab/page"; then echo 'The site names the program' >&2; exit 1; fi
profile new
client old udp
client new udp
udp off
client new https
udp on

step 'restart, backup'
systemctl restart alpha-network
for _ in {1..20}; do if running 2>/dev/null; then break; fi; sleep 1; done
running
client new udp
alphactl doctor
alphactl backup
archives=(/var/backups/alpha-console-*.age)
alphactl verify "${archives[-1]}"
install -m 600 "${archives[-1]}" "$lab/node.age"
install -m 600 /var/lib/alpha-backup/identity "$lab/recovery.key"

step 'update and rollback'
next=/usr/local/lib/alpha-next
cp -r "$bundle" "$next"
printf 'b%.0s' {1..40} >"$next/version"
# A program of its own, so the update restarts the tunnel and the panel.
echo >>"$next/alpha"
echo >>"$next/alpha-admin"
chown -R root: "$next"
chmod -R u=rwX,go=rX "$next"
(cd "$next" && sha256sum alpha alpha-admin ./*.sh version units/*.service >SHA256SUMS)
/usr/local/lib/alpha-console/upgrade.sh update "$next"
running
client new udp
/usr/local/lib/alpha-console/upgrade.sh rollback
running
expect "https://$domain/" '200 *Welcome*'
client new udp

step 'https off'
confirm alphactl https off
running
expect "https://$domain/" '200 *Protocol Alpha*'
client old udp
client new udp
test ! -e /var/lib/alpha-certificate

step 'nothing was denied to the services'
if journalctl -b --no-pager -u 'alpha-*' | grep -E 'status=31|SIGSYS|Permission denied|Operation not permitted|Read-only file system'; then exit 1; fi

remove() {
    confirm alphactl remove
    if compgen -G '/etc/systemd/system/alpha-*' || [[ -e /etc/alpha-console ]]; then echo 'Files are left' >&2; exit 1; fi
}
step 'remove'
remove

step 'a new server from the backup'
APT_CONFIG=$lab/apt.conf bash "$bundle/setup.sh" --restore "$lab/node.age" --identity "$lab/recovery.key" >"$lab/restore.log" 2>&1
running
expect "https://$domain:8443/" '200 *Protocol Alpha*'
expect "https://$domain/" '200 *Welcome*'
client old udp
client new udp
udp off
client new https
udp on
remove
echo 'Install, HTTPS on and off, clients, backup, removal and a new server from the backup OK'
