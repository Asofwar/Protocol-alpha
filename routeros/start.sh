#!/bin/sh
# Run in a private RouterOS veth network namespace, never on the host network.
set -eu
umask 077
die() { printf 'Alpha: %s\n' "$1" >&2; exit 1; }

case "${1:-}" in
    client|server) config="$1.toml" ;;
    *) die "expected client or server" ;;
esac
[ "$#" -eq 1 ] || die "unexpected arguments"
cd /etc/alpha || die "mount the profile directory at /etc/alpha"
[ -s "$config" ] || die "missing /etc/alpha/$config"
[ -c /dev/net/tun ] || die "TUN device unavailable"
# Do not send a parser error containing part of the profile to the router log.
alpha check-config "$config" >/dev/null 2>&1 || die "invalid $config or referenced files"
case "${ALPHA_FORWARD:-off}" in
    off)  v4=0; v6=0 ;;
    ipv4) v4=1; v6=0 ;;
    ipv6) v4=0; v6=1 ;;
    dual) v4=1; v6=1 ;;
    *) die "ALPHA_FORWARD must be off, ipv4, ipv6 or dual" ;;
esac
forward() {
    if [ ! -e "$1" ]; then
        [ "$2" = 0 ] || die "requested IP family unavailable"
    elif [ "$(cat "$1")" != "$2" ]; then
        printf '%s\n' "$2" > "$1" || die "cannot set forwarding in the container"
    fi
}
forward /proc/sys/net/ipv4/ip_forward "$v4"
forward /proc/sys/net/ipv6/conf/all/forwarding "$v6"
# RouterOS starts the process while IPv6 duplicate-address detection runs.
# Binding an HTTPS listener to a tentative address fails with EADDRNOTAVAIL.
tries=0
while ip -6 -o address show scope global tentative | grep -q ' tentative '; do
    [ "$tries" -lt 10 ] || die "IPv6 address is still tentative after 10 seconds"
    sleep 1
    tries=$((tries + 1))
done
printf 'Alpha: %s, forwarding=%s\n' "$config" "${ALPHA_FORWARD:-off}"
if [ "$1" = client ]; then
    exec alpha routeros client
fi
exec alpha up "$config" --interface alpha0
