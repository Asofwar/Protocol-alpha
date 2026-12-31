#!/bin/sh
# Run in Entware, from the unpacked kit. No downloads unless --qr is requested.
set -eu
[ "$#" -le 1 ] || { echo 'Only one installer option is supported.' >&2; exit 1; }
umask 077
export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset LD_LIBRARY_PATH LD_PRELOAD
cd "$(dirname "$0")"
fail() { echo "$*" >&2; exit 1; }
mode=${1:-install}
case "$mode" in install|--check|--qr) ;; *) fail 'Usage: sh install.sh [--check|--qr]' ;; esac
[ "$(id -u)" = 0 ] || fail 'Run from the Entware root shell.'
opkg=/opt/bin/opkg
init=/opt/etc/init.d/S99protocol-alpha
root=/opt/etc/alpha-keenetic
[ -x "$opkg" ] || fail 'Install and start Entware first.'
command -v ip >/dev/null || fail 'Install the ip utility in Entware.'
[ -c /dev/net/tun ] || fail 'Enable TUN support in the firmware first.'
command -v sha256sum >/dev/null || fail 'Install sha256sum in Entware.'
# Reject ambiguous or unknown feeds. uname alone cannot distinguish both MIPS ABIs.
arch=$("$opkg" print-architecture | awk '
    $1 == "arch" && ($2 == "mips-3.4" || $2 == "mipsel-3.4" || $2 == "aarch64-3.10") { seen[$2]=1 }
    END { for (a in seen) print a }')
case "$arch" in mips-3.4|mipsel-3.4|aarch64-3.10) ;; *) fail 'Check opkg print-architecture. Expected one supported Entware feed.' ;; esac
set -- protocol-alpha_*_"$arch".ipk
if [ "$#" -ne 1 ] || [ ! -s "$1" ] || [ -L "$1" ]; then fail "Expected one local package for $arch."; fi
pkg=$1
case "$pkg" in *[!a-zA-Z0-9._+-]*) fail 'Invalid package name.' ;; esac
expected=$(awk -v pkg="$pkg" '$2 == pkg { print $1 }' SHA256SUMS)
actual=$(sha256sum "$pkg" | awk '{ print $1 }')
if [ "${#expected}" != 64 ] || [ "$actual" != "$expected" ]; then fail 'Package checksum mismatch.'; fi
if [ -e /opt/bin/alpha ] || [ -L /opt/bin/alpha ] || [ -e "$init" ] || [ -L "$init" ]; then
    "$opkg" status protocol-alpha | grep -q '^Status: .* installed$' ||
        fail 'Another installation owns /opt/bin/alpha or the startup script.'
fi
echo "Verified $pkg"
[ "$mode" != --check ] || exit 0
if [ "$mode" = --qr ] && [ ! -x /opt/bin/qrencode ]; then
    "$opkg" update
    "$opkg" install qrencode
fi
"$opkg" install "./$pkg"
if [ ! -x /opt/bin/alpha ] || [ ! -x "$init" ]; then fail 'Installation is incomplete.'; fi
/opt/bin/alpha keenetic --help >/dev/null
if [ ! -x /opt/bin/qrencode ]; then echo 'Optional QR codes: opkg update && opkg install qrencode'; fi
if [ -e "$root/disabled" ]; then echo 'Autostart remains disabled.'; exit 0; fi
"$init" status || "$init" start
if [ -f "$root/panel.https" ]; then
    echo "Panel uses HTTPS. See $root/panel.https"
else
    echo 'Use SSH port forwarding to 127.0.0.1:9473 and open http://127.0.0.1:9473/'
fi
echo "Read the administrator key over SSH: cat $root/admin.key"
