#!/bin/sh
# Run on the router from a trusted, extracted archive. Do not restart networking.
set -eu
cd "$(dirname "$0")"
if command -v apk >/dev/null; then
	manager=apk
	# --print-arch can be the generic toolchain CPU (e.g. "aarch64").
	if [ -s /etc/apk/arch ]; then
		arch=$(awk 'NF { print $1; exit }' /etc/apk/arch)
	else
		arch=$(apk --print-arch)
	fi
	set -- ./alpha-openwrt-*."$arch".apk ./luci-proto-alpha-*.noarch.apk
elif command -v opkg >/dev/null; then
	manager=opkg
	arch=$(opkg print-architecture | awk '$1 == "arch" && $2 != "all" && $2 != "noarch" && $3+0 > p+0 { p=$3; arch=$2 } END { print arch }')
	set -- ./alpha-openwrt_*_"$arch".ipk ./luci-proto-alpha_*_all.ipk
else
	echo 'OpenWrt package manager not found' >&2
	exit 1
fi
if [ -z "$arch" ] || [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ ! -f "$2" ]; then
	echo "Expected one matching runtime for $arch ($manager) and one LuCI package" >&2
	exit 1
fi
for pkg in "$@"; do
	pkg=$(basename "$pkg")
	read -r expected filename < "$pkg.sha256"
	[ "$filename" = "$pkg" ] && [ -n "$expected" ] || exit 1
	sha256sum -c "$pkg.sha256"
done

# Only trusted configured feeds may supply a kernel module.
if [ "$manager" = apk ]; then
	if ! apk --no-network --repositories-file /dev/null info -e kmod-tun >/dev/null; then
		apk add kmod-tun
	fi
	apk add --no-network --repositories-file /dev/null --allow-untrusted "$@"
else
	if ! opkg status kmod-tun | grep -q '^Status: .* installed$'; then
		opkg install kmod-tun
	fi
	opkg install "$@"
fi
alpha --version
echo 'Reboot during a maintenance window to load the netifd and LuCI modules.'
