#!/bin/sh
# Package the output directory of compile.sh with the SDK's native tools.
set -eu
: "${OPENWRT_SDK:?Set OPENWRT_SDK to the extracted SDK directory}"
sdk=$(cd "$OPENWRT_SDK" && pwd)
export STAGING_DIR="$sdk/staging_dir"
export STAGING_DIR_HOST="$STAGING_DIR/host"
host=$STAGING_DIR_HOST/bin
arch=$(cat "$1/arch")
case "$arch" in ''|*[!A-Za-z0-9_.-]*) echo 'Invalid package architecture' >&2; exit 1 ;; esac
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
[ -n "$version" ]
version=$version-r1
if [ -x "$host/apk" ]; then
	format=apk
	runtime="alpha-openwrt-$version.$arch.apk"
	frontend="luci-proto-alpha-$version.noarch.apk"
elif [ -f "$sdk/scripts/ipkg-build" ]; then
	format=ipk
	runtime="alpha-openwrt_${version}_$arch.ipk"
	frontend="luci-proto-alpha_${version}_all.ipk"
else
	echo 'Missing apk or ipkg-build in the SDK' >&2
	exit 1
fi
out=${OUTPUT_DIR:-target/openwrt}/$format
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
base=$stage/alpha-openwrt
ui=$stage/luci-proto-alpha
src=openwrt/files
mkdir -p "$base/usr" "$ui/usr/lib/lua/luci/i18n"
install -Dm755 "$1/alpha" "$base/usr/bin/alpha"
cp -R "$src/lib" "$base/"
cp -R "$src/usr/libexec" "$base/usr/"
cp -R "$src/www" "$ui/"
cp -R "$src/usr/share" "$ui/usr/"
po2lmo openwrt/po/ru/alpha.po "$ui/usr/lib/lua/luci/i18n/alpha.ru.lmo"
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$base/usr/bin/alpha" "$base/lib/netifd/proto/alpha.sh" "$base/usr/libexec/rpcd/luci.alpha"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
find "$stage" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +

package() {
	name=$1
	file=$2
	abi=$3
	deps=$4
	desc=$5
	url=https://github.com/Asofwar/Protocol-alpha
	if [ "$format" = apk ]; then
		if [ "$abi" = all ]; then abi=noarch; fi
		"$host/fakeroot" "$host/apk" mkpkg \
			--info "name:$name" --info "version:$version" --info "arch:$abi" \
			--info "description:$desc" --info 'license:MIT OR Apache-2.0' \
			--info "url:$url" --info "depends:$deps" \
			--files "$stage/$name" --output "$out/$file"
	else
		mkdir -p "$stage/$name/CONTROL"
		cat >"$stage/$name/CONTROL/control" <<EOF
Package: $name
Version: $version
Architecture: $abi
Depends: $(printf '%s' "$deps" | sed 's/ /, /g')
Section: net
License: MIT OR Apache-2.0
Maintainer: Protocol Alpha contributors
Source: $url
Installed-Size: 0
Description: $desc
EOF
		"$host/fakeroot" "$host/bash" "$sdk/scripts/ipkg-build" "$stage/$name" "$out"
	fi
}

package alpha-openwrt "$runtime" "$arch" 'kmod-tun netifd rpcd ubus uci' 'Protocol Alpha VPN runtime for netifd and rpcd'
package luci-proto-alpha "$frontend" all 'alpha-openwrt luci-mod-network' 'LuCI protocol and session status for Protocol Alpha'

archive=alpha-openwrt-$version.$arch.$format.tar.gz
(
	cd "$out"
	sha256sum "$runtime" > "$runtime.sha256"
	sha256sum "$frontend" > "$frontend.sha256"
	tar --owner=0 --group=0 --numeric-owner --mode=go-w --mtime="@$SOURCE_DATE_EPOCH" \
		-czf "$archive" "$runtime" "$runtime.sha256" "$frontend" "$frontend.sha256" \
		-C "$OLDPWD/openwrt" install.sh
	sha256sum "$archive" > "$archive.sha256"
	cat "$archive.sha256"
)
