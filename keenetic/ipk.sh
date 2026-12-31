#!/bin/sh
# Turn an existing static Keenetic build into a reproducible Entware package.
set -eu
umask 077
export LC_ALL=C
work=$(cd "$1" && pwd -P)
arch=$(cat "$work/arch")
bin=$work/alpha
case $arch in
    mips_24kc) feed=mips-3.4; endian=big ;;
    mipsel_24kc) feed=mipsel-3.4; endian=little ;;
    aarch64_cortex-a53) feed=aarch64-3.10; endian=little ;;
    *) echo "No Keenetic package for $arch" >&2; exit 1 ;;
esac
headers=$(readelf -WhlAd "$bin")
check() {
    if ! printf '%s\n' "$headers" | grep -Eq "$1"; then
        echo "Unexpected ELF properties for $feed" >&2
        exit 1
    fi
}
check "Data:.*$endian endian"
case $feed in
    mips*) check 'Machine:.*MIPS'; check 'Flags:.*o32, mips32r2'; check 'FP ABI: Soft float' ;;
    aarch64*) check 'Machine:.*AArch64' ;;
esac
if printf '%s\n' "$headers" | grep -Eq 'INTERP|NEEDED'; then
    echo 'A static ELF is required' >&2
    exit 1
fi
version=$(cargo metadata --locked --no-deps --format-version 1 |
    jq -er '.packages[] | select(.name=="alpha-cli") | .version')
release=${KEENETIC_REVISION:-2}
case $release in *[!0-9]*|'') echo 'Invalid package revision' >&2; exit 1 ;; esac
version=$version-$release
pkg="protocol-alpha_${version}_${feed}.ipk"
tmp=$(mktemp -d "$work/ipk.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/control" "$tmp/data/opt/bin"
install -m 755 "$bin" "$tmp/data/opt/bin/alpha"
mkdir -p "$tmp/data/opt/etc/init.d"
chmod 755 "$tmp/data/opt/etc" "$tmp/data/opt/etc/init.d"
install -m 755 keenetic/S99protocol-alpha "$tmp/data/opt/etc/init.d/"
install -m 755 keenetic/postinst keenetic/prerm "$tmp/control/"
chmod 755 "$tmp/data" "$tmp/data/opt" "$tmp/data/opt/bin" "$tmp/control"
size=$(du -sb "$tmp/data" | cut -f1)
cat >"$tmp/control/control" <<EOF
Package: protocol-alpha
Version: $version
Architecture: $feed
Section: net
Priority: optional
License: MIT OR Apache-2.0
Maintainer: Protocol Alpha
URL: https://github.com/Asofwar/Protocol-alpha
Installed-Size: $size
Description: Protocol Alpha client, server and local management panel for Keenetic.
EOF
chmod 644 "$tmp/control/control"
printf '2.0\n' >"$tmp/debian-binary"
archive() {
    tar --format=gnu --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
        --owner=0 --group=0 --numeric-owner -cf "$1.tar" -C "$2" ./
    gzip -n -9 "$1.tar"
}
archive "$tmp/data" "$tmp/data"
archive "$tmp/control" "$tmp/control"
chmod 644 "$tmp/control.tar.gz" "$tmp/data.tar.gz" "$tmp/debian-binary"
tar --format=gnu --mtime="@${SOURCE_DATE_EPOCH:-0}" --owner=0 --group=0 --numeric-owner \
    -cf "$tmp/outer" -C "$tmp" ./debian-binary ./data.tar.gz ./control.tar.gz
gzip -n -1 -c "$tmp/outer" >"$tmp/$pkg"
mv "$tmp/$pkg" "$work/$pkg"
(cd "$work" && sha256sum "$pkg" >"$pkg.sha256")
echo "$work/$pkg"
