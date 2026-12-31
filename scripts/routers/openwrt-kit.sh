#!/bin/sh
# Single offline ZIP for the Windows selector. Other users can still download
# just one archive. Copy only the files named in the build table.
set -eu
umask 077
export LC_ALL=C TZ=UTC
[ "$#" = 1 ] || { echo "usage: $0 DIST" >&2; exit 2; }
out=$(cd "$1" && pwd -P)
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
file=alpha-openwrt-$version-all.zip
if [ -e "$out/$file" ] || [ -L "$out/$file" ]; then
    echo 'ZIP already exists' >&2
    exit 1
fi
work=$(mktemp -d "$out/.openwrt.XXXXXX")
trap 'rm -rf "$work"' EXIT
kit=$work/alpha-openwrt
mkdir "$kit" "$kit/apk" "$kit/ipk"
install -m644 openwrt/Install-Alpha.ps1 "$kit/"
install -m644 docs/openwrt.md "$kit/README.md"
sh scripts/routers/build.sh platforms >"$work/pairs"
while read -r arch ext; do
    name=alpha-openwrt-$version-r1.$arch.$ext.tar.gz
    if [ ! -f "$out/$name" ] || [ ! -s "$out/$name" ] || [ -L "$out/$name" ]; then
        echo "Missing or invalid OpenWrt archive: $name" >&2
        exit 1
    fi
    install -m644 "$out/$name" "$kit/$ext/"
    (cd "$kit/$ext" && sha256sum "$name" >"$name.sha256")
done <"$work/pairs"
(
    cd "$work"
    find alpha-openwrt -type f -exec chmod 644 {} + -exec touch -d "@${SOURCE_DATE_EPOCH:-315532800}" {} +
    find alpha-openwrt -type f | sort >list
    zip -X0q "$file" -@ <list
    unzip -tq "$file"
)
mv -T "$work/$file" "$out/$file"
