#!/bin/sh
# Print the expected signed target and file name for every router artifact.
# With a directory argument also require every expected file to exist.
set -eu
export LC_ALL=C
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo 'Expected a numeric workspace version in Cargo.toml' >&2
    exit 1
fi
out=${1:-}
item() {
    if [ -n "$out" ] && { [ ! -f "$out/$2" ] || [ ! -s "$out/$2" ] || [ -L "$out/$2" ]; }; then
        echo "Missing or invalid router file: $2" >&2
        exit 1
    fi
    printf '%s\t%s\n' "$1" "$2"
}
pairs=$(sh scripts/routers/build.sh platforms)
while read -r arch ext; do
    item "openwrt-$arch-$ext" "alpha-openwrt-$version-r1.$arch.$ext.tar.gz"
done <<EOF
$pairs
EOF
item openwrt-all "alpha-openwrt-$version-all.zip"
item keenetic "alpha-keenetic-$version-3.tar.gz"
item routeros-arm64-client alpha-client-arm64.tar
item routeros-arm64-server alpha-server-arm64.tar
