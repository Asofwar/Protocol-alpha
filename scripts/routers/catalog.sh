#!/bin/sh
# Print the expected signed target and file name for every router artifact.
# With a directory argument also require every expected file to exist.
set -eu
export LC_ALL=C
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
out=${1:-}
item() {
    if [ -n "$out" ] && { [ ! -f "$out/$2" ] || [ ! -s "$out/$2" ] || [ -L "$out/$2" ]; }; then
        echo "Missing or invalid router file: $2" >&2
        exit 1
    fi
    printf '%s\t%s\n' "$1" "$2"
}
while read -r arch rest; do
    [ -n "$rest" ]
    for ext in ipk apk; do
        item "openwrt-$arch-$ext" "alpha-openwrt-$version-r1.$arch.$ext.tar.gz"
    done
done <scripts/routers/targets.tsv
item keenetic "alpha-keenetic-$version-3.tar.gz"
item routeros-arm64-client alpha-client-arm64.tar
item routeros-arm64-server alpha-server-arm64.tar
