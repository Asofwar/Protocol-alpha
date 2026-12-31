#!/usr/bin/env bash
# Compare every signed target and URL to the release, independently of the signer.
set -euo pipefail
export LC_ALL=C
[[ $# -eq 2 ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
prefix="https://github.com/Asofwar/Protocol-alpha/releases/download/v$version/"
{
    sh scripts/routers/catalog.sh "$1"
    printf '%s\t%s\n' windows-x64-msi "ProtocolAlpha-$version-windows-x64.msi" \
        android-apk "ProtocolAlpha-$version-android.apk"
} >"$work/list"
awk -v prefix="$prefix" '{ print $1 "\t" prefix $2 }' "$work/list" | sort >"$work/expected"
tail -n +2 "$2" | jq -er --arg version "$version" '
    select(.version == $version) | .files | to_entries[] | [.key, .value.url] | @tsv
' | sort >"$work/signed"
diff -u "$work/expected" "$work/signed"
