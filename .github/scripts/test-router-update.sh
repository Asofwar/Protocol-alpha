#!/usr/bin/env bash
# Exercise release signing with disposable files and a throwaway key only.
set -euo pipefail
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
dist=$dir/dist
mkdir "$dist"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
sh scripts/routers/catalog.sh >"$dir/expected"
while read -r id name; do
    echo "$id" >"$dist/$name"
done <"$dir/expected"
echo msi >"$dist/ProtocolAlpha-$version-windows-x64.msi"
echo apk >"$dist/ProtocolAlpha-$version-android.apk"
sign=(bash .github/scripts/sign-update.sh --test-key "$dist" "v$version" false)
check=(bash .github/scripts/check-router-update.sh "$dist")
"${sign[@]}" "$dir/clients-v1"
"${check[@]}" "$dir/clients-v1"
tail -n +2 "$dir/clients-v1" | jq -e '
    (.automatic==false) and (.files|has("android-apk") and has("windows-x64-msi"))' >/dev/null
# A list that omits one target or swaps its URL must not pass the comparison.
for change in 'del(.files.keenetic)' '.files.keenetic.url=.files["routeros-arm64-client"].url' \
    '.files.other=(.files.keenetic | .url="https://example.test/extra.tar.gz")' \
    '.files["android-apk"].url="https://example.test/other.apk"'; do
    { head -n1 "$dir/clients-v1"; tail -n +2 "$dir/clients-v1" | jq "$change"; } >"$dir/bad"
    if "${check[@]}" "$dir/bad" >/dev/null; then exit 1; fi
done
# Reject malformed tags, empty target tables and manifests beyond the client limit.
signer="$PWD/.github/scripts/sign-update.sh"
if bash "$signer" --test-key "$dist" "v$version-rc1" false "$dir/new" 2>"$dir/log"; then exit 1; fi
grep -Fq 'Invalid release tag' "$dir/log"
(
    cd "$dir"
    mkdir -p scripts/routers
    sign_local=(bash "$signer" --test-key "$dist" "v$version" false "$dir/new")
    : >scripts/routers/targets.tsv
    if "${sign_local[@]}" 2>log; then exit 1; fi
    grep -Fq 'Empty router target table' log
    for i in {1..150}; do
        printf 'test_%s\trust\tcpu\tdigest\tpath\tapk,ipk\n' "$i" >>scripts/routers/targets.tsv
        for ext in apk ipk; do
            echo "$i" >"$dist/alpha-openwrt-$version-r1.test_$i.$ext.tar.gz"
        done
    done
    if "${sign_local[@]}" 2>log; then exit 1; fi
    grep -Fq 'Manifest too long' log
    [[ ! -e $dir/new ]]
)
mv "$dist/alpha-server-arm64.tar" "$dir/held"
if "${sign[@]}" "$dir/new" 2>"$dir/log"; then exit 1; fi
grep -Fq 'alpha-server-arm64.tar' "$dir/log"
ln -s "$dir/held" "$dist/alpha-server-arm64.tar"
if "${sign[@]}" "$dir/new" 2>"$dir/log"; then exit 1; fi
[[ ! -e $dir/new ]]
echo 'Signed inventory and negative router package cases OK'
