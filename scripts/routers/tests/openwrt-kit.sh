#!/bin/sh
# Tests with small fixture archives, no toolchain or network.
set -eu
export LC_ALL=C
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
r=scripts/routers
sh "$r/catalog.sh" >"$tmp/list"
file=$(awk '$1=="openwrt-all" {print $2}' "$tmp/list")
[ -n "$file" ]
mkdir "$tmp/dist"
while read -r target name; do
    case "$target" in openwrt-*-apk|openwrt-*-ipk) printf '%s\n' "$target" >"$tmp/dist/$name" ;; esac
done <"$tmp/list"
printf 'excluded\n' >"$tmp/dist/unrelated"
sh "$r/openwrt-kit.sh" "$tmp/dist"
unzip -q "$tmp/dist/$file" -d "$tmp/extracted"
root=$tmp/extracted/alpha-openwrt
cmp "$root/Install-Alpha.ps1" openwrt/Install-Alpha.ps1
cmp "$root/README.md" docs/openwrt.md
for ext in apk ipk; do
    (cd "$root/$ext" && sha256sum -c --status ./*.sha256)
done
entries=$(sh "$r/build.sh" platforms | wc -l)
[ "$(find "$tmp/extracted" -type f | wc -l)" = "$((2 * entries + 2))" ]
if sh "$r/openwrt-kit.sh" "$tmp/dist" 2>/dev/null; then exit 1; fi
mv "$tmp/dist/$file" "$tmp/original"
sh "$r/openwrt-kit.sh" "$tmp/dist"
cmp "$tmp/original" "$tmp/dist/$file"
rm "$tmp/dist/$file"
first=$(awk '$1~/^openwrt-.*-apk$/ {print $2;exit}' "$tmp/list")
mv "$tmp/dist/$first" "$tmp/held"
ln -s "$tmp/held" "$tmp/dist/$first"
if sh "$r/openwrt-kit.sh" "$tmp/dist" 2>/dev/null; then exit 1; fi
[ ! -e "$tmp/dist/$file" ]
echo 'Offline ZIP, matching checksums, repeatability and wrong inputs OK'
