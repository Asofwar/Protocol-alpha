#!/bin/sh
# A swapped ABI, a missing role or a symlink must fail closed.
set -eu
export LC_ALL=C
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
r=scripts/routers
sh "$r/catalog.sh" >"$tmp/list"
for col in 1 2; do
    cut -f"$col" "$tmp/list" | sort -u >"$tmp/col"
    [ "$(wc -l <"$tmp/col")" -eq 70 ]
done
mkdir "$tmp/in"
while read -r target file; do
    printf '%s\n' "$target" >"$tmp/in/$file"
done <"$tmp/list"
sh "$r/catalog.sh" "$tmp/in" | cmp - "$tmp/list"
for role in client server; do
    file="$tmp/in/alpha-$role-arm64.tar"
    mv "$file" "$tmp/saved"
    if sh "$r/catalog.sh" "$tmp/in" >"$tmp/log" 2>&1; then exit 1; fi
    grep -Fq "alpha-$role-arm64.tar" "$tmp/log"
    ln -s "$tmp/saved" "$file"
    if sh "$r/catalog.sh" "$tmp/in" >"$tmp/log" 2>&1; then exit 1; fi
    rm "$file"
    mv "$tmp/saved" "$file"
done
first=$(sh "$r/build.sh" platforms | awk 'NR==1 {print $1}')
mkdir -p "$tmp/in/$first/openwrt"
echo wrong >"$tmp/in/$first/openwrt/arch"
if sh "$r/assemble.sh" "$tmp" "$tmp/in" "$tmp/out" >"$tmp/log" 2>&1; then exit 1; fi
grep -q 'Mismatched build' "$tmp/log"
test ! -e "$tmp/out"
echo 'Unique targets and file names, missing images, symlinks and ABI mismatch checked'
