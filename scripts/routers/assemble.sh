#!/bin/sh
# Combine outputs of build.sh, one directory per architecture. No signing keys.
set -eu
umask 077
export LC_ALL=C
[ "$#" = 3 ] || { echo "usage: $0 TOOLS PARTS OUT" >&2; exit 2; }
tools=$(cd "$1" && pwd -P)
in=$(cd "$2" && pwd -P)
out=$3
[ ! -e "$out" ] || { echo 'Use a new output directory' >&2; exit 1; }
export PATH="$tools/luci:$PATH"
mkdir -p "$(dirname "$out")"
stage=$(mktemp -d "$out.work.XXXXXX")
trap 'rm -rf "$stage"' EXIT
work=$(cd "$stage" && pwd -P)
mkdir "$work/dist"
sh scripts/routers/build.sh platforms >"$work/pairs"
while read -r arch ext; do
    build="$in/$arch/openwrt"
    [ "$(cat "$build/arch")" = "$arch" ] || { echo "Mismatched build: $arch" >&2; exit 1; }
    OPENWRT_SDK="$tools/$ext" OUTPUT_DIR="$work/$arch" sh openwrt/package.sh "$build"
    set -- "$work/$arch/$ext/"*.tar.gz
    [ "$#" = 1 ]
    (cd "$work/$arch/$ext" && sha256sum -c "${1##*/}.sha256")
    install -m644 "$1" "$work/dist/"
done <"$work/pairs"
arm="$in/aarch64_cortex-a53"
sh keenetic/bundle.sh "$work/entware" "$in/mips_24kc/keenetic" "$in/mipsel_24kc/keenetic" "$arm/keenetic"
install -m644 "$work/entware/"alpha-keenetic-*.tar.gz "$work/dist/"
(cd "$arm/routeros" && sha256sum -c SHA256SUMS)
for role in client server; do
    install -m644 "$arm/routeros/alpha-$role-arm64.tar" "$work/dist/"
done
sh scripts/routers/openwrt-kit.sh "$work/dist"
sh scripts/routers/catalog.sh "$work/dist" >"$work/catalog"
cut -f2 "$work/catalog" | sort >"$work/expected"
(cd "$work/dist" && ls -1A) | sort >"$work/actual"
cmp "$work/expected" "$work/actual"
mv -T "$work/dist" "$out"
