#!/bin/sh
# Build the Linux binaries for one package ABI. Run from the repository root.
set -eu
umask 077
export LC_ALL=C
table=scripts/routers/targets.tsv
if [ "$#" = 1 ] && [ "$1" = list ]; then
    jq -Rsec 'split("\n") | map(select(length>0) | split("\t"))
        | select(length > 0 and all(.[]; length == 5))
        | map(.[0]) | select(all(.[]; test("^[a-z0-9_][a-z0-9_.-]+$")))
        | select(length == (unique | length))' "$table"
    exit
fi
[ "$#" = 2 ] || { echo "usage: $0 list | rust ARCH | ARCH OUT" >&2; exit 2; }
arch=$1
if [ "$1" = rust ]; then arch=$2; fi
row=$(awk -v arch="$arch" '$1==arch && NF==5 {print; n++} END {if(n!=1) exit 1}' "$table") ||
    { echo 'Unknown package architecture' >&2; exit 2; }
read -r actual rust cpu sha path <<EOF
$row
EOF
[ "$arch" = "$actual" ]
if [ "$1" = rust ]; then
    case "$cpu" in
        mips|mipsel) rustup toolchain install nightly-2026-09-01 --profile minimal --component rust-src ;;
        *) rustup target add "$rust" ;;
    esac
    exit
fi
out=$2
[ ! -e "$out" ] || { echo 'Use a new output directory' >&2; exit 1; }
mkdir -p "$(dirname "$out")"
stage=$(mktemp -d "$out.work.XXXXXX")
trap 'rm -rf "$stage"' EXIT
root=$(cd "$stage" && pwd -P)
sh scripts/routers/unpack.sh "$path" "$sha" "$root/toolchain"
export OPENWRT_TOOLCHAIN="$root/toolchain"
export OPENWRT_NIGHTLY=nightly-2026-09-01
kit=$root/kit
mkdir "$kit" "$kit/openwrt" "$root/openwrt"
sh openwrt/compile.sh "$root/openwrt"
cp "$root/openwrt/alpha" "$root/openwrt/arch" "$kit/openwrt/"
[ "$(cat "$kit/openwrt/arch")" = "$arch" ] || { echo 'Unexpected SDK architecture' >&2; exit 1; }
set --
if [ "$cpu" != native ]; then
    qemu=$(command -v "qemu-$cpu-static" || command -v "qemu-$cpu")
    set -- "$qemu"
fi
sh openwrt/tests/binary.sh "$@" "$kit/openwrt/alpha"
case "$arch" in
    mips_24kc|mipsel_24kc|aarch64_cortex-a53)
        sh keenetic/build.sh "$root/keenetic"
        mkdir "$kit/keenetic"
        cp "$root/keenetic/alpha" "$root/keenetic/arch" "$root/keenetic/"*.ipk* "$kit/keenetic/"
        sh keenetic/tests/package.sh "$kit/keenetic"
        "$@" "$kit/keenetic/alpha" keenetic --help >"$root/keenetic-help"
        grep -q 'KeeneticOS' "$root/keenetic-help"
        ;;
esac
if [ "$arch" = aarch64_cortex-a53 ]; then
    mkdir "$root/mikrotik"
    sh openwrt/compile.sh "$root/mikrotik" routeros
    QEMU_AARCH64=$1 sh routeros/build.sh "$root/mikrotik/alpha" "$kit/routeros"
fi
mv -T "$kit" "$out"
