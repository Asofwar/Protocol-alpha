#!/bin/sh
# Unpack one pinned OpenWrt toolchain or SDK, either from an offline cache
# or the official downloads host. Use a private fresh directory.
set -eu
export LC_ALL=C
umask 077
[ "$#" = 3 ] || exit 2
path=$1
sha=$2
dest=$3
case "$path" in
    *..*|/*|*[!A-Za-z0-9./_+-]*) exit 2 ;;
    */targets/*/*.tar.zst) ;;
    *) exit 2 ;;
esac
case "$sha" in *[!a-f0-9]*) exit 2 ;; esac
[ "${#sha}" = 64 ]
mkdir "$dest"
file=$dest/archive.tar.zst
if [ -n "${ALPHA_ROUTER_CACHE:-}" ]; then
    src=$ALPHA_ROUTER_CACHE/${path##*/}
    [ -f "$src" ] || { echo "Missing cached file: ${path##*/}" >&2; exit 1; }
    cp "$src" "$file"
else
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 5 --retry-all-errors --connect-timeout 20 \
        --max-time 1200 "https://downloads.openwrt.org/releases/$path" -o "$file"
fi
(cd "$dest" && printf '%s  archive.tar.zst\n' "$sha" | sha256sum -c -)
tar --zstd -xf "$file" -C "$dest" --strip-components=1 --no-same-owner
rm "$file"
