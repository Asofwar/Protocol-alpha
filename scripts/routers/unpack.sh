#!/bin/sh
# Unpack one pinned OpenWrt toolchain or SDK, either from an offline cache
# or over HTTPS. Use a private fresh directory.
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
verify() {
    (cd "$dest" && printf '%s  archive.tar.zst\n' "$sha" | sha256sum -c -)
}
# 320 MiB covers the pinned SDKs (largest is 272 MiB). Recheck when upgrading.
max_bytes=335544320
fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-filesize "$max_bytes" -o "$file" "$@" && verify
}
if [ -n "${ALPHA_ROUTER_CACHE:-}" ]; then
    src=$ALPHA_ROUTER_CACHE/${path##*/}
    [ -f "$src" ] || { echo "Missing cached file: ${path##*/}" >&2; exit 1; }
    cp "$src" "$file"
    verify
else
    # Large SDKs can take longer than the packaging job on the upstream CDN.
    # Only CI opts in. The pinned hash applies to either source.
    if [ "${ALPHA_ROUTER_MIRROR:-}" != cicku ] ||
        ! fetch --max-time 180 "https://mirrors.cicku.me/openwrt/releases/$path"; then
        rm -f "$file"
        fetch --retry 5 --retry-all-errors --max-time 1200 "https://downloads.openwrt.org/releases/$path"
    fi
fi
tar --zstd -xf "$file" -C "$dest" --strip-components=1 --no-same-owner
rm "$file"
