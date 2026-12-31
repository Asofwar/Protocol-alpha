#!/bin/sh
# Build LuCI's translation compiler from the same revision as OpenWrt 25.12.5.
# The SDK supplies native package tools, not the target kernel or runtime.
set -eu
umask 077
root=$1
mkdir "$root"
root=$(cd "$root" && pwd -P)
src="$root/luci"
mkdir -p "$src/contrib" "$src/lib"
rev=128a7812f4be233c5dd7f7466f534fd888785caf
cp scripts/routers/luci.sha256 "$src/"
while read -r digest path; do
    [ "${#digest}" = 64 ]
    case "$path" in *..*|/*|*[!A-Za-z0-9./_-]*) exit 1 ;; esac
    if [ -n "${ALPHA_ROUTER_CACHE:-}" ]; then
        cp "$ALPHA_ROUTER_CACHE/luci/$(basename "$path")" "$src/$path"
    else
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 5 --retry-all-errors --max-time 120 \
            "https://raw.githubusercontent.com/openwrt/luci/$rev/modules/luci-base/src/$path" \
            -o "$src/$path"
    fi
done <scripts/routers/luci.sha256
(cd "$src" && sha256sum -c luci.sha256 && make po2lmo)
sh scripts/routers/unpack.sh \
    24.10.8/targets/x86/64/openwrt-sdk-24.10.8-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst \
    ac4a0405d2eea821b06f93c14ba13ffa90ad0457648903df7dde02570027ab21 "$root/ipk"
sh scripts/routers/unpack.sh \
    25.12.5/targets/x86/64/openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst \
    0c8df0151a1e88feb7c03d694d61f6a18d51872815b7c811d76e2b77504d5e9c "$root/apk"
