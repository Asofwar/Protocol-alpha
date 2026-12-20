#!/bin/sh
# Linux host. Select the SDK for the target OpenWrt release, not the router model.
set -eu
: "${OPENWRT_SDK:?Set OPENWRT_SDK to the extracted SDK directory}"
OPENWRT_SDK=$(cd "$OPENWRT_SDK" && pwd)
export OPENWRT_SDK
if [ -n "${OPENWRT_TOOLCHAIN:-}" ]; then
	OPENWRT_TOOLCHAIN=$(cd "$OPENWRT_TOOLCHAIN" && pwd)
	export OPENWRT_TOOLCHAIN
fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sh openwrt/compile.sh "$work"
sh openwrt/package.sh "$work"
