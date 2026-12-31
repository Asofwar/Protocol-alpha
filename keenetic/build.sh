#!/bin/sh
# Build on Linux. Use a separate private directory and Cargo target per SDK.
set -eu
umask 077
case ${1:-} in /*) ;; *) echo 'Expected an absolute output directory' >&2; exit 1 ;; esac
mkdir -p "$1"
work=$(cd "$1" && pwd -P)
sh openwrt/compile.sh "$work" keenetic
sh keenetic/ipk.sh "$work"
