#!/bin/sh
# Validate the release matrix offline, including the failure paths.
set -eu
umask 077
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
r=scripts/routers
sh "$r/build.sh" list >"$root/list"
jq -e 'length == 35 and (unique | length == 35)
    and (index("x86_64") != null) and (index("aarch64_generic") != null)' "$root/list" >/dev/null
sh "$r/build.sh" platforms >"$root/pairs"
test "$(awk '$2=="apk" {n++} END {print n}' "$root/pairs")" = 33
test "$(awk '$2=="ipk" {n++} END {print n}' "$root/pairs")" = 34
for arch in mips_4kec riscv64_riscv64 riscv64_generic; do
    case "$arch" in riscv64_generic) ext=apk ;; *) ext=ipk ;; esac
    test "$(awk -v id="$arch" '$1==id {print $2}' "$root/pairs")" = "$ext"
done
for arch in mips_24kc mipsel_24kc aarch64_cortex-a53; do
    jq -e --arg a "$arch" 'index($a) != null' "$root/list" >/dev/null
done
export ALPHA_ROUTER_CACHE="$root/cache"
mkdir "$ALPHA_ROUTER_CACHE"
if sh "$r/build.sh" '../invalid' "$root/out" >"$root/log" 2>&1; then exit 1; fi
grep -q 'Unknown package architecture' "$root/log"
if sh "$r/build.sh" x86_64 "$root/out" >"$root/log" 2>&1; then exit 1; fi
grep -q 'Missing cached file' "$root/log"
file=$(awk '$1 == "x86_64" {print $5}' "$r/targets.tsv")
printf 'corrupt\n' > "$ALPHA_ROUTER_CACHE/${file##*/}"
if sh "$r/build.sh" x86_64 "$root/out" >"$root/log" 2>&1; then exit 1; fi
grep -q 'FAILED' "$root/log"
test ! -e "$root/out"
mkdir "$root/out"
if sh "$r/build.sh" x86_64 "$root/out" >"$root/log" 2>&1; then exit 1; fi
grep -q 'new output directory' "$root/log"
echo 'Architecture list, invalid target, missing or damaged toolchain and output isolation OK'
