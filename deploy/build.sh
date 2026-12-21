#!/usr/bin/env bash
# Build once for a group of servers with the same architecture and libc.
set -euo pipefail
umask 077
out=${1:?Укажите новый каталог для пакета}
mkdir -m 700 -- "$out"
out=$(realpath "$out")
cd "$(dirname "$0")/.."
cargo build --release --locked -p alpha-cli --bins --features panel-passkeys
bin=${CARGO_TARGET_DIR:-target}/release
install -m 755 "$bin/alpha" "$bin/alpha-admin" deploy/{setup,install,migrate,network,alphactl,transport,archive,restore,runtime,upgrade}.sh "$out/"
install -d -m 755 "$out/units"
install -m 644 deploy/units/*.service "$out/units/"
git rev-parse HEAD >"$out/version"
(cd "$out" && sha256sum alpha alpha-admin ./*.sh version units/*.service >SHA256SUMS)
