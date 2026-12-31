#!/bin/sh
# Package a static aarch64-unknown-linux-musl CLI, never the whole checkout.
# Use the trusted binary produced in this checkout. Check it before packaging.
set -eu
export LC_ALL=C
umask 077
[ "$#" = 2 ] || { echo "usage: $0 ALPHA_BINARY OUTPUT_DIR" >&2; exit 2; }
bin=$1
out=$2
revision=${SOURCE_COMMIT:-$(git rev-parse HEAD)}
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
case $revision in *[!a-f0-9]*) exit 2 ;; esac
[ "${#revision}" = 40 ]
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
headers=$(readelf -Whld "$bin")
if ! printf '%s\n' "$headers" | grep -Eq 'Machine: *AArch64$' ||
    printf '%s\n' "$headers" | grep -Eq 'INTERP|NEEDED'; then
    echo 'Expected a static ARM64 binary' >&2
    exit 1
fi
qemu=${QEMU_AARCH64:-qemu-aarch64-static}
if [ "$("$qemu" "$bin" --version)" != "alpha $version" ]; then
    echo 'Binary version does not match Cargo.toml' >&2
    exit 1
fi
if ! "$qemu" "$bin" routeros client --help >/dev/null ||
    ! "$qemu" "$bin" routeros check-exit --help >/dev/null; then
    echo 'Expected a binary built with --features routeros' >&2
    exit 1
fi
[ ! -e "$out" ] || { echo 'Use a new output directory' >&2; exit 1; }
mkdir -p "$(dirname "$out")"
tmp=$(mktemp -d "$out.stage.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/context" "$tmp/result"
cp "$bin" "$tmp/context/alpha"
cp routeros/Dockerfile routeros/start.sh LICENSE-APACHE LICENSE-MIT "$tmp/context/"
digest=$(sha256sum "$tmp/context/alpha" | cut -d' ' -f1)
for role in client server; do
    file="$tmp/result/alpha-$role-arm64.tar"
    docker buildx build --platform linux/arm64 --target "$role" --provenance=false \
        --build-arg "VERSION=$version" --build-arg "REVISION=$revision" \
        --tag "protocol-alpha-$role:$version" --output "type=docker,dest=$file" "$tmp/context"
    python3 -I routeros/check-image.py "$file" "$role" "$digest" "$version" "$revision"
done
(cd "$tmp/result" && sha256sum ./*.tar > SHA256SUMS)
mv -T "$tmp/result" "$out"
