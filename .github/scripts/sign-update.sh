#!/usr/bin/env bash
# Writes and signs the update file of a release (ROADMAP T-26.5,
# docs/updates.md). It runs nothing that was built from this repository, because
# the key is in its environment: `alpha update verify` checks the file in a job
# without the key.
#
# usage: sign-update.sh [--test-key] <packages> <tag> <automatic> <out>
#
#   <packages>   folder with the MSI, signed APK and all router packages
#   <tag>        vX.Y.Z
#   <automatic>  true: clients may install the version by themselves; false: they
#                only tell about it
#   <out>        where to put the update file
#
# The private key (Ed25519, PEM) comes from UPDATE_SIGNING_KEY, so it shows up
# neither in the arguments of a process nor in a log.
#
# --test-key signs with a new key that is thrown away, for the dry run of
# release.yml, which has no access to the real one. The public key goes to
# <out>.pub, as `alpha update verify --public-key` wants it.
#
# Needs OpenSSL 3 and jq.

set -euo pipefail

test_key=
if [[ "${1:-}" == --test-key ]]; then
    test_key=1
    shift
fi
if [[ $# -ne 4 ]]; then
    echo "usage: $0 [--test-key] <packages> <tag> <automatic> <out>" >&2
    exit 2
fi
packages="$1" tag="$2" automatic="$3" out="$4"
version="${tag#v}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid release tag" >&2; exit 2; }

if [[ "$automatic" != true && "$automatic" != false ]]; then
    echo "<automatic> is true or false, not '$automatic'" >&2
    exit 2
fi

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -n "$test_key" ]]; then
    openssl genpkey -algorithm ed25519 -out "$work/key.pem"
    # The last 32 bytes of the DER form are the key itself (RFC 8410).
    openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 32 | base64 -w0 > "$out.pub"
else
    if [[ -z "${UPDATE_SIGNING_KEY:-}" ]]; then
        echo "UPDATE_SIGNING_KEY is not set" >&2
        exit 1
    fi
    printf '%s\n' "$UPDATE_SIGNING_KEY" > "$work/key.pem"
fi

package() { # file name: its entry in `files`
    local file="$packages/$1" sum
    [[ -f "$file" && -s "$file" && ! -L "$file" ]] || { echo "no $file" >&2; return 1; }
    sum="$(sha256sum < "$file")"
    jq -n --arg url "https://github.com/Asofwar/Protocol-alpha/releases/download/$tag/$1" \
        --argjson size "$(wc -c < "$file")" --arg sha256 "${sum%% *}" \
        '{url: $url, size: $size, sha256: $sha256}'
}

# Read only pinned data from the checkout. Never run the build or catalog
# scripts in the signing job. The keyless job compares this list with catalog.sh.
router_files() {
    local arch formats ext
    [[ -s scripts/routers/targets.tsv ]] || { echo 'Empty router target table' >&2; return 1; }
    while read -r arch _ _ _ _ formats || [[ -n "$arch" ]]; do
        [[ "$arch" =~ ^[a-z0-9_][a-z0-9_.-]+$ && "$formats" =~ ^(apk,ipk|apk|ipk)$ ]] || return 1
        for ext in apk ipk; do
            if [[ ",$formats," == *",$ext,"* ]]; then
                printf '%s\t%s\n' "openwrt-$arch-$ext" "alpha-openwrt-$version-r1.$arch.$ext.tar.gz"
            fi
        done
    done <scripts/routers/targets.tsv
    printf '%s\t%s\n' openwrt-all "alpha-openwrt-$version-all.zip" \
        keenetic "alpha-keenetic-$version-3.tar.gz" \
        routeros-arm64-client alpha-client-arm64.tar routeros-arm64-server alpha-server-arm64.tar
}

{
    printf '%s\t%s\n' windows-x64-msi "ProtocolAlpha-$version-windows-x64.msi" \
        android-apk "ProtocolAlpha-$version-android.apk"
    router_files
} > "$work/list"
while IFS=$'\t' read -r target name; do
    package "$name" | jq -c --arg target "$target" '{key: $target, value: .}'
done < "$work/list" > "$work/files"
expected=$(wc -l < "$work/list")
jq -se --arg version "$version" --argjson automatic "$automatic" --argjson expected "$expected" '
    select(length == $expected and (map(.key) | unique | length) == length and
        (map(.value.url) | unique | length) == length) |
    {format: 1, version: $version, automatic: $automatic, files: from_entries}
    ' "$work/files" > "$work/clients.json"

{ printf 'protocol-alpha client update v1\n'; cat "$work/clients.json"; } > "$work/signed"
openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/signed" -out "$work/signature"
{ base64 -w0 < "$work/signature"; echo; cat "$work/clients.json"; } > "$work/clients-v1"

[[ $(wc -c < "$work/clients-v1") -le 65536 ]] || { echo "Manifest too long" >&2; exit 1; }
mv "$work/clients-v1" "$out"
chmod 644 "$out"
