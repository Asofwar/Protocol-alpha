#!/usr/bin/env bash
# Writes the signed update file of a release and checks it (ROADMAP T-26.5,
# docs/updates.md).
#
# usage: sign-update.sh [--test-key] <alpha> <packages> <tag> <automatic> <out>
#
#   <alpha>      the program of this release; its `update verify` has the last word
#   <packages>   folder with the MSI and the signed APK, named as in the release
#   <tag>        vX.Y.Z
#   <automatic>  true: clients may install the version by themselves; false: they
#                only tell about it
#   <out>        where to put the update file
#
# The private key (Ed25519, PEM) comes from UPDATE_SIGNING_KEY, so it shows up
# neither in the arguments of a process nor in a log. The file must verify with
# the keys built into <alpha>: a release signed by another key must not go out.
#
# --test-key signs with a new key that is thrown away, for the dry run of
# release.yml, which has no access to the real one.
#
# Needs OpenSSL 3 and jq.

set -euo pipefail

test_key=
if [[ "${1:-}" == --test-key ]]; then
    test_key=1
    shift
fi
if [[ $# -ne 5 ]]; then
    echo "usage: $0 [--test-key] <alpha> <packages> <tag> <automatic> <out>" >&2
    exit 2
fi
alpha="$1" packages="$2" tag="$3" automatic="$4" out="$5"
version="${tag#v}"

if [[ "$automatic" != true && "$automatic" != false ]]; then
    echo "<automatic> is true or false, not '$automatic'" >&2
    exit 2
fi

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -n "$test_key" ]]; then
    openssl genpkey -algorithm ed25519 -out "$work/key.pem"
else
    if [[ -z "${UPDATE_SIGNING_KEY:-}" ]]; then
        echo "UPDATE_SIGNING_KEY is not set" >&2
        exit 1
    fi
    printf '%s\n' "$UPDATE_SIGNING_KEY" > "$work/key.pem"
fi
# None of the programs below needs it.
unset UPDATE_SIGNING_KEY

package() { # file name: its entry in `files`
    local file="$packages/$1" sum
    [[ -f "$file" ]] || { echo "no $file" >&2; return 1; }
    sum="$(sha256sum < "$file")"
    jq -n --arg url "https://github.com/Asofwar/Protocol-alpha/releases/download/$tag/$1" \
        --argjson size "$(wc -c < "$file")" --arg sha256 "${sum%% *}" \
        '{url: $url, size: $size, sha256: $sha256}'
}

msi="$(package "ProtocolAlpha-$version-windows-x64.msi")"
apk="$(package "ProtocolAlpha-$version-android.apk")"
jq -n --arg version "$version" --argjson automatic "$automatic" \
    --argjson msi "$msi" --argjson apk "$apk" \
    '{format: 1, version: $version, automatic: $automatic,
      files: {"windows-x64-msi": $msi, "android-apk": $apk}}' > "$work/clients.json"

{ printf 'protocol-alpha client update v1\n'; cat "$work/clients.json"; } > "$work/signed"
openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/signed" -out "$work/signature"
{ base64 -w0 < "$work/signature"; echo; cat "$work/clients.json"; } > "$work/clients-v1"

trust=()
if [[ -n "$test_key" ]]; then
    # The last 32 bytes of the DER form are the key itself.
    trust=(--public-key "$(openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 32 | base64 -w0)")
fi
rm "$work/key.pem"
"$alpha" update verify "$work/clients-v1" "${trust[@]}" --packages "$packages"

mv "$work/clients-v1" "$out"
chmod 644 "$out"
