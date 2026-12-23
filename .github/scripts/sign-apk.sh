#!/usr/bin/env bash
# Signs a release APK of the Android app and checks the result (ROADMAP T-24.13).
#
# usage: sign-apk.sh [--test-key] <unsigned.apk> <signed.apk>
#
# The key comes from the environment, so it shows up neither in the arguments
# of a process nor in a log:
#   ANDROID_KEYSTORE_BASE64    the keystore file in base64
#   ANDROID_KEYSTORE_PASSWORD  its password
#   ANDROID_KEY_ALIAS          the key in it
#   ANDROID_KEY_PASSWORD       the password of that key
#   ANDROID_CERT_SHA256        SHA-256 of the expected certificate, in hex.
#                              Android updates an app only from the same key, so
#                              a release signed by another one must not go out.
#
# --test-key signs with a new key that is thrown away, for the dry run of
# release.yml, which has no access to the real one.
#
# Needs Java and the Android SDK with build tools in ANDROID_HOME.

set -euo pipefail

test_key=
if [[ "${1:-}" == --test-key ]]; then
    test_key=1
    shift
fi
if [[ $# -ne 2 ]]; then
    echo "usage: $0 [--test-key] <unsigned.apk> <signed.apk>" >&2
    exit 2
fi
unsigned="$1" signed="$2"

tools="$(printf '%s\n' "${ANDROID_HOME:?}"/build-tools/*/ | sort -V | tail -n 1)"
apksigner() { java -jar "${tools}lib/apksigner.jar" "$@"; }

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
keystore="$work/keystore"

if [[ -n "$test_key" ]]; then
    ANDROID_KEYSTORE_PASSWORD="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    ANDROID_KEY_PASSWORD="$ANDROID_KEYSTORE_PASSWORD"
    ANDROID_KEY_ALIAS=throwaway
    export ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD
    keytool -genkeypair -keystore "$keystore" -storetype PKCS12 \
        -storepass:env ANDROID_KEYSTORE_PASSWORD -alias throwaway -dname CN=throwaway \
        -keyalg RSA -keysize 2048 -validity 1
    ANDROID_CERT_SHA256="$(keytool -exportcert -keystore "$keystore" \
        -storepass:env ANDROID_KEYSTORE_PASSWORD -alias throwaway | sha256sum | cut -d' ' -f1)"
else
    for name in ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_ALIAS \
                ANDROID_KEY_PASSWORD ANDROID_CERT_SHA256; do
        if [[ -z "${!name:-}" ]]; then
            echo "$name is not set" >&2
            exit 1
        fi
    done
    base64 -d <<<"$ANDROID_KEYSTORE_BASE64" > "$keystore"
fi

# Signing keeps the alignment that Gradle gave the APK.
apksigner sign --ks "$keystore" --ks-key-alias "$ANDROID_KEY_ALIAS" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD --key-pass env:ANDROID_KEY_PASSWORD \
    --v4-signing-enabled false --out "$work/signed.apk" "$unsigned"

# Android 15 and newer may use 16 KiB pages, hence -P 16 for the libraries.
"${tools}zipalign" -c -P 16 4 "$work/signed.apk"
certs="$(apksigner verify --print-certs "$work/signed.apk")"
echo "$certs"
got="$(sed -n 's/^.*certificate SHA-256 digest: \([0-9a-f]*\)$/\1/p' <<<"$certs" | sort -u)"
if [[ "$got" != "$ANDROID_CERT_SHA256" ]]; then
    echo "signed by an unexpected certificate, want $ANDROID_CERT_SHA256" >&2
    exit 1
fi

mv "$work/signed.apk" "$signed"
chmod 644 "$signed"
echo "$signed: ok"
