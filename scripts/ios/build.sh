#!/usr/bin/env bash
# Prepare the Xcode project, the app's native libraries and (optionally) run CI.
set -euo pipefail
cd "$(dirname "$0")/../.."

if (( $# > 1 )) || [[ ${1:-test} != test ]]; then
    echo "Usage: bash scripts/ios/build.sh [test]" >&2
    exit 2
fi
if [[ $(uname -s) != Darwin ]]; then
    echo "An iOS build needs macOS and Xcode." >&2
    exit 1
fi

export ALPHA_APP_ID=${ALPHA_APP_ID:-io.github.asofwar.protocolalpha}
export ALPHA_TEAM=${ALPHA_TEAM:-}
id_pattern='^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$'
team_pattern='^([A-Z0-9]{10})?$'
if [[ ! $ALPHA_APP_ID =~ $id_pattern || ! $ALPHA_TEAM =~ $team_pattern ]]; then
    echo "Expected a reverse-DNS ALPHA_APP_ID and an optional 10-character ALPHA_TEAM." >&2
    exit 2
fi
ALPHA_VERSION=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
[[ $ALPHA_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid workspace version." >&2; exit 1; }
export ALPHA_VERSION

check_plist() {
    local value
    value=$(plutil -extract "$2" raw "$1")
    if [[ $value != "$3" ]]; then
        echo "Unexpected $2 in $1" >&2
        exit 1
    fi
}

# Use the same archive locally and on CI. Never execute a cached binary.
version=2.49.1
digest=85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b
files=apps/ios/Generated
mkdir -p "$files"
archive="$files/xcodegen-$version.zip"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/alpha-ios.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
if [[ -f $archive ]]; then
    cp "$archive" "$tmp/generator.zip"
else
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
        "https://github.com/yonaskolb/XcodeGen/releases/download/$version/xcodegen.zip" \
        -o "$tmp/generator.zip"
fi
if ! (cd "$tmp" && echo "$digest  generator.zip" | shasum -a 256 -c -); then
    echo "XcodeGen archive checksum mismatch. Check $archive." >&2
    exit 1
fi
if [[ ! -f $archive ]]; then cp "$tmp/generator.zip" "$archive"; fi
unzip -q "$tmp/generator.zip" -d "$tmp"
"$tmp/xcodegen/bin/xcodegen" generate --spec apps/ios/project.yml
plutil -lint "$files"/*.plist "$files"/*.entitlements apps/ios/App/*.lproj/InfoPlist.strings
for product in Alpha PacketTunnel; do
    group=$(plutil -extract keychain-access-groups.0 raw "$files/$product.entitlements")
    check_plist "$files/$product.plist" AlphaKeychainGroup "$group"
done

# The simulator needs the simulator ABI even on Apple silicon. Keep these
# products separate from the device archive and from Android JNI builds.
export IPHONEOS_DEPLOYMENT_TARGET=17.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
rustup show active-toolchain || rustup toolchain install
rustup target add "${targets[@]}"
for triple in "${targets[@]}"; do
    sdk=iphonesimulator
    if [[ $triple == aarch64-apple-ios ]]; then sdk=iphoneos; fi
    sdk_path=$(xcrun --sdk "$sdk" --show-sdk-path)
    SDKROOT="$sdk_path" cargo rustc --locked --release --target-dir target \
        -p alpha-android --lib --target "$triple" --crate-type staticlib \
        -- --print=native-static-libs
    test -s "target/$triple/release/libalpha_android.a"
done

if [[ ${1:-} != test ]]; then
    echo "Open apps/ios/Alpha.xcodeproj in Xcode."
    exit 0
fi

out="$PWD/target/ios-build"
project=(-project apps/ios/Alpha.xcodeproj -scheme Alpha -derivedDataPath "$out")
for sdk in iphoneos iphonesimulator; do
    platform=iOS
    if [[ $sdk == iphonesimulator ]]; then platform="iOS Simulator"; fi
    xcodebuild "${project[@]}" -configuration Release -destination "generic/platform=$platform" \
        CODE_SIGNING_ALLOWED=NO build
    app="$out/Build/Products/Release-$sdk/Alpha.app"
    provider="$app/PlugIns/PacketTunnel.appex"
    test -x "$app/Alpha"
    test -x "$provider/PacketTunnel"
    check_plist "$app/Info.plist" CFBundleIdentifier "$ALPHA_APP_ID"
    check_plist "$app/Info.plist" CFBundleShortVersionString "$ALPHA_VERSION"
    group=$(plutil -extract AlphaKeychainGroup raw "$app/Info.plist")
    plist="$provider/Info.plist"
    check_plist "$plist" AlphaKeychainGroup "$group"
    check_plist "$plist" CFBundleIdentifier "$ALPHA_APP_ID.PacketTunnel"
    check_plist "$plist" NSExtension.NSExtensionPointIdentifier com.apple.networkextension.packet-tunnel
    check_plist "$plist" NSExtension.NSExtensionPrincipalClass PacketTunnel.PacketTunnelProvider
done

# Test with a simulator's local ad-hoc signature. No Apple account is used.
xcodebuild "${project[@]}" -configuration Debug \
    -destination "platform=iOS Simulator,${ALPHA_SIMULATOR:-name=iPhone 17,OS=latest}" \
    CODE_SIGN_IDENTITY=- test
