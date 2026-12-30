#!/bin/bash
# Build one Apple silicon installer from the Compose app image and the CLI.
set -euo pipefail
umask 022
app=${1:?app image}
service=${2:?release alpha}
version=${3:?package version}
output=${4:?destination package}
here=$(cd "$(dirname "$0")" && pwd)
test -x "$app/Contents/MacOS/ProtocolAlpha"
test -x "$service"
[[ $(uname -m) == arm64 && $("$service" --version) == "alpha $version" ]]
/usr/bin/lipo "$app/Contents/MacOS/ProtocolAlpha" -verify_arch arm64
/usr/bin/lipo "$service" -verify_arch arm64

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/app" "$stage/service/bin" "$stage/scripts" "$(dirname "$output")"
/usr/bin/ditto "$app" "$stage/app/ProtocolAlpha.app"
/usr/bin/install -m 0755 "$service" "$stage/service/bin/alpha"
/usr/bin/install -m 0755 "$here/check-hello.sh" "$stage/scripts/check-hello.sh"
for phase in preinstall postinstall; do
    /usr/bin/install -m 0755 "$here/install.sh" "$stage/scripts/$phase"
done

# Replace the complete bundle in /Applications, even if a copy of the
# old DMG is mounted. Never let Installer relocate it to a user's folder.
cat > "$stage/components.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array><dict>
    <key>RootRelativeBundlePath</key><string>ProtocolAlpha.app</string>
    <key>BundleIsRelocatable</key><false/>
    <key>BundleIsVersionChecked</key><false/>
    <key>BundleHasStrictIdentifier</key><true/>
    <key>BundleOverwriteAction</key><string>upgrade</string>
</dict></array>
</plist>
PLIST
# Keep shared system directories out of both receipts. The service's
# receipt owns only bin/alpha, never the profiles next to bin.
/usr/bin/pkgbuild --root "$stage/app" --install-location /Applications --ownership recommended \
    --identifier io.github.asofwar.protocolalpha.installer.app --version "$version" \
    --component-plist "$stage/components.plist" "$stage/App.pkg"
/usr/bin/pkgbuild --root "$stage/service" --install-location "/Library/Application Support/ProtocolAlpha" \
    --ownership recommended --identifier io.github.asofwar.protocolalpha.installer.service \
    --version "$version" --scripts "$stage/scripts" "$stage/Service.pkg"
# By default productbuild leaves the title blank and advertises Intel too.
/usr/bin/productbuild --synthesize --package "$stage/App.pkg" --package "$stage/Service.pkg" "$stage/default.xml"
/usr/bin/sed -e 's|<installer-gui-script [^>]*>|&<title>Protocol Alpha</title>|' \
    -e 's|hostArchitectures="[^"]*"|hostArchitectures="arm64"|' "$stage/default.xml" > "$stage/Distribution"
test "$(/usr/bin/xmllint --xpath 'string(/installer-gui-script/title)' "$stage/Distribution")" = "Protocol Alpha"
test "$(/usr/bin/xmllint --xpath 'string(/installer-gui-script/options/@hostArchitectures)' "$stage/Distribution")" = arm64
/usr/bin/productbuild --distribution "$stage/Distribution" --package-path "$stage" "$stage/ProtocolAlpha.pkg"
mv -f "$stage/ProtocolAlpha.pkg" "$output"
