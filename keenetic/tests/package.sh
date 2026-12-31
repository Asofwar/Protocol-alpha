#!/bin/sh
# Check a cross-compiled output on Linux without running any guest code.
set -eu
umask 077
build=$(cd "$1" && pwd -P)
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$(dirname "$0")/../.."
cp "$build/arch" "$build/alpha" "$d/"
case $(cat "$d/arch") in
    mips_24kc) feed=mips-3.4; wrong=mipsel_24kc ;;
    mipsel_24kc) feed=mipsel-3.4; wrong=mips_24kc ;;
    aarch64_cortex-a53) feed=aarch64-3.10; wrong=mipsel_24kc ;;
    *) exit 1 ;;
esac
sh keenetic/ipk.sh "$d" >/dev/null
set -- "$d"/protocol-alpha_*_"$feed".ipk
test "$#" = 1
package=$(basename "$1")
cmp "$1" "$build/$package"
(cd "$build" && sha256sum -c "$package.sha256")
test "$(tar -xOzf "$1" ./debian-binary)" = 2.0
tar -xOzf "$1" ./control.tar.gz >"$d/control"
tar -xOzf "$1" ./data.tar.gz >"$d/data"
tar -xOzf "$d/control" ./control >"$d/metadata"
tar -xOzf "$d/data" ./opt/etc/init.d/S99protocol-alpha | cmp - keenetic/S99protocol-alpha
for hook in postinst prerm; do
    tar -xOzf "$d/control" "./$hook" | cmp - "keenetic/$hook"
    IPKG_INSTROOT=/offline sh "keenetic/$hook"
done
grep -Fxq "Architecture: $feed" "$d/metadata"
grep -Fxq 'Package: protocol-alpha' "$d/metadata"
tar -xOzf "$d/data" ./opt/bin/alpha | cmp - "$build/alpha"
if tar -tzf "$d/data" | grep -Eq 'admin.key|slot-[0-9]|\.pem|\.toml'; then exit 1; fi
printf '%s\n' "$wrong" >"$d/arch"
if sh keenetic/ipk.sh "$d" 2>"$d/err"; then exit 1; fi
grep -q 'Unexpected ELF' "$d/err"
printf 'Package reproducibility and rejected ABI verified for %s\n' "$feed"
