#!/bin/sh
# Make a single offline kit. Arguments: output directory and three build directories.
set -eu
umask 077
export LC_ALL=C
[ "$#" = 4 ] || { echo 'Expected OUT MIPS MIPSEL ARM64' >&2; exit 1; }
mkdir -p "$1"
out=$(cd "$1" && pwd -P)
shift
tmp=$(mktemp -d "$out/kit.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
kit=$tmp/alpha-keenetic
mkdir "$kit"
version=
for arch in mips-3.4 mipsel-3.4 aarch64-3.10; do
    dir=$(cd "$1" && pwd -P)
    shift
    sh keenetic/tests/package.sh "$dir"
    for pkg in "$dir"/protocol-alpha_*_"$arch".ipk; do
        test -f "$pkg"
        name=${pkg##*/}
        v=${name#protocol-alpha_}
        v=${v%_*}
        if [ -n "$version" ]; then test "$v" = "$version"; fi
        version=$v
        install -m 644 "$pkg" "$pkg.sha256" "$kit/"
    done
done
install -m 755 keenetic/install.sh "$kit/"
install -m 644 docs/keenetic.md "$kit/README.md"
install -m 644 docs/configuration.md "$kit/"
(cd "$kit" && sha256sum protocol-alpha_*.ipk install.sh README.md configuration.md >SHA256SUMS)
chmod 755 "$kit"
chmod 644 "$kit/SHA256SUMS"
tar --format=gnu --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
    --owner=0 --group=0 --numeric-owner -cf "$tmp/kit.tar" -C "$tmp" alpha-keenetic
archive="alpha-keenetic-$version.tar.gz"
gzip -n -1 -c "$tmp/kit.tar" >"$tmp/$archive"
mv "$tmp/$archive" "$out/$archive"
(cd "$out" && sha256sum "$archive" >"$archive.sha256")
echo "$out/$archive"
