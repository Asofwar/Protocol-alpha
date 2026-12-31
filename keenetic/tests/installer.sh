#!/bin/sh
# Dry-run the kit selector without a working Entware installation.
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare --mount --net --fork --pid --mount-proc sh "$0" --inside
fi
test "$$" = 1
mount -t tmpfs tmpfs /opt
mkdir -p /opt/bin /opt/kit
cp "$(dirname "$0")/../install.sh" /opt/kit
cat >/opt/bin/opkg <<'OPKG'
#!/bin/sh
test "$1" = print-architecture || { touch /opt/unexpected; exit 1; }
cat /opt/arch
OPKG
chmod 700 /opt/bin/opkg
cd /opt/kit
for arch in mips-3.4 mipsel-3.4 aarch64-3.10; do
    printf '%s\n' "$arch" >"protocol-alpha_1-1_$arch.ipk"
done
sha256sum ./*.ipk | sed 's|  \./|  |' >SHA256SUMS
for arch in mips-3.4 mipsel-3.4 aarch64-3.10; do
    printf 'arch all 1\narch %s 10\n' "$arch" >/opt/arch
    sh install.sh --check | grep -Fq "protocol-alpha_1-1_$arch.ipk"
done
reject() {
    if sh install.sh --check >/opt/result 2>&1; then exit 1; fi
    grep -Fq "$1" /opt/result
}
echo 'arch mips-3.4 11' >>/opt/arch
reject 'supported Entware feed'
echo 'arch x86_64 10' >/opt/arch
reject 'supported Entware feed'
echo 'arch mipsel-3.4 10' >/opt/arch
printf extra >>protocol-alpha_1-1_mipsel-3.4.ipk
reject 'checksum mismatch'
echo 'arch mips-3.4 10' >/opt/arch
cp protocol-alpha_1-1_mips-3.4.ipk protocol-alpha_2-1_mips-3.4.ipk
reject 'one local package'
test ! -e /opt/unexpected
echo 'Keenetic: dry run, ambiguous feed, bad checksum and duplicate files OK'
