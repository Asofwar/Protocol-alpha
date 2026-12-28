#!/usr/bin/env bash
# Exercise the offline build flow without compiling Rust or running a tunnel.
set -euo pipefail
umask 077
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root"/{bin,scripts,deploy/units,docs,apps/desktop/icons,.cargo,crates/a/src}
cp "$(dirname "$0")/build-pgo.sh" "$root/scripts/"
cd "$root"
touch Cargo.toml Cargo.lock apps/desktop/icons/protocol-alpha.{svg,png} \
    deploy/units/alpha-certificate.service docs/panel-licenses.txt crates/a/src/lib.rs
echo 'channel = "1.2.3"' >rust-toolchain.toml
printf '[build]\nrustflags = ["--cfg", "poly1305_force_soft"]\n' >.cargo/config.toml
export PATH="$PWD/bin:$PATH" LLVM_PROFDATA="$PWD/bin/prof data"
export CARGO_ENCODED_RUSTFLAGS=bad CARGO_BUILD_RUSTFLAGS=bad RUSTFLAGS=bad
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=bad
export CARGO_BUILD_BUILD_DIR="$PWD/shared"
cat >bin/rustc <<'EOF'
#!/usr/bin/env bash
if [[ $1 == --print ]]; then pwd; exit; fi
printf 'host: x86_64-unknown-linux-gnu\nrelease: 1.2.3\nLLVM version: 2.3.4\n'
EOF
cat >bin/cargo <<'EOF'
#!/usr/bin/env bash
set -eu
[[ -z ${RUSTFLAGS-}${CARGO_ENCODED_RUSTFLAGS-}${CARGO_BUILD_RUSTFLAGS-}${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS-} ]]
if [[ $1 == -V ]]; then echo 'cargo mock'; exit; fi
[[ $2 == --frozen && $3 == --release && $4 == --target && $6 == --target-dir ]]
[[ ${CARGO_BUILD_BUILD_DIR-} == "$7" ]] || { echo 'shared build cache' >&2; exit 1; }
stage=${7##*-}
case $stage in
    base) [[ $* != *profile-* ]] ;;
    train) [[ ${12} == --config && ${13} == "build.rustflags=['-Cprofile-generate=${7%/*}/raw']" ]] ;;
    pgo) [[ ${12} == --config && ${13} == "build.rustflags=['-Cprofile-use=${7%/*}/profile/merged.profdata']" ]] ;;
    *) exit 2 ;;
esac
if [[ $1 == rustc ]]; then
    echo poly1305_force_soft
    if [[ ${DRIFT:-} == "$stage" ]]; then echo unexpected; fi
else
    [[ $1 == build ]]
    mkdir -p "$7/$5/release"
    echo "$stage" >"$7/$5/release/alpha"
    if [[ $stage == pgo && ${PROFILE_DRIFT:-} == merged ]]; then
        echo changed >"${7%/*}/profile/merged.profdata"
    fi
fi
EOF
cat >"$LLVM_PROFDATA" <<'EOF'
#!/usr/bin/env bash
set -eu
case $1 in
    --version) echo "LLVM version ${VERSION:-2.3.4}-rust-1.2.3-stable" ;;
    merge)
        [[ $# == 7 && $2 == -o ]]
        echo data >"$3"
        if [[ ${PROFILE_DRIFT:-} == raw ]]; then echo changed >"$4"; fi
        ;;
    show) [[ -s $2 ]]; echo 'Maximum function count: 35' ;;
    *) exit 2 ;;
esac
EOF
chmod +x bin/*
[[ $(type -P cargo) == "$PWD/bin/cargo" && $(type -P rustc) == "$PWD/bin/rustc" ]]
run() { bash scripts/build-pgo.sh "$1" 'with spaces'; }
reject() {
    if run "$1" >log 2>&1; then echo "unexpected success: $2" >&2; exit 1; fi
    grep -Fq "$2" log || { cat log >&2; exit 1; }
}
VERSION=2.4.0 reject prepare 'must match'
run prepare
cd 'with spaces'
[[ $(cat base) == base && $(cat train) == train && ! -e pgo ]]
printf 'raw\n' | tee raw/{l1,r1,l2}.profraw >/dev/null
cd ..
reject finish 'exactly four'
echo raw >'with spaces/raw/r2.profraw'
touch crates/a/src/added.rs
reject finish 'Build inputs changed'
rm crates/a/src/added.rs
echo replaced >'with spaces/train'
reject finish 'Prepared files changed'
echo train >'with spaces/train'
for change in raw merged; do
    dest="modified $change"
    cp -R 'with spaces' "$dest"
    if PROFILE_DRIFT=$change bash scripts/build-pgo.sh finish "$dest" >log 2>&1; then
        echo "accepted changed $change profile" >&2
        exit 1
    fi
    grep -Fq 'Training profiles changed' log
    [[ ! -e $dest/pgo && ! -e $dest/builds.sha256 && ! -e $dest/profiles.sha256 ]]
done
run finish
(
    cd 'with spaces'
    sha256sum --check --quiet profiles.sha256
    sha256sum raw/{l1,l2,r1,r2}.profraw profile/merged.profdata pgo | cmp profiles.sha256 -
)
[[ $(cat 'with spaces/pgo') == pgo ]]
DRIFT=train bash scripts/build-pgo.sh prepare changed >log 2>&1 && exit 1
grep -Fq 'Build cfg differs' log
