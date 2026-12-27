#!/usr/bin/env bash
# Build two local revisions with mocked tools. No Rust installation or network required.
set -euo pipefail
umask 077
root=$(mktemp -d "${TMPDIR:-/tmp}/build pair.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root"/{bin,repo/scripts,repo/crates/alpha-cli/src,repo/.cargo}
cp "$(dirname "$0")/build-cascade-pair.sh" "$root/repo/scripts/"
cd "$root"
export PATH="$PWD/bin:$PATH" TRACE="$PWD/trace" CARGO_BUILD_BUILD_DIR="$PWD/shared"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT
cat >bin/rustc <<'EOF'
#!/usr/bin/env bash
printf 'host: x86_64-unknown-linux-gnu\nrelease: 1.2.3\nLLVM version: 2.3.4\n'
EOF
cat >bin/cargo <<'EOF'
#!/usr/bin/env bash
set -eu
if [[ $1 == -V ]]; then echo 'cargo mock'; exit; fi
[[ $2 == --frozen && $3 == --release && $4 == --target && $5 == x86_64-unknown-linux-gnu ]]
[[ $6 == --target-dir && $7 == /* && $7 == "$CARGO_BUILD_BUILD_DIR" ]]
[[ $8 == -p && $9 == alpha-cli && ${10} == --bin && ${11} == alpha ]]
if [[ $1 == rustc ]]; then
    [[ $# == 14 && ${12} == -- && ${13} == --print && ${14} == cfg ]]
    echo poly1305_force_soft
    if [[ ${DRIFT:-} == $(cat crates/alpha-cli/src/main.rs) ]]; then echo unexpected; fi
    exit
fi
[[ $1 == build && $# == 11 ]]
version=$(cat crates/alpha-cli/src/main.rs)
printf '%s\n' "$7" >>"$TRACE.targets"
pwd >>"$TRACE.sources"
if [[ ${FAIL:-} == "$version" ]]; then exit 10; fi
mkdir -p "$7/$5/release"
echo "${FIXED:-$version}" >"$7/$5/release/alpha"
chmod +x "$7/$5/release/alpha"
EOF
chmod +x bin/*
[[ $(type -P cargo) == "$PWD/bin/cargo" && $(type -P rustc) == "$PWD/bin/rustc" ]]
cd repo
git init -q --template=
git config core.hooksPath /dev/null
git config user.name Test
git config user.email test@example.invalid
touch Cargo.toml Cargo.lock
echo 'channel = "1.2.3"' >rust-toolchain.toml
printf '[build]\nrustflags = ["--cfg", "poly1305_force_soft"]\n' >.cargo/config.toml
for version in base candidate; do
    echo "$version" >crates/alpha-cli/src/main.rs
    git add .
    git commit -qm "$version"
done
base=$(git rev-parse HEAD^)
candidate=$(git rev-parse HEAD)
echo dirty >crates/alpha-cli/src/main.rs
cd ..
run() { bash repo/scripts/build-cascade-pair.sh "$@"; }
reject() {
    if run "$@" >log 2>&1; then echo "unexpected success: $*" >&2; exit 1; fi
    [[ ! -e $3/builds.sha256 ]]
}
run HEAD^ HEAD 'paired builds'
[[ $(cat repo/crates/alpha-cli/src/main.rs) == dirty ]]
for log in "$TRACE.targets" "$TRACE.sources"; do
    [[ $(wc -l <"$log") == 2 && $(sort -u "$log" | wc -l) == 2 ]]
done
(
    cd 'paired builds'
    [[ $(cat base) == base && $(cat candidate) == candidate ]]
    printf 'base\t%s\ncandidate\t%s\n' "$base" "$candidate" | cmp revisions.tsv -
    sha256sum --check --quiet builds.sha256
    sha256sum base candidate | cmp builds.sha256 -
)
mkdir existing
reject HEAD^ HEAD existing
reject --help HEAD bad-base
reject HEAD^ missing bad-candidate
[[ $(wc -l <"$TRACE.targets") == 2 ]]
DRIFT=candidate reject HEAD^ HEAD drift
grep -Fq 'Different build cfg' log
FIXED=same reject HEAD^ HEAD identical
FAIL=candidate reject HEAD^ HEAD failed
